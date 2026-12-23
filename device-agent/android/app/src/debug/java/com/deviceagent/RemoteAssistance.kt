package com.deviceagent

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.app.Activity
import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.BroadcastReceiver
import android.content.pm.ServiceInfo
import android.graphics.Path
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.ImageReader
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionConfig
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.util.DisplayMetrics
import android.util.Log
import android.view.Display
import android.view.accessibility.AccessibilityEvent
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat
import org.json.JSONObject
import java.io.File
import java.nio.ByteBuffer
import java.util.ArrayDeque

private const val stopAction = "com.deviceagent.remoteassistance.STOP"
private const val projectionGrant = "projection_grant"
private const val requestProjection = 4101
private const val requestNotification = 4102
private const val channelId = "remote_assistance"
private const val tag = "DeviceOpsRemoteAssistance"

private data class PilotConfig(val relay: String, val token: String, val serverName: String, val ca: String,
    val attended: Boolean) {
    companion object {
        fun read(context: Context): PilotConfig? = runCatching {
            val settings = JSONObject(File(context.filesDir, "remote-assistance.json").readText())
            val ca = File(context.filesDir, "remote-assistance-ca.pem")
            require(ca.isFile && ca.length() in 1..65_536)
            val mode = if (settings.has("mode")) settings.getString("mode") else "unattended"
            require(mode == "attended" || mode == "unattended")
            PilotConfig(settings.getString("relay"), settings.getString("token"),
                settings.getString("server_name"), ca.canonicalPath, mode == "attended").also {
                require(it.relay.isNotBlank() && it.token.isNotBlank() && it.serverName.isNotBlank())
            }
        }.getOrNull()
    }
}

internal object RemoteAssistanceBridge {
    init { System.loadLibrary("device-agent") }

    external fun open(id: Long, relay: String, token: String, serverName: String, ca: String,
        width: Int, height: Int, attended: Boolean): Boolean
    external fun offer(id: Long, data: ByteBuffer, stride: Int, pixelStride: Int,
        width: Int, height: Int): Boolean
    external fun state(id: Long): Int
    external fun viewerGeneration(id: Long): Int
    external fun takeInput(id: Long, viewer: Int): IntArray?
    external fun revoke(id: Long)
    external fun close(id: Long)
}

class RemoteAssistanceActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT < 34) {
            Toast.makeText(this, "This pilot requires Android 14 or later.", Toast.LENGTH_LONG).show()
            finish()
            return
        }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val inset = (20 * resources.displayMetrics.density).toInt()
            setPadding(inset, inset, inset, inset)
        }
        root.addView(TextView(this).apply {
            text = "Device Agent Remote Assistance\n\nShare this display and allow one remote operator to send touch gestures and navigation commands."
        })
        root.addView(Button(this).apply {
            text = "Open accessibility settings"
            setOnClickListener { startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }
        })
        root.addView(Button(this).apply {
            text = "Start remote assistance"
            setOnClickListener { requestLocalPermission() }
        })
        root.addView(Button(this).apply {
            text = "Stop remote assistance"
            setOnClickListener {
                if (RemoteAssistanceService.running) {
                    startService(Intent(this@RemoteAssistanceActivity, RemoteAssistanceService::class.java).setAction(stopAction))
                }
            }
        })
        setContentView(root)
    }

    private fun requestLocalPermission() {
        if (Build.VERSION.SDK_INT < 34 || RemoteAssistanceService.running) return
        if (RemoteAssistanceInput.connected == null) {
            Toast.makeText(this, "Enable Device Agent Remote Assistance in accessibility settings.", Toast.LENGTH_LONG).show()
            return
        }
        if (PilotConfig.read(this) == null) {
            Toast.makeText(this, "Remote assistance is not configured.", Toast.LENGTH_LONG).show()
            return
        }
        if (checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), requestNotification)
            return
        }
        requestDefaultDisplay()
    }

    @RequiresApi(34)
    @Suppress("DEPRECATION")
    private fun requestDefaultDisplay() {
        val manager = getSystemService(MediaProjectionManager::class.java)
        startActivityForResult(manager.createScreenCaptureIntent(MediaProjectionConfig.createConfigForDefaultDisplay()),
            requestProjection)
    }

    override fun onRequestPermissionsResult(code: Int, permissions: Array<out String>, results: IntArray) {
        super.onRequestPermissionsResult(code, permissions, results)
        if (code == requestNotification && results.firstOrNull() == android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestLocalPermission()
        }
    }

    @Deprecated("MediaProjection returns a local consent activity result.")
    override fun onActivityResult(request: Int, result: Int, data: Intent?) {
        super.onActivityResult(request, result, data)
        if (request != requestProjection || result != RESULT_OK || data == null || RemoteAssistanceService.running) return
        startForegroundService(Intent(this, RemoteAssistanceService::class.java).putExtra(projectionGrant, data))
    }
}

class RemoteAssistanceInput : AccessibilityService() {
    companion object {
        var connected: RemoteAssistanceInput? = null
            private set
    }

    override fun onServiceConnected() {
        connected = this
    }

    override fun onUnbind(intent: Intent?): Boolean {
        if (connected === this) connected = null
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        if (connected === this) connected = null
        super.onDestroy()
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) = Unit
    override fun onInterrupt() = Unit
}

@RequiresApi(34)
class RemoteAssistanceService : Service() {
    companion object {
        var running = false
            private set
    }

    private val main = Handler(Looper.getMainLooper())
    private var captureThread: HandlerThread? = null
    private var capture: Handler? = null
    private var reader: ImageReader? = null
    private var projection: MediaProjection? = null
    private var virtualDisplay: VirtualDisplay? = null
    @Volatile private var session = 0L
    private var source: DisplayState? = null
    private var observing = false
    private var input: RemoteAssistanceInput? = null
    private var initialDeadline = 0L
    private var connectionDeadline = 0L
    private var attended = false
    private var viewerGeneration = 0
    private var path: Path? = null
    private var pressTime = 0L
    private sealed interface RemoteInput {
        data class Touch(val gesture: GestureDescription) : RemoteInput
        data class Navigation(val action: Int) : RemoteInput
    }
    private val pendingInput = ArrayDeque<RemoteInput>()
    private var dispatching = false
    private var ending = false

    private data class DisplayState(val width: Int, val height: Int, val dpi: Int, val rotation: Int)

    @Suppress("DEPRECATION")
    private fun displayState(): DisplayState? {
        val display = getSystemService(DisplayManager::class.java).getDisplay(Display.DEFAULT_DISPLAY) ?: return null
        val metrics = DisplayMetrics()
        display.getRealMetrics(metrics)
        return DisplayState(metrics.widthPixels, metrics.heightPixels, metrics.densityDpi, display.rotation)
    }

    private val displayListener = object : DisplayManager.DisplayListener {
        override fun onDisplayAdded(id: Int) = Unit
        override fun onDisplayRemoved(id: Int) {
            if (id == Display.DEFAULT_DISPLAY) endSession("capture display removed")
        }
        override fun onDisplayChanged(id: Int) {
            if (id == Display.DEFAULT_DISPLAY && displayState() != source) endSession("capture display changed")
        }
    }

    private val screenOff = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) = endSession("screen turned off")
    }

    private val projectionCallback = object : MediaProjection.Callback() {
        override fun onStop() = endSession("system stopped projection")
        override fun onCapturedContentResize(width: Int, height: Int) {
            val screen = source
            if (screen == null || width != screen.width || height != screen.height) endSession("captured content size changed")
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == stopAction) {
            endSession("local stop requested")
            return START_NOT_STICKY
        }
        if (running) return START_NOT_STICKY
        val grant = intent?.getParcelableExtra(projectionGrant, Intent::class.java)
        val config = PilotConfig.read(this)
        val screen = displayState()
        val accessibility = RemoteAssistanceInput.connected
        if (grant == null || config == null || screen == null || accessibility == null ||
            !getSystemService(NotificationManager::class.java).areNotificationsEnabled() || !isUnlocked()) {
            stopSelf()
            return START_NOT_STICKY
        }

        try {
            startForeground(4100, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION)
            val id = SystemClock.elapsedRealtimeNanos()
            if (!RemoteAssistanceBridge.open(id, config.relay, config.token, config.serverName, config.ca,
                    screen.width, screen.height, config.attended)) {
                Log.w(tag, "Android remote assistance requires an active pilot Agent and relay settings")
                stopSelf()
                return START_NOT_STICKY
            }
            session = id
            source = screen
            input = accessibility
            attended = config.attended
            running = true
            val worker = HandlerThread("DeviceOpsProjection").also { it.start() }
            captureThread = worker
            val handler = Handler(worker.looper)
            capture = handler
            val imageReader = ImageReader.newInstance(screen.width, screen.height, PixelFormat.RGBA_8888, 2)
            reader = imageReader
            var firstFrame = true
            imageReader.setOnImageAvailableListener({ available ->
                try {
                    available.acquireLatestImage()?.use { image ->
                        if (session != id) return@use
                        val plane = image.planes.single()
                        if (!RemoteAssistanceBridge.offer(id, plane.buffer.slice(), plane.rowStride,
                            plane.pixelStride, image.width, image.height)) {
                            main.post { endSession("capture frame no longer usable") }
                        } else if (firstFrame) {
                            firstFrame = false
                            Log.i(tag, "Android remote assistance received its first display frame")
                        }
                    }
                } catch (_: IllegalStateException) {
                    if (session == id) main.post { endSession("capture image reader closed") }
                }
            }, handler)
            val captureFromSystem = getSystemService(MediaProjectionManager::class.java)
                .getMediaProjection(Activity.RESULT_OK, grant)
            projection = captureFromSystem
            captureFromSystem.registerCallback(projectionCallback, main)
            virtualDisplay = captureFromSystem.createVirtualDisplay("DeviceOps Remote Assistance",
                screen.width, screen.height, screen.dpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR, imageReader.surface, null, main)
                ?: throw IllegalStateException("Failed to start capture display")
            getSystemService(DisplayManager::class.java).registerDisplayListener(displayListener, main)
            ContextCompat.registerReceiver(this, screenOff, IntentFilter(Intent.ACTION_SCREEN_OFF),
                ContextCompat.RECEIVER_NOT_EXPORTED)
            observing = true
            initialDeadline = SystemClock.uptimeMillis() + 20_000
            main.post(poll)
        } catch (failure: RuntimeException) {
            Log.w(tag, "Unable to start Android remote assistance: ${failure.javaClass.simpleName}")
            stopSelf()
        }
        return START_NOT_STICKY
    }

    private fun isUnlocked(): Boolean =
        getSystemService(PowerManager::class.java).isInteractive &&
            !getSystemService(KeyguardManager::class.java).isKeyguardLocked

    private val poll = object : Runnable {
        override fun run() {
            val id = session
            val state = if (id == 0L) 0 else RemoteAssistanceBridge.state(id)
            val now = SystemClock.uptimeMillis()
            val stopped = when {
                state == 0 -> "relay or browser connection ended"
                input != RemoteAssistanceInput.connected -> "accessibility service disconnected"
                !isUnlocked() -> "display locked"
                state == 1 && connectionDeadline == 0L && now > initialDeadline -> "preparation timed out"
                else -> null
            }
            if (stopped != null) {
                endSession(stopped)
                return
            }
            if (state >= 2 && connectionDeadline == 0L) {
                connectionDeadline = now + 120_000
                Log.i(tag, "Android remote assistance screen and relay ready")
            }
            if (attended && state == 2 && now > connectionDeadline) {
                endSession("no remote viewer before approval expired")
                return
            }
            val viewer = RemoteAssistanceBridge.viewerGeneration(id)
            if (viewer != viewerGeneration) {
                clearInput()
                viewerGeneration = viewer
            }
            if (viewer != 0) {
                RemoteAssistanceBridge.takeInput(id, viewer)?.let { events ->
                    for (i in events.indices step 3) {
                        if (ending) break
                        when (events[i + 2]) {
                            0, 1 -> addTouch(events[i].toFloat(), events[i + 1].toFloat(), events[i + 2] == 1)
                            2 -> enqueue(RemoteInput.Navigation(AccessibilityService.GLOBAL_ACTION_BACK))
                            3 -> enqueue(RemoteInput.Navigation(AccessibilityService.GLOBAL_ACTION_HOME))
                            4 -> enqueue(RemoteInput.Navigation(AccessibilityService.GLOBAL_ACTION_RECENTS))
                        }
                    }
                }
                dispatchNext()
            }
            main.postDelayed(this, 25)
        }
    }

    private fun addTouch(x: Float, y: Float, pressed: Boolean) {
        val current = path
        if (current == null) {
            if (pressed) {
                path = Path().apply { moveTo(x, y) }
                pressTime = SystemClock.uptimeMillis()
            }
            return
        }
        current.lineTo(x, y)
        if (!pressed) {
            path = null
            val duration = (SystemClock.uptimeMillis() - pressTime).coerceIn(45, 1_200)
            val gesture = GestureDescription.Builder().setDisplayId(Display.DEFAULT_DISPLAY)
                .addStroke(GestureDescription.StrokeDescription(current, 0, duration)).build()
            enqueue(RemoteInput.Touch(gesture))
        }
    }

    private fun enqueue(event: RemoteInput) {
        if (pendingInput.size >= 32) endSession("input queue is full")
        else pendingInput.add(event)
    }

    private fun clearInput() {
        pendingInput.clear()
        path = null
    }

    private fun dispatchNext() {
        val accessibility = input ?: return
        val viewer = viewerGeneration
        if (dispatching || viewer == 0 || ending) return
        while (pendingInput.isNotEmpty() && viewer == RemoteAssistanceBridge.viewerGeneration(session) &&
            accessibility == RemoteAssistanceInput.connected && isUnlocked()) {
            when (val event = pendingInput.removeFirst()) {
                is RemoteInput.Navigation -> if (!accessibility.performGlobalAction(event.action)) {
                    Log.w(tag, "Android navigation action unavailable: ${event.action}")
                }
                is RemoteInput.Touch -> {
                    dispatchTouch(accessibility, event.gesture, viewer)
                    return
                }
            }
        }
    }

    private fun dispatchTouch(accessibility: RemoteAssistanceInput, gesture: GestureDescription, viewer: Int) {
        dispatching = true
        if (!accessibility.dispatchGesture(gesture, object : AccessibilityService.GestureResultCallback() {
                override fun onCompleted(description: GestureDescription) {
                    dispatching = false
                    dispatchNext()
                }

                override fun onCancelled(description: GestureDescription) {
                    dispatching = false
                    if (viewer == viewerGeneration) clearInput()
                }
            }, main)) {
            dispatching = false
            clearInput()
        }
    }

    private fun notification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(channelId, "Remote assistance", NotificationManager.IMPORTANCE_LOW))
        val stop = PendingIntent.getService(this, 4100, Intent(this, RemoteAssistanceService::class.java).setAction(stopAction),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return Notification.Builder(this, channelId)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("Remote assistance is active")
            .setContentText("Your screen and touch controls may be shared.")
            .addAction(Notification.Action.Builder(null, "Stop remote assistance", stop).build())
            .setOngoing(true)
            .build()
    }

    private fun endSession(reason: String) {
        if (ending) return
        ending = true
        val id = session
        if (id != 0L) {
            RemoteAssistanceBridge.revoke(id)
            main.removeCallbacks(poll)
            clearInput()
            Log.i(tag, "Android remote assistance stopping: $reason")
        }
        stopSelf()
    }

    override fun onDestroy() {
        val old = session
        session = 0L
        if (old != 0L) RemoteAssistanceBridge.revoke(old)
        running = false
        main.removeCallbacksAndMessages(null)
        clearInput()
        if (observing) {
            unregisterReceiver(screenOff)
            getSystemService(DisplayManager::class.java).unregisterDisplayListener(displayListener)
        }
        virtualDisplay?.release()
        projection?.unregisterCallback(projectionCallback)
        projection?.stop()
        val sourceReader = reader
        val thread = captureThread
        val handler = capture
        if (handler == null) {
            if (old != 0L) Thread { RemoteAssistanceBridge.close(old) }.start()
        } else {
            handler.post {
                sourceReader?.close()
                if (old != 0L) RemoteAssistanceBridge.close(old)
                thread?.quitSafely()
            }
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }
}
