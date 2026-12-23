package com.deviceagent

import android.app.Service
import android.content.Intent
import android.os.IBinder
import android.util.Log
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import kotlin.concurrent.thread

/** Disposable test application. It accepts only the fixed loopback health probe. */
class ProtectedRecoveryDemoService : Service() {
    private var server: ServerSocket? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val operation = intent?.getStringExtra("operation").orEmpty()
        val claim = intent?.getStringExtra("claim").orEmpty()
        if (!BuildConfig.PROTECTED_RECOVERY_LAB ||
            !operation.matches(Regex("[a-f0-9]{64}")) || !claim.matches(Regex("[a-f0-9]{64}"))) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        if (server != null) return START_NOT_STICKY
        val listener = runCatching {
            ServerSocket(18181, 4, InetAddress.getByName("127.0.0.1"))
        }.getOrElse {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        server = listener
        val body = "healthy:$operation:$claim\n".toByteArray(StandardCharsets.US_ASCII)
        thread(name = "recovery-demo") {
            Log.i("RecoveryDemo", "Protected demo loopback listening")
            while (!listener.isClosed) {
                val client = runCatching { listener.accept() }.getOrNull() ?: break
                client.use { runCatching { serve(it, body) } }
            }
        }
        return START_NOT_STICKY
    }

    private fun serve(client: Socket, body: ByteArray) {
        client.soTimeout = 1_000
        val input = client.getInputStream()
        val request = StringBuilder()
        while (request.length < 2_048 && !request.endsWith("\r\n\r\n")) {
            val next = input.read()
            if (next < 0) return
            request.append(next.toChar())
        }
        if (!request.endsWith("\r\n\r\n") ||
            !request.toString().substringBefore("\r\n").matches(Regex("GET /health HTTP/1\\.[01]"))) return
        val headers = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " +
            body.size + "\r\nConnection: close\r\n\r\n"
        client.getOutputStream().apply {
            write(headers.toByteArray(StandardCharsets.US_ASCII))
            write(body)
            flush()
        }
    }

    override fun onDestroy() {
        runCatching { server?.close() }
        server = null
        super.onDestroy()
    }
}
