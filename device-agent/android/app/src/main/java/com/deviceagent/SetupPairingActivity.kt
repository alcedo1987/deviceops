package com.deviceagent

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputFilter
import android.text.InputType
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.util.concurrent.atomic.AtomicBoolean

class SetupPairingActivity : Activity() {
    companion object {
        private val exchanging = AtomicBoolean()
    }

    private val handler = Handler(Looper.getMainLooper())
    private lateinit var vault: SetupPairingVault
    private lateinit var policy: SetupPairingPolicy
    private lateinit var origin: EditText
    private lateinit var code: EditText
    private lateinit var receipt: EditText
    private lateinit var status: TextView
    private lateinit var message: TextView
    private lateinit var submit: Button

    private val refresh = object : Runnable {
        override fun run() {
            updateStatus()
            handler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!setupPairingMode) {
            finish()
            return
        }
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        val margin = (20 * resources.displayMetrics.density).toInt()
        val panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(margin, margin, margin, margin)
        }
        setContentView(ScrollView(this).apply { addView(panel) })
        panel.addView(TextView(this).apply { text = "DeviceOps · 现场装机"; textSize = 23f })
        status = TextView(this).also(panel::addView)
        val trusted = runCatching { currentSetupPolicy(applicationContext) }.getOrNull()
        if (trusted == null) {
            status.text = "装机信任配置不可用。请联系运维核对批准的安装包。"
            return
        }
        policy = trusted
        vault = SetupPairingVault(applicationContext, trusted)
        origin = input("受信 HTTPS 地址", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI, 256)
        policy.trustedOrigins.singleOrNull()?.let(origin::setText)
        code = input("装机安全码", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD, 16)
        receipt = input("粘贴同次 APK 下载的 Android 配对回执",
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD, 256)
        submit = Button(this).apply {
            text = "核验 APK 并开始装机"
            setOnClickListener { beginPairing() }
        }
        message = TextView(this)
        listOf(origin, code, receipt, submit, message).forEach(panel::addView)
        updateStatus()
    }

    private fun input(label: String, kind: Int, cap: Int): EditText = EditText(this).apply {
        hint = label
        inputType = kind
        setSingleLine(true)
        filters = arrayOf(InputFilter.LengthFilter(cap))
        isSaveEnabled = false
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
    }

    private fun updateStatus() {
        if (!::vault.isInitialized) return
        val state = vault.read()
        status.text = when (state) {
            SetupPairingState.Empty -> "等待现场配对"
            SetupPairingState.Unavailable -> "本机装机状态不可读取。请联系运维。"
            is SetupPairingState.Closed -> when (state.reason) {
                SetupClosed.FAILED -> "上一次装机未完成。请核对配置并开启新会话。"
                SetupClosed.EXPIRED -> "上一次装机会话已过期。请开启新会话。"
                SetupClosed.REVOKED -> "本机入网凭据已撤销。请联系运维重新装机。"
            }
            is SetupPairingState.Pending -> when (state.step) {
                SetupStep.VERIFY -> "正在核对本机 APK 摘要"
                SetupStep.INSTALL -> "正在确认安装状态"
                SetupStep.ENROLL -> if (state.shortCode.isEmpty()) "正在使用受信 TLS 注册"
                else "待运维审批 · 设备短码 ${state.shortCode}"
            }
            is SetupPairingState.Active -> "已取得入网凭据。请在现场装机页或控制台核对首条认证心跳。"
        }
        val ready = !exchanging.get() && mayBeginSetupPairing(state)
        listOf(origin, code, receipt, submit).forEach { it.isEnabled = ready }
    }

    private fun beginPairing() {
        if (!mayBeginSetupPairing(vault.read())) return
        val normalized = policy.origin(origin.text.toString().trim())
        val secret = normalizeSetupSecurityCode(code.text.toString())
        val proof = setupReceipt(receipt.text.toString())
        if (normalized == null || secret == null || proof == null) {
            message.text = "请核对受信 HTTPS 地址、安全码和同次下载的完整配对回执。"
            return
        }
        if (!exchanging.compareAndSet(false, true)) return
        code.text.clear()
        receipt.text.clear()
        updateStatus()
        message.text = "正在验证已安装 APK 并换领本次装机材料…"
        val context = applicationContext
        Thread({
            val result = try {
                val apkSHA = installedSetupAPKSHA(context, policy.apkSignerSHA)
                val material = SetupPairingClient(policy).pair(normalized, secret, proof, apkSHA)
                if (vault.begin(initialSetupPending(material, System.currentTimeMillis()))) "本次材料已保存，等待注册。"
                else "本机已有装机流程，或无法安全保存材料。请联系运维。"
            } catch (_: SetupRequestFailure) {
                "无法确认配对结果。票据不可重复领取，请联系运维核对并按需开启新会话。"
            } catch (_: Exception) {
                "无法验证本机安装包或安全配置。请联系运维。"
            } finally {
                exchanging.set(false)
            }
            handler.post {
                if (isDestroyed || isFinishing) return@post
                message.text = result
                if (vault.read() is SetupPairingState.Pending && !refreshRunningDeviceAgentService()) {
                    val service = Intent(this, DeviceAgentService::class.java)
                    runCatching {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(service)
                        else startService(service)
                    }
                }
                updateStatus()
            }
        }, "setup-pairing").start()
    }

    override fun onResume() {
        super.onResume()
        if (::vault.isInitialized) handler.post(refresh)
    }

    override fun onPause() {
        handler.removeCallbacks(refresh)
        if (::code.isInitialized) code.text.clear()
        if (::receipt.isInitialized) receipt.text.clear()
        super.onPause()
    }
}
