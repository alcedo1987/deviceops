package com.deviceagent

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView

/** Installer input and short-code display for the isolated Android test target. */
class EnrollmentActivity : Activity() {
    private val timer = Handler(Looper.getMainLooper())
    private val prefs by lazy { getSharedPreferences("device_agent_config", MODE_PRIVATE) }
    private lateinit var status: TextView
    private val refresh = object : Runnable {
        override fun run() {
            val state = prefs.getString("enrollment_state", "").orEmpty()
            val code = prefs.getString("enrollment_code", "").orEmpty()
            status.text = "注册状态 · ${state.ifEmpty { "未配置" }}\n短码 · ${code.ifEmpty { "待生成" }}"
            timer.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!BuildConfig.PROTECTED_RECOVERY_LAB) {
            finish()
            return
        }
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 32, 32, 32)
        }
        status = TextView(this)
        val host = EditText(this).apply {
            hint = "测试网关地址"
            setText(prefs.getString("server_url", "http://127.0.0.1:18080"))
        }
        val id = EditText(this).apply { hint = "Installer Key ID" }
        val secret = EditText(this).apply {
            hint = "Installer Key 密钥"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        val error = TextView(this)
        val enroll = Button(this).apply {
            text = "用新装机密钥注册"
            setOnClickListener {
                val address = host.text.toString().trim().removeSuffix("/")
                val keyId = id.text.toString().trim()
                val key = secret.text.toString().trim()
                if (address != "http://127.0.0.1:18080" ||
                    !keyId.matches(Regex("[A-Za-z0-9_-]{1,128}")) ||
                    !key.matches(Regex("[A-Za-z0-9_-]{16,160}"))) {
                    error.text = "请核对隔离网关和装机密钥"
                    return@setOnClickListener
                }
                val service = Intent(this@EnrollmentActivity, DeviceAgentService::class.java)
                stopService(service)
                val saved = synchronized(enrollmentConfigurationLock) {
                    prefs.edit().putString("server_url", address).putString("grpc_port", "19090")
                        .putString("installer_key_id", keyId).putString("installer_key", key)
                        .putString("enrollment_revision", java.util.UUID.randomUUID().toString())
                        .remove("device_id").remove("enrollment_token").remove("enrollment_code")
                        .putString("enrollment_state", "pending").commit()
                }
                secret.text.clear()
                if (!saved) {
                    error.text = "无法保存注册配置"
                    return@setOnClickListener
                }
                if (Build.VERSION.SDK_INT >= 26) startForegroundService(service) else startService(service)
                error.text = ""
            }
        }
        listOf(status, host, id, secret, enroll, error).forEach { layout.addView(it) }
        setContentView(layout)
    }

    override fun onResume() {
        super.onResume()
        timer.post(refresh)
    }

    override fun onPause() {
        timer.removeCallbacks(refresh)
        super.onPause()
    }
}
