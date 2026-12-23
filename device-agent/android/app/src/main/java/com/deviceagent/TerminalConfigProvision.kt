package com.deviceagent

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.os.Looper
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

internal class TerminalConfigProvision private constructor(
    val nativeConfiguration: Array<ByteArray>,
    private val adapters: Map<String, ComponentName>,
) {
    fun reload(context: Context, service: String, execute: Boolean): Boolean = runCatching {
        require(Looper.myLooper() != Looper.getMainLooper())
        val component = adapters.getValue(service)
        val packages = context.packageManager
        require(packages.checkSignatures(context.packageName, component.packageName) == PackageManager.SIGNATURE_MATCH)
        @Suppress("DEPRECATION")
        val receiver = packages.getReceiverInfo(component, 0)
        require(receiver.enabled && receiver.permission == RELOAD_PERMISSION &&
            (receiver.exported || component.packageName == context.packageName))
        @Suppress("DEPRECATION")
        val permission = packages.getPermissionInfo(RELOAD_PERMISSION, 0)
        @Suppress("DEPRECATION")
        require((permission.protectionLevel and PermissionInfo.PROTECTION_MASK_BASE) == PermissionInfo.PROTECTION_SIGNATURE)
        if (!execute) return@runCatching true
        val done = CountDownLatch(1)
        val accepted = AtomicBoolean()
        context.sendOrderedBroadcast(Intent(RELOAD_ACTION).setComponent(component), RELOAD_PERMISSION,
            object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    accepted.set(resultCode == Activity.RESULT_OK)
                    done.countDown()
                }
            }, null, Activity.RESULT_CANCELED, null, null)
        done.await(4, TimeUnit.SECONDS) && accepted.get()
    }.getOrDefault(false)

    companion object {
        private const val RELOAD_ACTION = "com.deviceagent.action.RELOAD_TERMINAL_CONFIG"
        private const val RELOAD_PERMISSION = "com.deviceagent.permission.RELOAD_TERMINAL_CONFIG"
        private val adapterName = Regex("[A-Za-z0-9_.-]{1,80}")
        private val nativeHost = Regex("[A-Za-z0-9.\\[\\]:-]{1,262}")

        private fun child(parent: File, name: String): File =
            File(parent, name).also { require(it.canonicalFile == it) }

        private fun privateDirectory(parent: File, name: String, create: Boolean): File {
            val dir = child(parent, name)
            if (create && !dir.exists()) {
                Os.mkdir(dir.path, 448)
            }
            val info = Os.lstat(dir.path)
            require(OsConstants.S_ISDIR(info.st_mode) && info.st_uid == Os.getuid() &&
                (info.st_mode and 511) == 448)
            return dir
        }

        private fun optionalProvision(provision: File, name: String, limit: Int): String {
            val file = child(provision, name)
            return if (!file.exists()) "" else TerminalFileHttpsTransport.readProtected(file, limit, key = true)
                .decodeToString(throwOnInvalidSequence = true)
        }

        fun load(filesDir: File): TerminalConfigProvision? = runCatching {
            val base = filesDir.canonicalFile
            val provision = privateDirectory(base, "terminal-config-provision", create = false)
            val entries = TerminalFileHttpsTransport.readProtected(child(provision, "transport.conf"), 512, key = true)
                .decodeToString(throwOnInvalidSequence = true).trimEnd('\n').split('\n')
            require(entries.size == 2 && entries[0] == "enabled=1" && entries[1].startsWith("grpc_authority="))
            val authority = entries[1].removePrefix("grpc_authority=")
            require(nativeHost.matches(authority))
            val runtime = privateDirectory(base, "config-runtime", create = true)
            val profiles = optionalProvision(provision, "profiles.tsv", 64 * 4096)
            val backup = if (profiles.isEmpty()) "" else privateDirectory(base, "config-backups", create = true).path
            val adapters = mutableMapOf<String, ComponentName>()
            optionalProvision(provision, "reload-adapters.tsv", 4096).lineSequence().filter(String::isNotEmpty)
                .forEach { line ->
                    val parts = line.split('\t')
                    require(parts.size == 2 && adapterName.matches(parts[0]))
                    val component = requireNotNull(ComponentName.unflattenFromString(parts[1]))
                    require(adapters.put(parts[0], component) == null)
                }
            val fields = arrayOf(authority, child(provision, "grpc-root-ca.pem").path,
                child(provision, "grpc-device-cert.pem").path, child(provision, "grpc-device-key.pem").path,
                runtime.path, backup, profiles)
            TerminalConfigProvision(fields.map { it.encodeToByteArray() }.toTypedArray(), adapters)
        }.getOrNull()
    }
}
