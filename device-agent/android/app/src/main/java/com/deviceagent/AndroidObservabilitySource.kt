package com.deviceagent

import android.app.ActivityManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.TrafficStats
import android.net.wifi.WifiManager
import android.os.Build
import android.os.StatFs
import android.os.SystemClock
import java.io.File
import java.net.Inet4Address
import kotlin.math.min

internal data class AndroidNetworkFacts(
    val stable: Boolean,
    val transport: String?,
    val ipv4: String?,
    val prefixLength: Int?,
    val notMetered: Boolean?,
    val notRoaming: Boolean?,
    val sdkInt: Int,
    val gatewayMac: String? = null,
    val bssid: String? = null
)

internal data class AndroidObservationFacts(
    val osArch: String? = null,
    val osVersion: String? = null,
    val cpuModel: String? = null,
    val cpuLogicalCount: Int? = null,
    val memoryTotalBytes: Long? = null,
    val diskTotalBytes: Long? = null,
    val memoryPercent: Double? = null,
    val diskPercent: Double? = null,
    val networkRxBytes: Long? = null,
    val networkTxBytes: Long? = null,
    val uptimeSeconds: Int? = null,
    val network: AndroidNetworkFacts? = null
)

internal object AndroidObservabilityMapper {
    const val SNAPSHOT_VERSION = 1
    val SCHEMA_FIELDS = arrayOf(
        "version", "presence_mask", "os_arch", "os_version", "cpu_model",
        "cpu_logical_count", "memory_total_bytes", "disk_total_bytes",
        "memory_percent", "disk_percent", "network_rx_bytes", "network_tx_bytes",
        "uptime_seconds", "gateway_mac", "bssid", "lan_ip", "lan_cidr",
        "network_type", "is_metered", "is_roaming"
    )
    const val SCHEMA_GOLDEN =
        "version,presence_mask,os_arch,os_version,cpu_model,cpu_logical_count," +
        "memory_total_bytes,disk_total_bytes,memory_percent,disk_percent," +
        "network_rx_bytes,network_tx_bytes,uptime_seconds,gateway_mac,bssid,lan_ip," +
        "lan_cidr,network_type,is_metered,is_roaming"

    private fun validText(value: String?): String? = value?.trim()?.takeIf { it.isNotEmpty() }
    private fun validPositive(value: Int?): Int? = value?.takeIf { it > 0 }
    private fun validPositive(value: Long?): Long? = value?.takeIf { it > 0L }
    private fun validCounter(value: Long?): Long? = value?.takeIf { it >= 0L }
    private fun validPercent(value: Double?): Double? =
        value?.takeIf { it.isFinite() && it in 0.0..100.0 }

    internal fun classifyNetworkTransport(
        sdkInt: Int,
        hasTransport: (Int) -> Boolean
    ): String? {
        val transports = mutableListOf(
            NetworkCapabilities.TRANSPORT_CELLULAR to "CELLULAR",
            NetworkCapabilities.TRANSPORT_WIFI to "WIFI",
            NetworkCapabilities.TRANSPORT_BLUETOOTH to null,
            NetworkCapabilities.TRANSPORT_ETHERNET to "ETHERNET",
            NetworkCapabilities.TRANSPORT_VPN to null
        )
        if (sdkInt >= 26) transports += NetworkCapabilities.TRANSPORT_WIFI_AWARE to null
        if (sdkInt >= 27) transports += NetworkCapabilities.TRANSPORT_LOWPAN to null
        if (sdkInt >= 31) transports += NetworkCapabilities.TRANSPORT_USB to null
        if (sdkInt >= 34) transports += NetworkCapabilities.TRANSPORT_THREAD to null
        val present = transports.filter { hasTransport(it.first) }
        return present.singleOrNull()?.second
    }

    internal fun mapNetwork(facts: AndroidNetworkFacts?): Map<Int, String> {
        if (facts == null || !facts.stable) return emptyMap()
        val transport = facts.transport ?: return emptyMap()
        if (transport !in setOf("WIFI", "CELLULAR", "ETHERNET")) return emptyMap()
        val ipv4 = validText(facts.ipv4) ?: return emptyMap()
        val prefix = facts.prefixLength?.takeIf { it in 0..32 } ?: return emptyMap()
        val notMetered = facts.notMetered ?: return emptyMap()
        val roaming = when {
            transport != "CELLULAR" -> false
            facts.sdkInt < 28 -> return emptyMap()
            facts.notRoaming == null -> return emptyMap()
            else -> !facts.notRoaming
        }
        val cidr = ipv4Cidr(ipv4, prefix) ?: return emptyMap()
        return buildMap {
            validText(facts.gatewayMac)?.let { put(13, it) }
            validText(facts.bssid)?.let { put(14, it) }
            put(15, ipv4)
            put(16, cidr)
            put(17, transport)
            put(18, (!notMetered).toString())
            put(19, roaming.toString())
        }
    }

    internal fun map(facts: AndroidObservationFacts): Array<String?> {
        val result = arrayOfNulls<String>(SCHEMA_FIELDS.size)
        result[0] = SNAPSHOT_VERSION.toString()
        val values = mutableMapOf<Int, String>()
        validText(facts.osArch)?.let { values[2] = it }
        validText(facts.osVersion)?.let { values[3] = it }
        validText(facts.cpuModel)?.let { values[4] = it }
        validPositive(facts.cpuLogicalCount)?.let { values[5] = it.toString() }
        validPositive(facts.memoryTotalBytes)?.let { values[6] = it.toString() }
        validPositive(facts.diskTotalBytes)?.let { values[7] = it.toString() }
        validPercent(facts.memoryPercent)?.let { values[8] = it.toString() }
        validPercent(facts.diskPercent)?.let { values[9] = it.toString() }
        validCounter(facts.networkRxBytes)?.let { values[10] = it.toString() }
        validCounter(facts.networkTxBytes)?.let { values[11] = it.toString() }
        facts.uptimeSeconds?.takeIf { it >= 0 }?.let { values[12] = it.toString() }
        values.putAll(mapNetwork(facts.network))
        var mask = 0L
        values.forEach { (index, value) ->
            result[index] = value
            mask = mask or (1L shl (index - 2))
        }
        result[1] = mask.toString()
        return result
    }

    private fun ipv4Cidr(address: String, prefix: Int): String? {
        val parts = address.split('.')
        if (parts.size != 4) return null
        var raw = 0L
        for (part in parts) {
            val octet = part.toIntOrNull()?.takeIf { it in 0..255 } ?: return null
            raw = (raw shl 8) or octet.toLong()
        }
        val mask = if (prefix == 0) 0L else (0xffffffffL shl (32 - prefix)) and 0xffffffffL
        val network = raw and mask
        return "${network shr 24 and 0xff}.${network shr 16 and 0xff}." +
            "${network shr 8 and 0xff}.${network and 0xff}/$prefix"
    }
}

internal class AndroidObservabilitySource(private val context: Context) {
    fun collectSnapshot(): Array<String?>? = try {
        AndroidObservabilityMapper.map(collectFacts())
    } catch (error: Exception) {
        android.util.Log.w("AndroidObservability", "snapshot failed: ${error.message}")
        null
    }

    private fun collectFacts(): AndroidObservationFacts {
        val activity = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val memory = try {
            activity?.let { manager -> ActivityManager.MemoryInfo().also(manager::getMemoryInfo) }
        } catch (_: Exception) { null }
        val memoryTotal = memory?.totalMem?.takeIf { it > 0L }
        val memoryPercent = if (memoryTotal != null && memory.availMem in 0..memoryTotal) {
            100.0 * (memoryTotal - memory.availMem).toDouble() / memoryTotal.toDouble()
        } else null

        val stat = try { StatFs(context.filesDir.absolutePath) } catch (_: Exception) { null }
        val diskTotal = try { stat?.totalBytes?.takeIf { it > 0L } } catch (_: Exception) { null }
        val diskAvailable = try { stat?.availableBytes } catch (_: Exception) { null }
        val diskPercent = if (diskTotal != null && diskAvailable != null &&
            diskAvailable in 0..diskTotal) {
            100.0 * (diskTotal - diskAvailable).toDouble() / diskTotal.toDouble()
        } else null

        val elapsed = try { SystemClock.elapsedRealtime() } catch (_: Exception) { -1L }
        return AndroidObservationFacts(
            osArch = Build.SUPPORTED_ABIS.firstOrNull(),
            osVersion = buildOsVersion(),
            cpuModel = readCpuModel(),
            cpuLogicalCount = try { Runtime.getRuntime().availableProcessors() } catch (_: Exception) { null },
            memoryTotalBytes = memoryTotal,
            diskTotalBytes = diskTotal,
            memoryPercent = memoryPercent,
            diskPercent = diskPercent,
            networkRxBytes = try { TrafficStats.getTotalRxBytes().takeIf { it >= 0L } } catch (_: Exception) { null },
            networkTxBytes = try { TrafficStats.getTotalTxBytes().takeIf { it >= 0L } } catch (_: Exception) { null },
            uptimeSeconds = elapsed.takeIf { it >= 0L }?.let { min(it / 1000L, Int.MAX_VALUE.toLong()).toInt() },
            network = collectNetwork()
        )
    }

    private fun buildOsVersion(): String? {
        val release = Build.VERSION.RELEASE?.trim().orEmpty()
        val sdk = Build.VERSION.SDK_INT
        return when {
            release.isNotEmpty() -> "$release (SDK $sdk)"
            sdk > 0 -> "SDK $sdk"
            else -> null
        }
    }

    private fun readCpuModel(): String? {
        if (Build.VERSION.SDK_INT >= 31) {
            try { Build.SOC_MODEL.trim().takeIf { it.isNotEmpty() }?.let { return it } }
            catch (_: Exception) { }
        }
        return try {
            File("/proc/cpuinfo").useLines { lines ->
                lines.mapNotNull { line ->
                    val separator = line.indexOf(':')
                    if (separator <= 0) null else {
                        val key = line.substring(0, separator).trim()
                        if (key in setOf("Hardware", "Processor", "model name"))
                            line.substring(separator + 1).trim().takeIf { it.isNotEmpty() }
                        else null
                    }
                }.firstOrNull()
            }
        } catch (_: Exception) { null }
    }

    private fun collectNetwork(): AndroidNetworkFacts? {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return null
            val network = cm.activeNetwork ?: return null
            val caps = cm.getNetworkCapabilities(network) ?: return null
            val links = cm.getLinkProperties(network) ?: return null
            val transport = AndroidObservabilityMapper.classifyNetworkTransport(
                Build.VERSION.SDK_INT,
                caps::hasTransport
            ) ?: return null
            val address = links.linkAddresses.filter { it.address is Inet4Address }.singleOrNull()
                ?: return null
            val gatewayMac = try {
                val gateway = links.routes.mapNotNull { it.gateway }.filterIsInstance<Inet4Address>().singleOrNull()
                gateway?.hostAddress?.let(::gatewayMacFromArp)
            } catch (_: Exception) { null }
            val bssid = if (transport == "WIFI") try {
                val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                wifi?.connectionInfo?.bssid?.takeUnless { it == "02:00:00:00:00:00" }
            } catch (_: Exception) { null } else null
            AndroidNetworkFacts(
                stable = cm.activeNetwork == network,
                transport = transport,
                ipv4 = address.address.hostAddress,
                prefixLength = address.prefixLength,
                notMetered = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
                notRoaming = if (Build.VERSION.SDK_INT >= 28)
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING) else null,
                sdkInt = Build.VERSION.SDK_INT,
                gatewayMac = gatewayMac,
                bssid = bssid
            )
        } catch (_: Exception) { null }
    }

    private fun gatewayMacFromArp(gateway: String): String? = try {
        File("/proc/net/arp").useLines { lines ->
            lines.drop(1).mapNotNull { line ->
                val parts = line.trim().split(Regex("\\s+"))
                if (parts.size >= 4 && parts[0] == gateway) parts[3]
                    .takeUnless { it == "00:00:00:00:00:00" } else null
            }.firstOrNull()
        }
    } catch (_: Exception) { null }
}
