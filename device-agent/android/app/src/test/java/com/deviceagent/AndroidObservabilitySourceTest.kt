package com.deviceagent

import android.net.NetworkCapabilities
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidObservabilitySourceTest {
    private fun value(snapshot: Array<String?>, name: String): String? =
        snapshot[AndroidObservabilityMapper.SCHEMA_FIELDS.indexOf(name)]

    @Test
    fun schemaGoldenIsStable() {
        assertEquals(AndroidObservabilityMapper.SCHEMA_GOLDEN,
            AndroidObservabilityMapper.SCHEMA_FIELDS.joinToString(","))
        assertArrayEquals(arrayOf(
            "version", "presence_mask", "os_arch", "os_version", "cpu_model",
            "cpu_logical_count", "memory_total_bytes", "disk_total_bytes",
            "memory_percent", "disk_percent", "network_rx_bytes", "network_tx_bytes",
            "uptime_seconds", "gateway_mac", "bssid", "lan_ip", "lan_cidr",
            "network_type", "is_metered", "is_roaming"
        ), AndroidObservabilityMapper.SCHEMA_FIELDS)
    }

    @Test
    fun transportClassificationRequiresOneSupportedTransportAcrossSdk34Set() {
        fun classify(vararg transports: Int): String? {
            val present = transports.toSet()
            return AndroidObservabilityMapper.classifyNetworkTransport(34, present::contains)
        }

        assertEquals("WIFI", classify(NetworkCapabilities.TRANSPORT_WIFI))
        assertEquals("CELLULAR", classify(NetworkCapabilities.TRANSPORT_CELLULAR))
        assertEquals("ETHERNET", classify(NetworkCapabilities.TRANSPORT_ETHERNET))
        val unsupported = listOf(
            NetworkCapabilities.TRANSPORT_BLUETOOTH,
            NetworkCapabilities.TRANSPORT_VPN,
            NetworkCapabilities.TRANSPORT_WIFI_AWARE,
            NetworkCapabilities.TRANSPORT_LOWPAN,
            NetworkCapabilities.TRANSPORT_USB,
            NetworkCapabilities.TRANSPORT_THREAD
        )
        unsupported.forEach { extra ->
            assertNull("unsupported-only transport $extra", classify(extra))
            assertNull("WIFI plus transport $extra", classify(NetworkCapabilities.TRANSPORT_WIFI, extra))
            assertNull("ETHERNET plus transport $extra", classify(NetworkCapabilities.TRANSPORT_ETHERNET, extra))
        }
        assertNull(classify(NetworkCapabilities.TRANSPORT_WIFI, NetworkCapabilities.TRANSPORT_CELLULAR))
        assertNull(classify())
    }

    @Test
    fun legalZerosRemainPresentAndInvalidValuesAreAbsent() {
        val snapshot = AndroidObservabilityMapper.map(AndroidObservationFacts(
            cpuLogicalCount = 0,
            memoryTotalBytes = -1,
            diskTotalBytes = 10,
            memoryPercent = 0.0,
            diskPercent = Double.NaN,
            networkRxBytes = 0,
            networkTxBytes = -1,
            uptimeSeconds = 0
        ))
        assertEquals("0.0", value(snapshot, "memory_percent"))
        assertEquals("0", value(snapshot, "network_rx_bytes"))
        assertEquals("0", value(snapshot, "uptime_seconds"))
        assertNull(value(snapshot, "cpu_logical_count"))
        assertNull(value(snapshot, "memory_total_bytes"))
        assertNull(value(snapshot, "disk_percent"))
        assertNull(value(snapshot, "network_tx_bytes"))
    }

    @Test
    fun api24CellularRoamingIsUnknownAndDropsWholeNetwork() {
        val mapped = AndroidObservabilityMapper.mapNetwork(AndroidNetworkFacts(
            true, "CELLULAR", "10.0.0.2", 24, false, null, 24
        ))
        assertTrue(mapped.isEmpty())
    }

    @Test
    fun api28CellularUsesNotRoamingAndPreservesFalseMetered() {
        val snapshot = AndroidObservabilityMapper.map(AndroidObservationFacts(network =
            AndroidNetworkFacts(true, "CELLULAR", "10.0.0.2", 24, true, true, 28)))
        assertEquals("10.0.0.0/24", value(snapshot, "lan_cidr"))
        assertEquals("false", value(snapshot, "is_metered"))
        assertEquals("false", value(snapshot, "is_roaming"))
    }

    @Test
    fun nonCellularRoamingIsKnownFalseAndOptionalPermissionFailureDoesNotDropCore() {
        val snapshot = AndroidObservabilityMapper.map(AndroidObservationFacts(network =
            AndroidNetworkFacts(true, "WIFI", "192.168.7.17", 24, false, null, 34,
                gatewayMac = null, bssid = null)))
        assertEquals("WIFI", value(snapshot, "network_type"))
        assertEquals("true", value(snapshot, "is_metered"))
        assertEquals("false", value(snapshot, "is_roaming"))
        assertNull(value(snapshot, "gateway_mac"))
        assertNull(value(snapshot, "bssid"))
    }

    @Test
    fun staleIdentityUnknownAndAmbiguousTransportDropWholeNetwork() {
        for (facts in listOf(
            AndroidNetworkFacts(false, "WIFI", "192.168.1.2", 24, true, true, 34),
            AndroidNetworkFacts(true, null, "192.168.1.2", 24, true, true, 34),
            AndroidNetworkFacts(true, "NET_UNKNOWN", "192.168.1.2", 24, true, true, 34),
            AndroidNetworkFacts(true, "WIFI", null, 24, true, true, 34),
            AndroidNetworkFacts(true, "WIFI", "192.168.1.2", 24, null, true, 34)
        )) {
            assertTrue(AndroidObservabilityMapper.mapNetwork(facts).isEmpty())
        }
    }

    @Test
    fun presenceMaskDoesNotInventMissingBooleanFalse() {
        val snapshot = AndroidObservabilityMapper.map(AndroidObservationFacts(network =
            AndroidNetworkFacts(true, "CELLULAR", "10.1.2.3", 24, false, null, 27)))
        assertNull(value(snapshot, "network_type"))
        assertNull(value(snapshot, "is_metered"))
        assertNull(value(snapshot, "is_roaming"))
        val mask = snapshot[1]!!.toLong()
        assertFalse(mask and (1L shl (18 - 2)) != 0L)
        assertFalse(mask and (1L shl (19 - 2)) != 0L)
    }
}
