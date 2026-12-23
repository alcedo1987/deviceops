package com.deviceagent

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.PowerManager
import java.io.File

// Only the enum values declared by the versioned native bridge cross JNI.
internal object AndroidMoleMapper {
    private const val BRIDGE_VERSION = 1
    const val AVAILABLE = 1
    const val UNSUPPORTED = 2
    const val PERMISSION_DENIED = 3
    const val TEMPORARILY_UNAVAILABLE = 4

    internal fun powerAvailability(state: Int): IntArray = intArrayOf(BRIDGE_VERSION, state, 0, 0, 0)

    internal fun desktopAvailability(state: Int): IntArray = intArrayOf(BRIDGE_VERSION, state, 0)

    internal fun power(present: Boolean?, plugged: Int?, level: Int?, scale: Int?, health: Int?): IntArray {
        val externalMask = BatteryManager.BATTERY_PLUGGED_AC or BatteryManager.BATTERY_PLUGGED_USB or
            BatteryManager.BATTERY_PLUGGED_WIRELESS or BatteryManager.BATTERY_PLUGGED_DOCK
        val source = when {
            plugged != null && plugged > 0 && (plugged and externalMask) == plugged -> 1
            plugged == 0 && present == true -> 2
            plugged != null -> 3
            else -> 0
        }
        val percent = if (present == true && scale != null && scale > 0 && level != null && level in 0..scale) {
            (100L * level / scale).toInt()
        } else null
        val bucket = when {
            present == false -> 5
            percent == null -> 0
            percent < 20 -> 1
            percent < 50 -> 2
            percent < 80 -> 3
            else -> 4
        }
        val batteryHealth = if (present != true) 0 else when (health) {
            null -> 0
            BatteryManager.BATTERY_HEALTH_GOOD -> 1
            BatteryManager.BATTERY_HEALTH_OVERHEAT, BatteryManager.BATTERY_HEALTH_DEAD,
            BatteryManager.BATTERY_HEALTH_OVER_VOLTAGE, BatteryManager.BATTERY_HEALTH_UNSPECIFIED_FAILURE,
            BatteryManager.BATTERY_HEALTH_COLD -> 2
            else -> 3
        }
        if (source == 0 && bucket == 0 && batteryHealth == 0) {
            return powerAvailability(TEMPORARILY_UNAVAILABLE)
        }
        return intArrayOf(BRIDGE_VERSION, AVAILABLE, source, bucket, batteryHealth)
    }

    internal fun desktop(interactive: Boolean, locked: Boolean): IntArray = when {
        locked -> intArrayOf(BRIDGE_VERSION, AVAILABLE, 1)
        interactive -> intArrayOf(BRIDGE_VERSION, AVAILABLE, 2)
        else -> desktopAvailability(TEMPORARILY_UNAVAILABLE)
    }
}

internal class AndroidMoleObservability(private val context: Context) {
    fun powerSnapshot(): IntArray = try {
        val battery = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        if (battery == null) {
            AndroidMoleMapper.powerAvailability(AndroidMoleMapper.TEMPORARILY_UNAVAILABLE)
        } else {
            fun Intent.field(key: String): Int? = if (hasExtra(key)) getIntExtra(key, -1).takeIf { it >= 0 } else null
            AndroidMoleMapper.power(
                battery.takeIf { it.hasExtra(BatteryManager.EXTRA_PRESENT) }
                    ?.getBooleanExtra(BatteryManager.EXTRA_PRESENT, false),
                battery.field(BatteryManager.EXTRA_PLUGGED), battery.field(BatteryManager.EXTRA_LEVEL),
                battery.field(BatteryManager.EXTRA_SCALE), battery.field(BatteryManager.EXTRA_HEALTH)
            )
        }
    } catch (_: SecurityException) {
        AndroidMoleMapper.powerAvailability(AndroidMoleMapper.PERMISSION_DENIED)
    } catch (_: RuntimeException) {
        AndroidMoleMapper.powerAvailability(AndroidMoleMapper.TEMPORARILY_UNAVAILABLE)
    }

    fun desktopSnapshot(): IntArray = try {
        val power = context.getSystemService(PowerManager::class.java)
        val keyguard = context.getSystemService(KeyguardManager::class.java)
        if (power == null || keyguard == null) {
            AndroidMoleMapper.desktopAvailability(AndroidMoleMapper.UNSUPPORTED)
        } else {
            AndroidMoleMapper.desktop(power.isInteractive, keyguard.isDeviceLocked || keyguard.isKeyguardLocked)
        }
    } catch (_: SecurityException) {
        AndroidMoleMapper.desktopAvailability(AndroidMoleMapper.PERMISSION_DENIED)
    } catch (_: RuntimeException) {
        AndroidMoleMapper.desktopAvailability(AndroidMoleMapper.TEMPORARILY_UNAVAILABLE)
    }

    companion object {
        fun locallyEnabled(filesDir: File): Boolean = runCatching {
            val provision = File(filesDir.canonicalFile, "mole.enabled")
            val value = TerminalFileHttpsTransport.readProtected(provision, 2, key = true)
            value.contentEquals(byteArrayOf('1'.code.toByte())) ||
                value.contentEquals(byteArrayOf('1'.code.toByte(), '\n'.code.toByte()))
        }.getOrDefault(false)
    }
}
