package com.deviceagent

import android.os.BatteryManager
import org.junit.Assert.assertArrayEquals
import org.junit.Test

class AndroidMoleObservabilityTest {
    @Test
    fun batteryZeroAndMissingAreDifferent() {
        assertArrayEquals(
            intArrayOf(1, 1, 2, 1, 1),
            AndroidMoleMapper.power(true, 0, 0, 100, BatteryManager.BATTERY_HEALTH_GOOD)
        )
        assertArrayEquals(intArrayOf(1, 4, 0, 0, 0), AndroidMoleMapper.power(true, null, 0, 0, null))
        assertArrayEquals(intArrayOf(1, 1, 3, 5, 0), AndroidMoleMapper.power(false, 0, 0, 100, 1))
        assertArrayEquals(
            intArrayOf(1, 1, 1, 4, 2),
            AndroidMoleMapper.power(true, BatteryManager.BATTERY_PLUGGED_USB, 4, 5, BatteryManager.BATTERY_HEALTH_DEAD)
        )
    }

    @Test
    fun darkScreenDoesNotProveAnUnlockedSession() {
        assertArrayEquals(intArrayOf(1, 4, 0), AndroidMoleMapper.desktop(interactive = false, locked = false))
        assertArrayEquals(intArrayOf(1, 1, 1), AndroidMoleMapper.desktop(interactive = false, locked = true))
        assertArrayEquals(intArrayOf(1, 1, 2), AndroidMoleMapper.desktop(interactive = true, locked = false))
    }
}
