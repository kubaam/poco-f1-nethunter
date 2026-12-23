package com.ambry.nhcommander

import com.ambry.nhcommander.data.CommandExecutor
import com.ambry.nhcommander.data.FixtureCommandExecutor
import com.ambry.nhcommander.domain.CommandSanitizer
import com.ambry.nhcommander.model.AuditDecision
import com.ambry.nhcommander.model.WirelessNetworkSummary
import com.ambry.nhcommander.ui.WorkbenchViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class ArsenalTest {
    @Before fun setup() = Dispatchers.setMain(StandardTestDispatcher())
    @After fun tearDown() = Dispatchers.resetMain()

    private val target = WirelessNetworkSummary(
        ssid = "HomeNet", bssid = "AA:BB:CC:DD:EE:FF", channel = "6", signal = "-40 dBm",
        securityPosture = "WPA2", legacyRisk = false,
    )

    private class RecExec(val hang: Boolean = false, base: CommandExecutor = FixtureCommandExecutor()) : CommandExecutor by base {
        val streamed = mutableListOf<String>()
        override suspend fun streamChroot(innerCommand: String, onLine: (String) -> Unit, onComplete: (Int) -> Unit) {
            streamed += innerCommand
            onLine("output")
            if (hang) awaitCancellation() else onComplete(0)
        }
    }

    @Test
    fun buildersSanitizeTargetsAndRefuseBadInput() {
        val deauth = CommandSanitizer.buildDeauth("wlan1", "AA:BB:CC:DD:EE:FF", "6")!!
        assertTrue(deauth, deauth.contains("aireplay-ng --deauth 0 -a 'aa:bb:cc:dd:ee:ff' 'wlan1'"))
        assertTrue(deauth, deauth.contains("set channel 6"))
        assertNull(CommandSanitizer.buildDeauth("wlan1", "not-a-bssid", "6"))
        assertNull(CommandSanitizer.buildDeauth("wlan1; rm -rf /", "AA:BB:CC:DD:EE:FF", "6"))
        assertNull(CommandSanitizer.buildHandshakeCapture("wlan1", "AA:BB:CC:DD:EE:FF", "abc"))
        assertTrue(CommandSanitizer.buildBeaconFlood("wlan1", "")!!.contains("mdk4 'wlan1' b"))
        val ent = CommandSanitizer.buildEnterpriseCatch("wlan1", "Corp/Guest", "6")!!
        assertTrue(ent, ent.contains("hostapd-wpe") && ent.contains("SSID='Corp/Guest'"))
        assertNull(CommandSanitizer.buildEnterpriseCatch("wlan1; id", "Corp", "6"))
        val rogue = CommandSanitizer.buildRogueAp("wlan1", "Home", "6")!!
        assertTrue(rogue, rogue.contains("hostapd /tmp/nh_hostapd.conf") && rogue.contains("SSID='Home'"))
        assertNull(CommandSanitizer.sanitizeChannel("300"))
        assertEquals(6, CommandSanitizer.sanitizeChannel("6"))
        assertNull(CommandSanitizer.sanitizeBssid("gg:bb:cc:dd:ee:ff"))
    }

    @Test
    fun previewRunsNothingAndRecordsPreview() = runTest {
        val exec = RecExec()
        val vm = WorkbenchViewModel(liveExecutor = exec, initialDryRun = true, utcNow = { "t" })
        vm.selectArsenalTarget(target)
        vm.runDeauth()
        advanceUntilIdle()
        assertTrue(exec.streamed.isEmpty())
        assertNull(vm.uiState.value.arsenalRunning)
        assertEquals(AuditDecision.PREVIEWED, vm.uiState.value.auditEntries.first().decision)
    }

    @Test
    fun liveAttackNeedsMonitorThenTarget() = runTest {
        val exec = RecExec()
        val vm = WorkbenchViewModel(liveExecutor = exec, initialDryRun = false, utcNow = { "t" })
        vm.selectArsenalTarget(target)
        vm.runDeauth() // monitor still off
        advanceUntilIdle()
        assertTrue(exec.streamed.isEmpty())
        assertTrue(vm.uiState.value.bannerMessage.orEmpty().contains("Monitor"))

        val noTarget = WorkbenchViewModel(liveExecutor = RecExec(), initialDryRun = false, utcNow = { "t" })
        noTarget.armMonitor(true)
        advanceUntilIdle()
        noTarget.runDeauth()
        advanceUntilIdle()
        assertTrue(noTarget.uiState.value.bannerMessage.orEmpty().contains("target"))
    }

    @Test
    fun stopEndsARunningAttack() = runTest {
        val exec = RecExec(hang = true)
        val vm = WorkbenchViewModel(liveExecutor = exec, initialDryRun = false, utcNow = { "t" })
        vm.armMonitor(true)
        vm.selectArsenalTarget(target)
        advanceUntilIdle()
        vm.runDeauth()
        advanceUntilIdle()
        assertEquals("deauth", vm.uiState.value.arsenalRunning)
        assertEquals(1, exec.streamed.size)

        vm.stopActiveCommand()
        advanceUntilIdle()
        assertNull(vm.uiState.value.arsenalRunning)
        assertFalse(vm.uiState.value.busy)
    }
}
