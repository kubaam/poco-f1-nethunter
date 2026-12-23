package com.ambry.nhcommander

import com.ambry.nhcommander.data.FixtureCommandExecutor
import com.ambry.nhcommander.domain.AdapterRegistry
import com.ambry.nhcommander.model.AuditDecision
import com.ambry.nhcommander.model.ExecutionMode
import com.ambry.nhcommander.model.Provenance
import com.ambry.nhcommander.model.WorkbenchTab
import com.ambry.nhcommander.ui.WorkbenchViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class WorkbenchViewModelTest {
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setup() {
        Dispatchers.setMain(dispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun allowsArbitraryValidTargetAndBlocksInvalidSyntax() = runTest {
        val vm = WorkbenchViewModel(
            liveExecutor = FixtureCommandExecutor(),
            fixtureExecutor = FixtureCommandExecutor(),
            utcNow = { "2026-12-22T00:00:00Z" },
        )
        vm.refreshAll()
        advanceUntilIdle()

        val tlsCheck = vm.uiState.value.checks.first { it.id == "tls_posture" }

        vm.updateTargetInput("10.99.99.99")
        vm.executeGuidedCheck(tlsCheck)
        advanceUntilIdle()

        val allowed = vm.uiState.value.auditEntries.first()
        assertEquals(AuditDecision.PREVIEWED, allowed.decision)
        assertEquals("10.99.99.99", allowed.target)

        vm.updateTargetInput("10.99.99.99;id")
        vm.executeGuidedCheck(tlsCheck)
        advanceUntilIdle()

        val blocked = vm.uiState.value.auditEntries.first()
        assertEquals(AuditDecision.BLOCKED, blocked.decision)
        assertEquals("10.99.99.99;id", blocked.target)
    }

    @Test
    fun oneTapFullAssessmentProducesRealScoreAndFindings() = runTest {
        val vm = WorkbenchViewModel(
            liveExecutor = FixtureCommandExecutor(),
            fixtureExecutor = FixtureCommandExecutor(),
            utcNow = { "2026-12-22T00:00:00Z" },
            initialDryRun = false,
        )
        vm.toggleDemoFixtureMode(true)
        advanceUntilIdle()

        vm.runOneTapFullAssessment()
        advanceUntilIdle()

        assertEquals(WorkbenchTab.REPORTS, vm.uiState.value.activeTab)
        assertNotNull(vm.uiState.value.pipelineResult)
        assertTrue(vm.uiState.value.securityScore in 10..100)
        assertTrue(vm.uiState.value.checkOutcomes.containsKey("wifi_inventory"))
    }

    @Test
    fun dryRunPreviewsWithoutMutatingAndPipelineNavigatesToReports() = runTest {
        val vm = WorkbenchViewModel(
            liveExecutor = FixtureCommandExecutor(),
            fixtureExecutor = FixtureCommandExecutor(),
            utcNow = { "2026-12-22T00:00:00Z" },
        )
        vm.refreshAll()
        advanceUntilIdle()

        assertEquals(Provenance.MOCKED_FIXTURE, vm.uiState.value.readiness.provenance)
        assertTrue(vm.uiState.value.dryRunMode)

        val tlsCheck = vm.uiState.value.checks.first { it.id == "tls_posture" }
        vm.executeGuidedCheck(tlsCheck, forceDryRun = true)
        advanceUntilIdle()

        val previewEntry = vm.uiState.value.auditEntries.first()
        assertEquals(AuditDecision.PREVIEWED, previewEntry.decision)
        assertEquals(ExecutionMode.DRY_RUN, previewEntry.mode)

        vm.runAssessmentPipeline(includeImported = true)
        advanceUntilIdle()

        assertEquals(WorkbenchTab.REPORTS, vm.uiState.value.activeTab)
        assertNotNull(vm.uiState.value.pipelineResult)
        assertTrue(vm.uiState.value.pipelineResult!!.findings.isNotEmpty())
    }

    @Test
    fun adapterVerificationDetectsChecksumMismatchAndGracefulFallback() {
        val spec = AdapterRegistry.pinnedAdapters.first()
        val fallback = AdapterRegistry.verifyAdapter(spec, binaryPresent = false)
        assertEquals("FALLBACK_ACTIVE", fallback.stateLabel)

        val mismatch = AdapterRegistry.verifyAdapter(spec, binaryPresent = true, stagedArchiveBytes = "tampered".toByteArray())
        assertEquals("CHECKSUM_MISMATCH", mismatch.stateLabel)
    }

    @Test
    fun inMemoryInventoryStoreTracksBaselineDriftLifecycle() {
        val store = com.ambry.nhcommander.data.InMemoryInventoryStore()
        val now = "2026-12-22T00:00:00Z"

        // 1. First observation -> new
        val (assets1, counts1) = store.upsertObservations(
            transport = "wifi",
            observations = listOf(
                com.ambry.nhcommander.data.ObservedAssetInput("HomeNet (AA:BB:CC:DD:EE:01)", "pass", "pass|CCMP|SAE", "Ch 36"),
                com.ambry.nhcommander.data.ObservedAssetInput("GuestNet (AA:BB:CC:DD:EE:02)", "warn", "warn|TKIP", "Ch 6"),
            ),
            authorizationNoteId = null,
            nowUtc = now,
        )
        assertEquals(2, assets1.size)
        assertEquals(2, counts1["new"])

        // 2. Second observation: GuestNet disappears -> marked missing
        val (_, counts2) = store.upsertObservations(
            transport = "wifi",
            observations = listOf(
                com.ambry.nhcommander.data.ObservedAssetInput("HomeNet (AA:BB:CC:DD:EE:01)", "pass", "pass|CCMP|SAE", "Ch 36"),
            ),
            authorizationNoteId = null,
            nowUtc = now,
            markMissing = true,
        )
        assertEquals(1, counts2["unchanged"])
        assertEquals(1, counts2["missing"])

        // 3. Third observation: HomeNet posture changes -> drifted
        val (_, counts3) = store.upsertObservations(
            transport = "wifi",
            observations = listOf(
                com.ambry.nhcommander.data.ObservedAssetInput("HomeNet (AA:BB:CC:DD:EE:01)", "warn", "warn|CCMP", "Ch 36"),
            ),
            authorizationNoteId = null,
            nowUtc = now,
            markMissing = false,
        )
        assertEquals(1, counts3["drifted"])

        val scope = store.createScopeNote("tester", "test-lab", "10.10.10.0/24", now)
        assertEquals("tester", scope.operatorName)
        assertEquals(1, store.listScopeNotes().size)
    }

    @Test
    fun circuitBreakerTripsAndRecoversCorrectly() {
        val cb = com.ambry.nhcommander.domain.InterfaceCircuitBreaker(threshold = 2, cooldownMs = 100L)
        assertEquals(false, cb.isOpen("wlan0"))
        cb.recordFault("wlan0")
        assertEquals(false, cb.isOpen("wlan0"))
        cb.recordFault("wlan0")
        assertEquals(true, cb.isOpen("wlan0"))
        cb.recordSuccess("wlan0")
        assertEquals(false, cb.isOpen("wlan0"))
    }

    @Test
    fun uiModeAndTransportFilterMutations() = runTest {
        val vm = WorkbenchViewModel(
            liveExecutor = FixtureCommandExecutor(),
            fixtureExecutor = FixtureCommandExecutor(),
        )
        vm.toggleUiMode(com.ambry.nhcommander.model.UiMode.EXPERT)
        assertEquals(com.ambry.nhcommander.model.UiMode.EXPERT, vm.uiState.value.uiMode)

        vm.setAssetTransportFilter("wifi")
        assertEquals("wifi", vm.uiState.value.assetTransportFilter)

        vm.toggleOptInLabRf(true)
        assertEquals(true, vm.uiState.value.optInLabRf)
    }

    @Test
    fun newBssidForKnownSsidIsReportedAsDrift() = runTest {
        val store = com.ambry.nhcommander.data.InMemoryInventoryStore()
        store.upsertObservations(
            "wifi",
            listOf(com.ambry.nhcommander.data.ObservedAssetInput("Guest-Open (aa:aa:aa:aa:aa:aa)", "warn", "x", "x")),
            null,
            "2026-12-21T00:00:00Z",
        )
        val vm = WorkbenchViewModel(
            liveExecutor = FixtureCommandExecutor(),
            fixtureExecutor = FixtureCommandExecutor(),
            inventoryStore = store,
        )
        fun driftAssets() = vm.uiState.value.pipelineResult!!.findings.filter { it.ruleId == "WIFI-BSSID-DRIFT" }.map { it.asset }

        vm.runOneTapFullAssessment()
        advanceUntilIdle()
        assertEquals(listOf("wifi:Guest-Open (66:77:88:99:aa:bb)"), driftAssets())

        vm.runOneTapFullAssessment()
        advanceUntilIdle()
        assertTrue(driftAssets().isEmpty())
    }

    @Test
    fun autoMonitorCycleKeepsCurrentTab() = runTest {
        val vm = WorkbenchViewModel(
            liveExecutor = FixtureCommandExecutor(),
            fixtureExecutor = FixtureCommandExecutor(),
        )
        val tabBefore = vm.uiState.value.activeTab
        vm.startAutoMonitor(cadenceSec = 45)
        testScheduler.runCurrent()
        vm.stopAutoMonitor() // before the asserts: a running loop would hang runTest
        assertNotNull(vm.uiState.value.pipelineResult)
        assertEquals(tabBefore, vm.uiState.value.activeTab)
    }

    @Test
    fun netHunterQuickControlsAndGuidedChecksWorkInOneTap() = runTest {
        val vm = WorkbenchViewModel(
            liveExecutor = FixtureCommandExecutor(),
            fixtureExecutor = FixtureCommandExecutor(),
            utcNow = { "2026-12-23T00:00:00Z" },
            initialDryRun = false,
        )
        vm.refreshAll()
        advanceUntilIdle()

        assertEquals(28, vm.uiState.value.readiness.installedToolsCount)

        vm.toggleKexDesktop(true)
        advanceUntilIdle()
        assertTrue(vm.uiState.value.readiness.kexRunning)

        vm.controlService("ssh", true)
        advanceUntilIdle()
        assertEquals(AuditDecision.COMPLETED, vm.uiState.value.auditEntries.first().decision)

        val chrootCheck = vm.uiState.value.checks.first { it.id == "nh_chroot_tools" }
        vm.executeGuidedCheck(chrootCheck, forceDryRun = false)
        advanceUntilIdle()
        assertEquals("PASSED", vm.uiState.value.checkOutcomes["nh_chroot_tools"]?.status)
    }
}
