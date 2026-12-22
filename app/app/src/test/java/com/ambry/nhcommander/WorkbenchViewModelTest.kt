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
    fun blocksOutOfScopeTargetAndRecordsAuditEntry() = runTest {
        val vm = WorkbenchViewModel(
            liveExecutor = FixtureCommandExecutor(),
            fixtureExecutor = FixtureCommandExecutor(),
            utcNow = { "2026-12-22T00:00:00Z" },
        )
        vm.refreshAll()
        advanceUntilIdle()

        vm.updateTargetInput("10.99.99.99")
        val tlsCheck = vm.uiState.value.checks.first { it.id == "tls_posture" }
        vm.executeGuidedCheck(tlsCheck)
        advanceUntilIdle()

        val latest = vm.uiState.value.auditEntries.first()
        assertEquals(AuditDecision.BLOCKED, latest.decision)
        assertEquals("10.99.99.99", latest.target)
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
}
