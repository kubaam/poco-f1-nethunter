package com.ambry.nhcommander

import com.ambry.nhcommander.data.CommandExecutor
import com.ambry.nhcommander.data.FixtureCommandExecutor
import com.ambry.nhcommander.domain.HackKitCatalog
import com.ambry.nhcommander.model.HackKitPhase
import com.ambry.nhcommander.ui.WorkbenchViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class HackKitTest {
    @Before
    fun setup() = Dispatchers.setMain(StandardTestDispatcher())

    @After
    fun tearDown() = Dispatchers.resetMain()

    private class RecordingExecutor(
        private val failing: Set<String> = emptySet(),
        private val base: CommandExecutor = FixtureCommandExecutor(),
    ) : CommandExecutor by base {
        val started = mutableListOf<String>()
        var onStart: suspend (String) -> Unit = {}

        override suspend fun runChroot(innerCommand: String): Result<List<String>> =
            if (innerCommand == HackKitCatalog.STATUS_COMMAND) Result.success(listOf("age/.demo_ok")) else base.runChroot(innerCommand)

        override suspend fun streamChroot(innerCommand: String, onLine: (String) -> Unit, onComplete: (Int) -> Unit) {
            val id = innerCommand.substringAfter("HK_ID='").substringBefore("'")
            started += id
            onStart(id)
            onLine("working on $id")
            onLine(if (id in failing) "HK_RESULT:FAIL exit code 1" else HackKitCatalog.RESULT_OK)
            onComplete(0)
        }
    }

    @Test
    fun catalogHasEveryToolWithScriptsAndPlainText() {
        assertEquals(75, HackKitCatalog.tools.size)
        assertEquals(listOf("AI & privacy", "Secrets", "Access", "Supply chain", "Recovery"), HackKitCatalog.categories)
        assertEquals(75, HackKitCatalog.tools.map { it.id }.toSet().size)
        HackKitCatalog.tools.forEach { tool ->
            assertTrue(tool.id, Regex("[a-z0-9-]+").matches(tool.id))
            assertTrue(tool.id, tool.url.startsWith("https://github.com/"))
            assertTrue(tool.id, listOf(tool.summary, tool.task, tool.shows, tool.next).all { it.isNotBlank() })
            assertTrue(tool.id, HackKitCatalog.installScript(tool).isNotBlank())
            assertTrue(tool.id, HackKitCatalog.starterFiles(tool).all { it.content.isNotBlank() })
            assertTrue(tool.id, HackKitCatalog.buildRunCommand(tool).contains("HK_ID='${tool.id}' bash hk.sh"))
        }
    }

    @Test
    fun downloadsArePinnedToChecksums() {
        val scripts = HackKitCatalog.tools.map { it.id to HackKitCatalog.installScript(it) }
        val downloads = scripts.flatMap { (id, text) -> text.lines().filter { "https://" in it && !it.trim().startsWith("#") }.map { id to it } }
        assertTrue(downloads.size > 20)
        downloads.forEach { (id, line) ->
            // Either a SHA-256 next to the address, or a git fetch of one exact commit.
            val exactCommit = "git -C src fetch" in line && line.endsWith(" \"\$commit\"") &&
                Regex("(?m)^commit=[0-9a-f]{40}$").containsMatchIn(scripts.first { it.first == id }.second)
            assertTrue("$id: $line", exactCommit || Regex("https://\\S+ [0-9a-f]{64}( |$)").containsMatchIn(line))
        }
    }

    @Test
    fun pythonAndNpmPackagesHaveExactVersions() {
        val lines = HackKitCatalog.tools.flatMap { HackKitCatalog.installScript(it).lines() }
        lines.filter { it.startsWith("hk_py ") }.flatMap { it.split(" ").drop(2) }.forEach { assertTrue(it, "==" in it) }
        lines.filter { it.startsWith("hk_npm ") }.flatMap { it.split(" ").drop(1) }.forEach { assertTrue(it, it.lastIndexOf('@') > 0) }
    }

    @Test
    fun categoryRunContinuesAfterFailure() = runTest {
        val executor = RecordingExecutor(failing = setOf("guardrails-ai"))
        val vm = WorkbenchViewModel(liveExecutor = executor, initialDryRun = false)
        vm.refreshAll()
        advanceUntilIdle()
        assertEquals(setOf("age"), vm.uiState.value.hackKit.passed)

        val tools = HackKitCatalog.inCategory("AI & privacy")
        vm.runHackKit(tools)
        advanceUntilIdle()

        val kit = vm.uiState.value.hackKit
        assertEquals(tools.map { it.id }, executor.started)
        assertEquals(HackKitPhase.FAILED, kit.runs["guardrails-ai"]?.phase)
        assertEquals(HackKitPhase.PASSED, kit.runs["opendp"]?.phase)
        assertEquals(listOf("working on opendp"), kit.runs["opendp"]?.lines)
        assertFalse("guardrails-ai" in kit.passed)
        assertFalse(vm.uiState.value.busy)
        assertTrue(vm.uiState.value.bannerMessage.orEmpty().contains("Guardrails AI"))
    }

    @Test
    fun switchingDemoModeKeepsTheQueueOnItsExecutor() = runTest {
        val live = RecordingExecutor()
        val fixture = RecordingExecutor()
        val vm = WorkbenchViewModel(liveExecutor = live, fixtureExecutor = fixture, initialDryRun = false)
        vm.toggleDemoFixtureMode(true)
        advanceUntilIdle()
        fixture.onStart = { vm.toggleDemoFixtureMode(false) }

        vm.runHackKit(HackKitCatalog.tools.take(3))
        advanceUntilIdle()
        assertEquals(3, fixture.started.size)
        assertTrue(live.started.isEmpty())
    }

    @Test
    fun stopEndsTheQueueWithoutPassingAnything() = runTest {
        val executor = RecordingExecutor()
        val vm = WorkbenchViewModel(liveExecutor = executor, initialDryRun = false)
        vm.refreshAll()
        advanceUntilIdle()
        executor.onStart = { vm.stopActiveCommand(); delay(1) }

        val tools = HackKitCatalog.inCategory("Secrets").take(3)
        vm.runHackKit(tools)
        advanceUntilIdle()

        val kit = vm.uiState.value.hackKit
        assertEquals(listOf(tools[0].id), executor.started)
        assertEquals(mapOf(tools[0].id to HackKitPhase.FAILED), kit.runs.mapValues { it.value.phase })
        assertFalse(kit.running)
        assertFalse(vm.uiState.value.busy)
    }

    @Test
    fun previewStartsNothing() = runTest {
        val executor = RecordingExecutor()
        val vm = WorkbenchViewModel(liveExecutor = executor, initialDryRun = true)
        vm.runHackKit(HackKitCatalog.tools.take(1))
        advanceUntilIdle()
        assertTrue(executor.started.isEmpty())
        assertEquals(HackKitPhase.PREVIEW, vm.uiState.value.hackKit.runs["presidio"]?.phase)
    }

    @Test
    fun missingChrootStartsNothing() = runTest {
        val executor = RecordingExecutor()
        val vm = WorkbenchViewModel(liveExecutor = executor, initialDryRun = false)
        vm.runHackKit(HackKitCatalog.tools.take(1))
        advanceUntilIdle()
        assertTrue(executor.started.isEmpty())
        assertTrue(vm.uiState.value.bannerMessage.orEmpty().contains("Kali chroot"))
    }
}
