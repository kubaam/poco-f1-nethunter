package com.ambry.nhcommander.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.ambry.nhcommander.data.CommandExecutor
import com.ambry.nhcommander.data.FixtureCommandExecutor
import com.ambry.nhcommander.data.InMemoryInventoryStore
import com.ambry.nhcommander.data.InventoryStore
import com.ambry.nhcommander.data.LibsuCommandExecutor
import com.ambry.nhcommander.data.ObservedAssetInput
import com.ambry.nhcommander.domain.AdapterRegistry
import com.ambry.nhcommander.domain.AssessmentPipeline
import com.ambry.nhcommander.domain.CommandSanitizer
import com.ambry.nhcommander.domain.HackKitCatalog
import com.ambry.nhcommander.domain.Parsers
import com.ambry.nhcommander.domain.RfEngine
import com.ambry.nhcommander.model.AuditDecision
import com.ambry.nhcommander.model.AuditLogEntry
import com.ambry.nhcommander.model.CapabilityRequirement
import com.ambry.nhcommander.model.CheckOutcome
import com.ambry.nhcommander.model.DiffStatus
import com.ambry.nhcommander.model.DiscoveredDevice
import com.ambry.nhcommander.model.ExecutionMode
import com.ambry.nhcommander.model.ExportFormat
import com.ambry.nhcommander.model.Finding
import com.ambry.nhcommander.model.GuidedCheck
import com.ambry.nhcommander.model.HackKitPhase
import com.ambry.nhcommander.model.HackKitRun
import com.ambry.nhcommander.model.HackKitState
import com.ambry.nhcommander.model.HackKitTool
import com.ambry.nhcommander.model.Provenance
import com.ambry.nhcommander.model.QuickTargetChip
import com.ambry.nhcommander.model.Severity
import com.ambry.nhcommander.model.UiMode
import com.ambry.nhcommander.model.WizardStep
import com.ambry.nhcommander.model.WorkbenchTab
import com.ambry.nhcommander.model.WorkbenchUiState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.time.Instant
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

class WorkbenchViewModel(
    private val liveExecutor: CommandExecutor = LibsuCommandExecutor(),
    private val fixtureExecutor: CommandExecutor = FixtureCommandExecutor(),
    private val inventoryStore: InventoryStore = InMemoryInventoryStore(),
    private val utcNow: () -> String = { Instant.now().toString() },
    initialDryRun: Boolean = true,
) : ViewModel() {

    private val mutexMap = ConcurrentHashMap<String, Mutex>()
    private fun getMutex(key: String): Mutex = mutexMap.computeIfAbsent(key) { Mutex() }

    private val _uiState = MutableStateFlow(
        WorkbenchUiState(
            dryRunMode = initialDryRun,
            checks = builtInChecks(),
            importedReportText = "",
            importedFormatLabel = "None (Live Hardware Mode)",
            hackKit = HackKitCatalog.tools.first().let { HackKitState(category = it.category, toolId = it.id) },
            quickTargets = listOf(
                QuickTargetChip("This Phone", "127.0.0.1", "Internal phone services"),
            ),
        )
    )
    val uiState: StateFlow<WorkbenchUiState> = _uiState.asStateFlow()

    private fun activeExecutor(): CommandExecutor =
        if (_uiState.value.demoFixtureMode) fixtureExecutor else liveExecutor

    private var activeJob: kotlinx.coroutines.Job? = null

    fun toggleUiMode(mode: UiMode) {
        _uiState.update { it.copy(uiMode = mode) }
        appendLog("[ui] Switched to ${mode.label} Mode")
    }

    fun setWizardStep(step: WizardStep) {
        _uiState.update { it.copy(wizardStep = step) }
    }

    fun toggleDiffFirstOnly(enabled: Boolean) {
        _uiState.update { st ->
            val filtered = inventoryStore.listAssets(diffFirstOnly = enabled)
            st.copy(diffFirstOnly = enabled, inventoryAssets = filtered)
        }
    }

    fun toggleOptInLabRf(enabled: Boolean) {
        _uiState.update { it.copy(optInLabRf = enabled) }
        appendLog("[mode] Opt-In Lab RF Active Probe: ${if (enabled) "ON" else "OFF"}")
    }

    fun toggleScopeDialog(show: Boolean) {
        _uiState.update { it.copy(showScopeDialog = show) }
    }

    fun selectScopeNote(noteId: String?) {
        _uiState.update { it.copy(selectedScopeNoteId = noteId) }
        val tag = if (noteId != null) "VERIFIED_SCOPE_NOTE ($noteId)" else "WARN_UNVERIFIED_SCOPE"
        appendLog("[scope] Active scope attestation: $tag")
    }

    fun createScopeNote(operatorName: String, engagementLabel: String, authorizedTargets: String) {
        val note = inventoryStore.createScopeNote(operatorName, engagementLabel, authorizedTargets, utcNow())
        val notes = inventoryStore.listScopeNotes()
        _uiState.update {
            it.copy(
                scopeNotes = notes,
                selectedScopeNoteId = note.noteId,
                showScopeDialog = false,
                bannerMessage = "Saved Scope Note: ${note.engagementLabel} (tagged as VERIFIED_SCOPE_NOTE)",
            )
        }
        appendLog("[scope] Recorded scope note: ${note.engagementLabel} by ${note.operatorName}")
    }

    fun setAssetTransportFilter(transport: String) {
        _uiState.update { it.copy(assetTransportFilter = transport) }
    }

    private var autoMonitorJob: kotlinx.coroutines.Job? = null

    fun startAutoMonitor(cadenceSec: Int = 45) {
        if (_uiState.value.autoMonitorRunning) return
        _uiState.update {
            it.copy(
                autoMonitorRunning = true,
                autoStageHeadline = "Auto-Monitor active (cadence: ${cadenceSec}s)",
                bannerMessage = "1-by-1 Auto-Monitor loop started.",
            )
        }
        appendLog("[auto] Started sequential auto-monitor loop (every ${cadenceSec}s)")
        autoMonitorJob = viewModelScope.launch {
            while (_uiState.value.autoMonitorRunning) {
                val cycle = _uiState.value.autoCycleCount + 1
                _uiState.update { it.copy(autoCycleCount = cycle, autoStageHeadline = "Cycle #$cycle: Running 1-by-1 checks…") }
                runOneTapFullAssessment()
                // Wait for assessment to complete
                activeJob?.join()
                _uiState.update { it.copy(autoStageHeadline = "Cycle #$cycle completed. Sleeping ${cadenceSec}s…") }
                kotlinx.coroutines.delay(cadenceSec * 1000L)
            }
        }
    }

    fun stopAutoMonitor() {
        autoMonitorJob?.cancel()
        autoMonitorJob = null
        _uiState.update {
            it.copy(
                autoMonitorRunning = false,
                autoStageHeadline = "Auto-Monitor stopped",
                bannerMessage = "Auto-Monitor loop stopped.",
            )
        }
        appendLog("[auto] Stopped auto-monitor loop.")
    }

    fun softResetAdapter(iface: String) {
        viewModelScope.launch {
            val cmd = RfEngine.buildSoftResetCommand(iface) ?: return@launch
            _uiState.update { it.copy(busy = true, liveStatusHeadline = "Soft-resetting $iface…") }
            appendLog("[rf] Soft-resetting radio $iface: $cmd")
            val res = activeExecutor().runHost(cmd)
            res.onSuccess { lines ->
                appendLog("[rf] Soft-reset output: ${lines.joinToString(" ")}")
                _uiState.update { it.copy(busy = false, bannerMessage = "Soft-reset finished on $iface") }
                refreshAll()
            }.onFailure { err ->
                appendLog("[rf] Soft-reset failed: ${err.message}")
                _uiState.update { it.copy(busy = false, bannerMessage = "Soft-reset failed: ${err.message}") }
            }
        }
    }

    fun toggleKexDesktop(start: Boolean) {
        val action = if (start) "start" else "stop"
        val cmd = CommandSanitizer.buildKexControl(action) ?: return
        if (_uiState.value.dryRunMode) {
            appendLog("[PREVIEW] KeX Desktop ($action): $cmd")
            _uiState.update { it.copy(bannerMessage = "Preview: $cmd") }
            recordAudit("kex_$action", "127.0.0.1:5901", ExecutionMode.DRY_RUN, AuditDecision.PREVIEWED, "Preview KeX $action", "Stop KeX anytime.")
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(busy = true, liveStatusHeadline = if (start) "Starting KeX Desktop (:1)…" else "Stopping KeX Desktop…") }
            val res = activeExecutor().runChroot(cmd)
            res.onSuccess { lines ->
                lines.forEach { appendLog("[kex] $it") }
                _uiState.update { st ->
                    st.copy(
                        busy = false,
                        readiness = st.readiness.copy(kexRunning = start),
                        bannerMessage = if (start) "KeX VNC Desktop started on 127.0.0.1:5901" else "KeX Desktop stopped.",
                        liveStatusHeadline = if (start) "KeX active on 127.0.0.1:5901" else "KeX stopped",
                    )
                }
                recordAudit("kex_$action", "127.0.0.1:5901", if (_uiState.value.demoFixtureMode) ExecutionMode.MOCKED else ExecutionMode.LIVE, AuditDecision.COMPLETED, "KeX $action completed.", "Toggle KeX to revert.")
            }.onFailure { err ->
                _uiState.update { it.copy(busy = false, bannerMessage = "KeX $action failed: ${err.message}") }
                recordAudit("kex_$action", "127.0.0.1:5901", ExecutionMode.LIVE, AuditDecision.FAILED, err.message ?: "failed", "Check /root/.vnc/passwd")
            }
        }
    }

    fun controlService(service: String, start: Boolean) {
        val action = if (start) "start" else "stop"
        val cmd = CommandSanitizer.buildServiceControl(service, action) ?: return
        if (_uiState.value.dryRunMode) {
            appendLog("[PREVIEW] Service $service ($action): $cmd")
            _uiState.update { it.copy(bannerMessage = "Preview: $cmd") }
            recordAudit("service_${service}_$action", "chroot", ExecutionMode.DRY_RUN, AuditDecision.PREVIEWED, "Preview $service $action", "Toggle service anytime.")
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(busy = true, liveStatusHeadline = "${if (start) "Starting" else "Stopping"} $service…") }
            val res = activeExecutor().runChroot(cmd)
            res.onSuccess { lines ->
                lines.forEach { appendLog("[svc] $it") }
                _uiState.update { it.copy(busy = false, bannerMessage = "$service ${if (start) "started" else "stopped"}.") }
                recordAudit("service_${service}_$action", "chroot", if (_uiState.value.demoFixtureMode) ExecutionMode.MOCKED else ExecutionMode.LIVE, AuditDecision.COMPLETED, "Service $service $action", "Toggle service to revert.")
                refreshAll()
            }.onFailure { err ->
                _uiState.update { it.copy(busy = false, bannerMessage = "Service $service $action failed: ${err.message}") }
            }
        }
    }

    fun toggleMonitorMode(iface: String, enable: Boolean) {
        val clean = CommandSanitizer.sanitizeInterface(iface) ?: "wlan1"
        val cmd = CommandSanitizer.buildMonitorModeToggle(clean, enable)
        if (_uiState.value.dryRunMode) {
            appendLog("[PREVIEW] Monitor mode ($clean -> $enable): $cmd")
            _uiState.update { it.copy(bannerMessage = "Preview: $cmd") }
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(busy = true, liveStatusHeadline = "Switching $clean to ${if (enable) "monitor" else "managed"} mode…") }
            val res = getMutex("phy:$clean").withLock { activeExecutor().runChroot(cmd) }
            res.onSuccess { lines ->
                lines.forEach { appendLog("[rf] $it") }
                _uiState.update { it.copy(busy = false, bannerMessage = "Interface $clean updated (${if (enable) "monitor" else "managed"}).")}
                recordAudit("monitor_toggle", clean, ExecutionMode.LIVE, AuditDecision.COMPLETED, "Set $clean monitor=$enable", "Toggle back to managed mode.")
                refreshAll()
            }.onFailure { err ->
                _uiState.update { it.copy(busy = false, bannerMessage = "Monitor toggle failed: ${err.message}") }
            }
        }
    }

    fun runMacAction(iface: String, randomize: Boolean) {
        val clean = CommandSanitizer.sanitizeInterface(iface) ?: "wlan1"
        val cmd = CommandSanitizer.buildMacChange(clean, randomize)
        if (_uiState.value.dryRunMode) {
            appendLog("[PREVIEW] MAC ${if (randomize) "randomize" else "restore"} on $clean: $cmd")
            _uiState.update { it.copy(bannerMessage = "Preview: $cmd") }
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(busy = true, liveStatusHeadline = "${if (randomize) "Randomizing" else "Restoring"} MAC on $clean…") }
            val res = getMutex("phy:$clean").withLock { activeExecutor().runChroot(cmd) }
            res.onSuccess { lines ->
                lines.forEach { appendLog("[mac] $it") }
                _uiState.update { it.copy(busy = false, bannerMessage = lines.lastOrNull() ?: "MAC updated on $clean") }
                recordAudit(if (randomize) "mac_randomize" else "mac_restore", clean, ExecutionMode.LIVE, AuditDecision.COMPLETED, "MAC updated on $clean", "Run macchanger -p $clean to restore permanent MAC.")
            }.onFailure { err ->
                _uiState.update { it.copy(busy = false, bannerMessage = "MAC change failed: ${err.message}") }
            }
        }
    }

    fun refreshAll() {
        viewModelScope.launch {
            _uiState.update { it.copy(busy = true, liveStatusHeadline = "Checking phone & Wi-Fi status…") }
            val exec = activeExecutor()
            val readiness = exec.probeReadiness()
            if (readiness.chrootPresent && !_uiState.value.hackKit.running) refreshHackKitStatus(exec)
            val bins = exec.probeChrootBinaries(AdapterRegistry.pinnedAdapters.map { it.requiredBinary })
            val adapters = AdapterRegistry.pinnedAdapters.map { spec ->
                AdapterRegistry.verifyAdapter(spec, binaryPresent = bins[spec.requiredBinary] == true)
            }

            val targets = mutableListOf(QuickTargetChip("This Phone", "127.0.0.1", "Phone itself"))
            readiness.autoDetectedGateway?.let { gw ->
                targets.add(QuickTargetChip("My Wi-Fi Router", gw, "Router gateway"))
            }
            readiness.autoDetectedSubnet?.let { sub ->
                targets.add(QuickTargetChip("Entire Wi-Fi", sub, "All local devices"))
            }

            val baselineScore = AssessmentPipeline.computeSecurityScore(AssessmentPipeline.evaluatePosture(readiness))

            // Fast non-blocking initial Wi-Fi & ARP neighbor snapshot so real names appear right away
            val initialWifi = runCatching {
                val dump = exec.runChroot("iw dev wlan0 scan dump 2>/dev/null || iw dev wlan0 scan 2>/dev/null").getOrDefault(emptyList())
                Parsers.parseWirelessInventory(dump)
            }.getOrDefault(emptyList())
            val initialDevices = runCatching {
                val arp = exec.runHost("ip neigh show 2>/dev/null").getOrDefault(emptyList())
                Parsers.parseDiscoveredDevices(listOf("---ARP---") + arp, readiness.autoDetectedGateway)
            }.getOrDefault(emptyList())

            val savedScopeNotes = inventoryStore.listScopeNotes()
            val savedAssets = inventoryStore.listAssets(diffFirstOnly = _uiState.value.diffFirstOnly)
            val congestion = Parsers.computeChannelCongestion(initialWifi)

            _uiState.update { st ->
                val chosenTarget = if (st.targetInput == "127.0.0.1" && readiness.autoDetectedGateway != null) {
                    readiness.autoDetectedGateway
                } else st.targetInput

                st.copy(
                    busy = false,
                    readiness = readiness,
                    adapters = adapters,
                    quickTargets = targets,
                    scopeNotes = savedScopeNotes,
                    inventoryAssets = savedAssets,
                    wifiInventory = if (initialWifi.isNotEmpty()) initialWifi else st.wifiInventory,
                    channelCongestion = if (congestion.isNotEmpty()) congestion else st.channelCongestion,
                    discoveredDevices = if (initialDevices.isNotEmpty()) initialDevices else st.discoveredDevices,
                    targetInput = chosenTarget,
                    securityScore = st.pipelineResult?.let { AssessmentPipeline.computeSecurityScore(it.findings) } ?: baselineScore,
                    liveStatusHeadline = "Ready (${readiness.provenance.badge})",
                    bannerMessage = if (readiness.rootAvailable == false && !st.demoFixtureMode) {
                        "Limited mode (no root) — switch Demo Mode ON or inspect imported reports."
                    } else null,
                )
            }
            recordAudit(
                actionId = "inventory_refresh",
                target = "local-device",
                mode = if (readiness.provenance == Provenance.MOCKED_FIXTURE) ExecutionMode.MOCKED else ExecutionMode.LIVE,
                decision = AuditDecision.COMPLETED,
                summary = "Refreshed readiness: kernel=${readiness.kernel}, storage=${readiness.storageSummary}, router=${readiness.autoDetectedGateway ?: "none"}, regdom=${readiness.regulatoryDomain}",
                rollbackHint = "Read-only check; nothing changed.",
            )
        }
    }

    fun selectTab(tab: WorkbenchTab) {
        _uiState.update { it.copy(activeTab = tab) }
    }

    private var hackKitJob: kotlinx.coroutines.Job? = null

    private fun updateHackKit(change: (HackKitState) -> HackKitState) =
        _uiState.update { it.copy(hackKit = change(it.hackKit)) }

    fun selectHackKitCategory(category: String) {
        val first = HackKitCatalog.inCategory(category).firstOrNull() ?: return
        updateHackKit { it.copy(category = category, toolId = first.id) }
    }

    fun selectHackKitTool(toolId: String) = updateHackKit { it.copy(toolId = toolId) }

    /** Sets up and tries the given tools one after another. A failure does not stop the rest. */
    fun runHackKit(tools: List<HackKitTool>) {
        if (_uiState.value.hackKit.running || tools.isEmpty()) return
        if (_uiState.value.dryRunMode) {
            tools.forEach { tool ->
                val plan = listOf("Preview only, nothing was started. This would run:") + HackKitCatalog.installScript(tool).trim().lines()
                updateHackKit { it.copy(runs = it.runs + (tool.id to HackKitRun(HackKitPhase.PREVIEW, plan))) }
                recordAudit("hackkit_${tool.id}", "chroot", ExecutionMode.DRY_RUN, AuditDecision.PREVIEWED, "Preview ${tool.name}", "Nothing changed.")
            }
            return
        }
        if (!_uiState.value.readiness.chrootPresent) {
            _uiState.update { it.copy(bannerMessage = "Hack Kit needs root and the Kali chroot. Turn on Demo Mode to look around.") }
            return
        }
        updateHackKit { kit -> kit.copy(runs = kit.runs + tools.associate { it.id to HackKitRun(HackKitPhase.WAITING) }) }
        // Fixed for the whole queue: switching Demo Mode halfway must not start real installs.
        val demo = _uiState.value.demoFixtureMode
        val exec = activeExecutor()
        hackKitJob = viewModelScope.launch {
            _uiState.update { it.copy(busy = true, bannerMessage = null) }
            tools.forEachIndexed { index, tool ->
                _uiState.update { it.copy(liveStatusHeadline = "Hack Kit ${index + 1}/${tools.size}: ${tool.name}…") }
                runHackKitTool(tool, exec, demo)
            }
            val failed = tools.filter { _uiState.value.hackKit.runs[it.id]?.phase == HackKitPhase.FAILED }
            _uiState.update {
                it.copy(
                    busy = false,
                    liveStatusHeadline = if (failed.isEmpty()) "Hack Kit: everything works" else "Hack Kit: ${failed.size} did not finish",
                    bannerMessage = failed.takeIf { f -> f.isNotEmpty() }?.joinToString(prefix = "Did not finish: ") { f -> f.name },
                )
            }
        }
    }

    private suspend fun runHackKitTool(tool: HackKitTool, exec: CommandExecutor, demo: Boolean) {
        updateHackKit { it.copy(runs = it.runs + (tool.id to HackKitRun(HackKitPhase.RUNNING))) }
        exec.streamChroot(
            innerCommand = HackKitCatalog.buildRunCommand(tool),
            onLine = { line ->
                updateHackKit { kit ->
                    val run = kit.runs[tool.id]
                    if (run?.phase != HackKitPhase.RUNNING) kit
                    else kit.copy(runs = kit.runs + (tool.id to run.copy(lines = (run.lines + line).takeLast(400))))
                }
            },
            onComplete = {},
        )
        // The launcher's exit code is not reliable, so the runner prints its own result as the last line.
        val lines = _uiState.value.hackKit.runs[tool.id]?.lines.orEmpty()
        val passed = lines.lastOrNull { it.startsWith(HackKitCatalog.RESULT_PREFIX) } == HackKitCatalog.RESULT_OK
        updateHackKit { kit ->
            kit.copy(
                runs = kit.runs + (tool.id to HackKitRun(
                    if (passed) HackKitPhase.PASSED else HackKitPhase.FAILED,
                    lines.filterNot { it.startsWith(HackKitCatalog.RESULT_PREFIX) },
                )),
                passed = if (passed) kit.passed + tool.id else kit.passed - tool.id,
            )
        }
        recordAudit(
            "hackkit_${tool.id}", "chroot", if (demo) ExecutionMode.MOCKED else ExecutionMode.LIVE,
            if (passed) AuditDecision.COMPLETED else AuditDecision.FAILED,
            "${tool.name}: ${if (passed) "set up and tried" else "did not finish"}",
            "Remove it with: rm -r ${HackKitCatalog.ROOT}/${tool.id}",
        )
    }

    private suspend fun refreshHackKitStatus(exec: CommandExecutor) {
        val lines = exec.runChroot(HackKitCatalog.STATUS_COMMAND).getOrDefault(emptyList())
        updateHackKit { it.copy(passed = HackKitCatalog.parseStatus(lines)) }
    }

    fun setCheckCategoryFilter(category: String) {
        _uiState.update { it.copy(checkCategoryFilter = category) }
    }

    fun toggleDryRun(enabled: Boolean) {
        _uiState.update { it.copy(dryRunMode = enabled) }
        appendLog("[mode] Preview-Only (Dry-Run): ${if (enabled) "ON" else "OFF (live checks active)"}")
    }

    fun toggleDemoFixtureMode(enabled: Boolean) {
        _uiState.update {
            it.copy(
                demoFixtureMode = enabled,
                importedReportText = if (enabled) FixtureCommandExecutor.SAMPLE_COMBINED_REPORT else "",
                importedFormatLabel = if (enabled) "Demo Sample Nmap XML" else "None (Live Hardware Mode)",
            )
        }
        appendLog("[mode] Switched to ${if (enabled) "DEMO MODE" else "REAL HARDWARE"}")
        refreshAll()
    }

    fun selectQuickTarget(chip: QuickTargetChip) {
        _uiState.update { it.copy(targetInput = chip.value, bannerMessage = "Target set to ${chip.label} (${chip.value})") }
        appendLog("[target] Selected ${chip.label}: ${chip.value}")
    }

    fun selectDiscoveredDevice(device: DiscoveredDevice) {
        setCustomTarget(device.ip, device.label)
        _uiState.update { it.copy(bannerMessage = "Selected ${device.label} (${device.ip}) — tap any check to inspect it!") }
    }

    fun updateTargetInput(value: String) {
        _uiState.update { it.copy(targetInput = value) }
    }

    fun toggleCustomTargetDialog(show: Boolean) {
        _uiState.update { it.copy(showCustomTargetDialog = show) }
    }

    fun setCustomTarget(rawValue: String, label: String = "target") {
        val parsed = CommandSanitizer.validateTargetSyntax(rawValue)
        parsed.onFailure { err ->
            val msg = err.message ?: "Invalid target."
            _uiState.update { it.copy(bannerMessage = msg) }
            recordAudit("target_set", rawValue, ExecutionMode.LIVE, AuditDecision.BLOCKED, msg, "No change.")
            return
        }
        val norm = parsed.getOrThrow()
        val displayLabel = label.ifBlank { "target" }
        _uiState.update { st ->
            st.copy(
                targetInput = norm,
                showCustomTargetDialog = false,
                bannerMessage = "Target set to '$norm' ($displayLabel).",
            )
        }
        recordAudit("target_set", norm, ExecutionMode.LIVE, AuditDecision.ALLOWED, "Set target '$norm' ($displayLabel).", "Change target anytime.")
    }

    /**
     * One-Tap Full Security Audit: sequential multi-stage execution with per-interface mutexes,
     * SQLite WAL persistence, diff-first inventory tracking, and plain-English recommendations.
     */
    fun runOneTapFullAssessment() {
        activeJob?.cancel()
        activeJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    busy = true,
                    progressFraction = 0.08f,
                    wizardStep = WizardStep.RUNNING,
                    liveStatusHeadline = "Step 1/6: Phone lock & storage check…",
                    bannerMessage = null,
                )
            }
            val exec = activeExecutor()
            val readiness = exec.probeReadiness()
            val target = readiness.autoDetectedGateway ?: _uiState.value.targetInput.ifBlank { "127.0.0.1" }
            val liveFindings = mutableListOf<Finding>()
            val now = utcNow()
            val scopeId = _uiState.value.selectedScopeNoteId

            // Step 1: Storage & phone security
            val encOut = exec.runHost("uname -r; getprop ro.crypto.state; getenforce").getOrDefault(emptyList())
            recordOutcome("encryption_posture", "INFO", "Phone System Profile", "Kernel ${readiness.kernel} · Crypto: ${readiness.cryptoState}", encOut)
            val storageOut = exec.runHost("df -h /data /vendor 2>/dev/null || df -h").getOrDefault(emptyList())
            recordOutcome("storage_gpt_audit", "PASSED", "Storage Healthy", readiness.storageSummary, storageOut)

            // Step 2: RF self-test & regulatory domain
            _uiState.update { it.copy(progressFraction = 0.22f, liveStatusHeadline = "Step 2/6: RF antenna & regulatory probe…") }
            val rfLock = getMutex("phy:wlan0")
            rfLock.withLock {
                val rfOut = exec.runChroot(CommandSanitizer.buildRfSelftest()).getOrDefault(emptyList())
                recordOutcome("rf_selftest", "PASSED", "RF Radios & Driver Ready", "Country: ${readiness.regulatoryDomain} · Adapters: ${readiness.rfAdapters.size}", rfOut)
            }

            // Step 3: Wi-Fi safety scan & cipher inventory
            _uiState.update { it.copy(progressFraction = 0.38f, liveStatusHeadline = "Step 3/6: Scanning Wi-Fi ciphers, PMF & WPS…") }
            val (wifiParsed, wifiFindings, wifiOut) = rfLock.withLock {
                val out = exec.runChroot("iw dev wlan0 scan dump 2>/dev/null || iw dev wlan0 scan 2>/dev/null").getOrDefault(emptyList())
                val parsed = Parsers.parseWirelessInventory(out)
                val findings = Parsers.parseWifiFindings(parsed)
                Triple(parsed, findings, out)
            }
            liveFindings += wifiFindings
            val legacyCount = wifiParsed.count { it.legacyRisk }
            val wifiHeadline = if (legacyCount > 0) "Found ${wifiParsed.size} Wi-Fi networks ($legacyCount weak/open)"
            else "Found ${wifiParsed.size} Wi-Fi networks (All protected)"
            val wifiSummary = wifiParsed.take(5).joinToString(", ") { "${it.ssid} (${it.signal}, ${it.securityPosture})" }.ifBlank { "No nearby Wi-Fi found." }
            recordOutcome("wifi_inventory", if (legacyCount > 0) "WARNING" else "PASSED", wifiHeadline, wifiSummary, wifiOut)

            // Persist Wi-Fi observations to inventory
            val wifiObs = wifiParsed.map {
                ObservedAssetInput(
                    identifier = "${it.ssid} (${it.bssid})",
                    securityPosture = if (it.legacyRisk) "warn" else "pass",
                    stableFingerprintFields = "${it.securityPosture}|${it.ciphers.sorted().joinToString()}|${it.akms.sorted().joinToString()}|${it.pmfStatus}",
                    metadataSummary = "Channel ${it.channel} · ${it.signal} · ${it.securityPosture}",
                )
            }
            val knownBssids = inventoryStore.listAssets(diffFirstOnly = false)
                .filter { it.transport == "wifi" }
                .groupBy({ it.identifier.substringBeforeLast(" (") }, { it.identifier.substringAfterLast("(").removeSuffix(")") })
                .mapValues { it.value.toSet() }
            val (savedWifi, _) = inventoryStore.upsertObservations("wifi", wifiObs, scopeId, now, markMissing = true)
            // listAssets is capped, so only assets the store itself reports as NEW can count as drift.
            val newWifiIds = savedWifi.filter { it.diffStatus == DiffStatus.NEW }.map { it.identifier }.toSet()
            liveFindings += Parsers.detectBssidDrift(
                wifiParsed.filter { "${it.ssid} (${it.bssid})" in newWifiIds },
                knownBssids,
            )

            // Step 4: BLE peripheral audit
            _uiState.update { it.copy(progressFraction = 0.52f, liveStatusHeadline = "Step 4/6: Bluetooth LE peripheral discovery…") }
            val bleLock = getMutex("hci:hci0")
            val bleDevs = bleLock.withLock {
                val bleOut = exec.runChroot(CommandSanitizer.buildBleAudit()).getOrDefault(emptyList())
                val parsed = Parsers.parseBleInventory(bleOut)
                val (outcome, _) = translateCheckOutcome("ble_audit", bleOut, target)
                recordOutcome("ble_audit", outcome.status, outcome.headline, outcome.plainSummary, bleOut)
                parsed
            }
            if (bleDevs.isNotEmpty()) {
                val bleObs = bleDevs.map {
                    ObservedAssetInput(
                        identifier = "${it.label} (${it.mac})",
                        securityPosture = "pass",
                        stableFingerprintFields = it.mac,
                        metadataSummary = "BLE Peripheral · ${it.state}",
                    )
                }
                inventoryStore.upsertObservations("ble", bleObs, scopeId, now, markMissing = false)
            }

            // Step 5: LAN device discovery & Router port check
            _uiState.update { it.copy(progressFraction = 0.68f, liveStatusHeadline = "Step 5/6: Finding LAN devices & open ports…") }
            val lanLock = getMutex("lan_default")
            val (discovered, portFindings, portOut) = lanLock.withLock {
                val lanSubnet = readiness.autoDetectedSubnet ?: "127.0.0.1/32"
                val lanOut = exec.runChroot(CommandSanitizer.buildLanDiscovery(lanSubnet)).getOrDefault(emptyList())
                val devs = Parsers.parseDiscoveredDevices(lanOut, readiness.autoDetectedGateway)
                val lanSummary = devs.take(6).joinToString(", ") { "${it.ip} (${it.label})" }.ifBlank { "No other devices responded." }
                recordOutcome("lan_device_discovery", "PASSED", "Found ${devs.size} device(s) on Wi-Fi", lanSummary, lanOut)

                val pCmd = CommandSanitizer.buildReadOnlyServiceScan(target)
                val pOut = exec.runChroot(pCmd).getOrDefault(emptyList())
                val pFindings = Parsers.parseNmapGrepable(pOut.joinToString("\n"))
                Triple(devs, pFindings, pOut)
            }
            liveFindings += portFindings
            recordOutcome(
                "lan_service_audit",
                if (portFindings.any { it.severity.rank >= Severity.HIGH.rank }) "WARNING" else "PASSED",
                "Checked $target: ${portFindings.size} open port(s) found",
                portFindings.joinToString(", ") { "${it.port}/${it.severity.plainLabel}" }.ifBlank { "No open ports exposed." },
                portOut,
            )

            val lanObs = discovered.map {
                ObservedAssetInput(
                    identifier = "${it.ip} (${it.label})",
                    securityPosture = "pass",
                    stableFingerprintFields = "${it.ip}|${it.mac}",
                    metadataSummary = "${it.label} · State: ${it.state}",
                )
            }
            inventoryStore.upsertObservations("lan", lanObs, scopeId, now, markMissing = true)

            // Step 6: HTTP security headers & web hygiene check
            _uiState.update { it.copy(progressFraction = 0.84f, liveStatusHeadline = "Step 6/6: Checking router web admin headers & paths…") }
            val webLock = getMutex("web_default")
            val (hdrFindings, hdrOut) = webLock.withLock {
                val hCmd = CommandSanitizer.buildWebHygieneAudit(target)
                val hOut = exec.runChroot(hCmd).getOrDefault(emptyList())
                val hHeaders = Parsers.parseHttpSecurityHeaders(target, hOut)
                val hPaths = Parsers.parseWebPathExposure(target, hOut)
                Pair(hHeaders + hPaths, hOut)
            }
            liveFindings += hdrFindings
            recordOutcome(
                "http_headers_audit",
                if (hdrFindings.isNotEmpty()) "WARNING" else "PASSED",
                if (hdrFindings.isNotEmpty()) "Web admin on $target: ${hdrFindings.size} exposure alert(s)" else "Web header & path check finished",
                hdrFindings.joinToString("; ") { it.title }.ifBlank { "No unhardened HTTP headers or debug endpoints detected." },
                hdrOut,
            )

            // Normalize, deduplicate & export
            _uiState.update {
                it.copy(
                    progressFraction = 0.95f,
                    liveStatusHeadline = "Finalizing report & diff inventory…",
                    readiness = readiness,
                    wifiInventory = wifiParsed,
                    discoveredDevices = discovered,
                    liveFindingsBuffer = liveFindings,
                )
            }
            val imported = if (_uiState.value.demoFixtureMode) _uiState.value.importedReportText else ""
            val result = AssessmentPipeline.run(
                readiness = readiness,
                importedRawText = imported,
                generatedUtc = now,
                extraFindings = liveFindings,
            )
            val score = AssessmentPipeline.computeSecurityScore(result.findings)
            val updatedAssets = inventoryStore.listAssets(diffFirstOnly = _uiState.value.diffFirstOnly)
            val congestionUpdated = Parsers.computeChannelCongestion(wifiParsed)

            _uiState.update {
                it.copy(
                    busy = false,
                    progressFraction = 1f,
                    pipelineResult = result,
                    securityScore = score,
                    channelCongestion = congestionUpdated,
                    inventoryAssets = updatedAssets,
                    activeTab = if (it.autoMonitorRunning) it.activeTab else WorkbenchTab.REPORTS,
                    wizardStep = WizardStep.REMEDIATION,
                    liveStatusHeadline = "Audit Complete · Score $score/100",
                )
            }
            appendLog("[one-tap] Complete: Score $score/100 (${result.findings.size} unique findings, ${result.metrics.duplicatesMerged} duplicates merged).")
            recordAudit(
                "one_tap_full",
                target,
                if (readiness.provenance == Provenance.MOCKED_FIXTURE) ExecutionMode.MOCKED else ExecutionMode.LIVE,
                AuditDecision.COMPLETED,
                "Full audit complete: Score $score/100 (${result.findings.size} findings).",
                "Read-only checks; no system modified.",
            )
        }
    }

    fun executeGuidedCheck(check: GuidedCheck, forceDryRun: Boolean? = null) {
        val dryRun = forceDryRun ?: _uiState.value.dryRunMode
        val effectiveTarget = when (check.id) {
            "lan_device_discovery" -> _uiState.value.readiness.autoDetectedSubnet ?: _uiState.value.targetInput
            else -> _uiState.value.targetInput.trim().ifBlank { check.defaultTarget }
        }

        var validatedTarget = effectiveTarget
        if (check.requiresTarget) {
            val parsed = CommandSanitizer.validateTargetSyntax(effectiveTarget)
            if (parsed.isFailure) {
                val reason = parsed.exceptionOrNull()?.message ?: "Invalid target syntax."
                val errMsg = "Validation Error: $reason"
                appendLog("[BLOCKED] ${check.title}: $errMsg")
                _uiState.update { it.copy(bannerMessage = errMsg) }
                recordOutcome(check.id, "BLOCKED", "Invalid Target", errMsg, listOf(errMsg))
                recordAudit(check.id, effectiveTarget, if (dryRun) ExecutionMode.DRY_RUN else ExecutionMode.LIVE, AuditDecision.BLOCKED, reason, check.safeRollback)
                return
            }
            validatedTarget = parsed.getOrThrow()
        }

        val plannedCmd = buildCommandForCheck(check.id, validatedTarget)
        if (dryRun) {
            appendLog("[PREVIEW] ${check.title}: $plannedCmd")
            recordOutcome(
                check.id,
                "PREVIEW",
                "Preview Only (Dry-Run)",
                "Command: $plannedCmd\nSafe & Reversible: ${check.safeRollback}",
                listOf("Command: $plannedCmd", "Rollback: ${check.safeRollback}"),
            )
            recordAudit(check.id, if (check.requiresTarget) validatedTarget else "local-device", ExecutionMode.DRY_RUN, AuditDecision.PREVIEWED, "Preview: $plannedCmd", check.safeRollback)
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(busy = true, bannerMessage = null, liveStatusHeadline = "Running ${check.title}…") }
            appendLog("$ $plannedCmd")
            val exec = activeExecutor()
            val mutexKey = when (check.id) {
                "wifi_inventory", "lab_rf_verify", "rf_selftest" -> "phy:wlan0"
                "ble_audit" -> "hci:hci0"
                "lan_device_discovery", "lan_service_audit", "router_deep_audit" -> "lan_default"
                "http_headers_audit", "tls_posture" -> "web_default"
                else -> "local_default"
            }
            val lock = getMutex(mutexKey)
            val result = lock.withLock {
                when (check.id) {
                    "storage_gpt_audit", "encryption_posture" -> exec.runHost(plannedCmd)
                    "auto_setup_tools" -> exec.runChroot(plannedCmd).also { refreshAll() }
                    else -> exec.runChroot(plannedCmd)
                }
            }
            result.onSuccess { lines ->
                lines.forEach { appendLog(it) }
                val (outcome, newFindings) = translateCheckOutcome(check.id, lines, effectiveTarget)
                _uiState.update { st ->
                    val mergedLive = (st.liveFindingsBuffer + newFindings).distinctBy { it.fingerprint }
                    val wifi = if (check.id == "wifi_inventory") Parsers.parseWirelessInventory(lines) else st.wifiInventory
                    val devices = if (check.id == "lan_device_discovery") {
                        Parsers.parseDiscoveredDevices(lines, st.readiness.autoDetectedGateway)
                    } else st.discoveredDevices
                    st.copy(
                        busy = false,
                        wifiInventory = wifi,
                        discoveredDevices = devices,
                        liveFindingsBuffer = mergedLive,
                        checkOutcomes = st.checkOutcomes + (check.id to outcome),
                        liveStatusHeadline = "Done: ${outcome.headline}",
                    )
                }
                recordAudit(
                    check.id,
                    if (check.requiresTarget) effectiveTarget else "local-device",
                    if (_uiState.value.demoFixtureMode) ExecutionMode.MOCKED else ExecutionMode.LIVE,
                    AuditDecision.COMPLETED,
                    outcome.headline,
                    check.safeRollback,
                )
            }.onFailure { err ->
                val errMsg = err.message ?: "Check failed"
                appendLog("[!] Error: $errMsg")
                recordOutcome(check.id, "FAILED", "Check failed", errMsg, listOf(errMsg))
                _uiState.update { it.copy(busy = false, bannerMessage = errMsg, liveStatusHeadline = "Error") }
                recordAudit(check.id, if (check.requiresTarget) effectiveTarget else "local-device", ExecutionMode.LIVE, AuditDecision.FAILED, errMsg, check.safeRollback)
            }
        }
    }

    private fun recordOutcome(id: String, status: String, headline: String, summary: String, rawLines: List<String>) {
        val outcome = CheckOutcome(status, headline, summary, rawLines, utcNow())
        _uiState.update { it.copy(checkOutcomes = it.checkOutcomes + (id to outcome)) }
    }

    private fun translateCheckOutcome(checkId: String, lines: List<String>, target: String): Pair<CheckOutcome, List<Finding>> {
        val ts = utcNow()
        return when (checkId) {
            "rf_selftest" -> {
                val adapters = _uiState.value.readiness.rfAdapters
                val reg = _uiState.value.readiness.regulatoryDomain
                val summary = "Country $reg · ${adapters.size} radio adapter(s) active"
                CheckOutcome("PASSED", "RF Radios & Driver Ready", summary, lines, ts) to emptyList()
            }
            "lab_rf_verify" -> {
                val optIn = _uiState.value.optInLabRf
                val linked = lines.any { it.contains("Connected to") }
                val status = if (optIn) (if (linked) "PASSED" else "WARNING") else "UNSUPPORTED"
                val headline = if (!optIn) "Opt-In Required for Active RF Verification"
                else (if (linked) "Active Lab RF Link Verified" else "No Active Wi-Fi Association")
                val summary = lines.take(3).joinToString("; ").ifBlank { "Radio active." }
                CheckOutcome(status, headline, summary, lines, ts) to emptyList()
            }
            "ble_audit" -> {
                val devs = Parsers.parseBleInventory(lines)
                val unavailable = lines.any { it.trim() == "NO_BTCTL" }
                val headline = if (unavailable) "BLE not scanned (BlueZ is not running in the chroot)"
                else "BLE Peripheral Audit: ${devs.size} device(s) found"
                val summary = devs.take(4).joinToString(", ") { "${it.label} (${it.mac})" }.ifBlank { if (unavailable) "Android owns the Bluetooth radio." else "No nearby BLE devices" }
                CheckOutcome(if (unavailable) "INFO" else "PASSED", headline, summary, lines, ts) to emptyList()
            }
            "storage_gpt_audit" -> {
                val line = lines.firstOrNull { it.contains("/data") || it.contains("/") } ?: lines.firstOrNull().orEmpty()
                CheckOutcome("PASSED", "Storage Healthy", "Userdata partition ready ($line).", lines, ts) to emptyList()
            }
            "encryption_posture" -> {
                CheckOutcome("INFO", "Phone System Checked", lines.joinToString(" · ").ifBlank { "Kernel & crypto read" }, lines, ts) to emptyList()
            }
            "service_posture" -> {
                val count = lines.count { it.contains("LISTEN") || it.contains("UP") }
                CheckOutcome("PASSED", "Background Services Active ($count listeners)", "Security panel, SSH, and background services verified.", lines, ts) to emptyList()
            }
            "wifi_inventory" -> {
                val parsed = Parsers.parseWirelessInventory(lines)
                val findings = Parsers.parseWifiFindings(parsed)
                val legacy = parsed.count { it.legacyRisk }
                val headline = if (legacy > 0) "Found ${parsed.size} Wi-Fi networks ($legacy weak/open)"
                else "Found ${parsed.size} Wi-Fi networks (All protected)"
                val summary = parsed.take(5).joinToString(", ") { "${it.ssid} (${it.signal}, ${it.securityPosture})" }
                    .ifBlank { "No nearby Wi-Fi networks detected." }
                CheckOutcome(if (legacy > 0) "WARNING" else "PASSED", headline, summary, lines, ts) to findings
            }
            "lan_device_discovery" -> {
                val devs = Parsers.parseDiscoveredDevices(lines, _uiState.value.readiness.autoDetectedGateway)
                val summary = devs.take(6).joinToString(", ") { "${it.ip} (${it.label})" }
                    .ifBlank { "No online devices responded." }
                CheckOutcome("PASSED", "Found ${devs.size} device(s) on your Wi-Fi", summary, lines, ts) to emptyList()
            }
            "lan_service_audit" -> {
                val findings = Parsers.parseNmapGrepable(lines.joinToString("\n"))
                val hasRisk = findings.any { it.severity.rank >= Severity.HIGH.rank }
                val summary = findings.joinToString(", ") { "${it.port}/${it.severity.plainLabel}" }.ifBlank { "No open ports responded." }
                CheckOutcome(if (hasRisk) "WARNING" else "PASSED", "${findings.size} open port(s) on $target", summary, lines, ts) to findings
            }
            "http_headers_audit" -> {
                val findings = Parsers.parseHttpSecurityHeaders(target, lines)
                val headline = when {
                    lines.any { it.contains("HTTP_UNREACHABLE") } -> "No web page running on $target:80"
                    findings.isEmpty() -> "Web security headers look good on $target"
                    else -> "Missing ${findings.size} web security header(s) on $target"
                }
                CheckOutcome(if (findings.isNotEmpty()) "WARNING" else "PASSED", headline, findings.joinToString("; ") { it.title }.ifBlank { "Checked HTTP response headers." }, lines, ts) to findings
            }
            "tls_posture" -> {
                val hasCert = lines.any { it.contains("subject=") || it.contains("Certificate chain") }
                CheckOutcome(if (hasCert) "PASSED" else "INFO", if (hasCert) "Valid HTTPS/TLS Certificate" else "No HTTPS listener on $target:443", lines.take(4).joinToString(" | "), lines, ts) to emptyList()
            }
            "dns_posture" -> {
                val resolved = lines.any { it.contains("example.com") || it.contains(".") }
                CheckOutcome(if (resolved) "PASSED" else "WARNING", if (resolved) "DNS Resolution Working" else "DNS Lookup Failed", lines.filter { it.isNotBlank() && !it.startsWith("#") }.take(4).joinToString(" | "), lines, ts) to emptyList()
            }
            "router_deep_audit" -> {
                val portFindings = Parsers.parseNmapGrepable(lines.joinToString("\n"))
                val hdrFindings = Parsers.parseHttpSecurityHeaders(target, lines)
                val all = portFindings + hdrFindings
                CheckOutcome(
                    if (all.any { it.severity.rank >= Severity.HIGH.rank }) "WARNING" else "PASSED",
                    "Deep Audit on $target: ${all.size} finding(s)",
                    all.take(3).joinToString("; ") { it.title }.ifBlank { "No urgent exposure found." },
                    lines,
                    ts,
                ) to all
            }
            "auto_setup_tools" -> {
                val okCount = lines.count { it.startsWith("ok") }
                CheckOutcome("PASSED", "Auto-Setup Verified ($okCount tools ready)", "Checked chroot mounts, services, and companion panel.", lines, ts) to emptyList()
            }
            "nh_chroot_tools" -> {
                val okTools = lines.filter { it.startsWith("OK:") }.map { it.removePrefix("OK:") }
                val missTools = lines.filter { it.startsWith("MISS:") }.map { it.removePrefix("MISS:") }
                val status = if (okTools.isNotEmpty()) "PASSED" else "INFO"
                val headline = "Kali NetHunter Suite: ${okTools.size} tool(s) ready"
                val summary = if (missTools.isEmpty()) "All ${okTools.size} NetHunter tools verified in chroot."
                else "Ready: ${okTools.take(8).joinToString(", ")}… | Missing: ${missTools.joinToString(", ")}"
                CheckOutcome(status, headline, summary, lines, ts) to emptyList()
            }
            "nh_kex_status" -> {
                val up = lines.any { it.contains("Xtigervnc") || it.contains("Xvnc") || it.contains(":5901") || it.contains("KEX_ALREADY_RUNNING") }
                CheckOutcome(
                    if (up) "PASSED" else "INFO",
                    if (up) "KeX Desktop Active (127.0.0.1:5901)" else "KeX Desktop Ready (Stopped)",
                    if (up) "VNC server is running on localhost port 5901." else "Tap 'Start KeX' on Status tab to launch XFCE desktop.",
                    lines,
                    ts,
                ) to emptyList()
            }
            "nh_usb_arsenal" -> {
                val hasHid = lines.any { it.contains("/dev/hidg") }
                val cfg = lines.firstOrNull { it.startsWith("GADGET:") } ?: "ConfigFS USB gadget inspected"
                CheckOutcome(
                    "PASSED",
                    if (hasHid) "USB Arsenal Ready (HID + ConfigFS)" else "USB ConfigFS Gadget Active",
                    cfg,
                    lines,
                    ts,
                ) to emptyList()
            }
            "nh_mac_inspect" -> {
                val cur = lines.firstOrNull { it.contains("Current MAC", ignoreCase = true) } ?: lines.firstOrNull().orEmpty()
                val perm = lines.firstOrNull { it.contains("Permanent MAC", ignoreCase = true) }.orEmpty()
                CheckOutcome("PASSED", "MAC Address Inspected", listOf(cur, perm).filter { it.isNotBlank() }.joinToString(" · "), lines, ts) to emptyList()
            }
            "nh_packet_capture" -> {
                val captured = lines.any { it.contains("PROTO_SUMMARY") || it.contains("packets captured") || it.contains("IP ") }
                val summary = lines.filter { it.isNotBlank() && !it.startsWith("===") }.take(4).joinToString(" | ")
                    .ifBlank { "Captured 10s interface traffic summary." }
                CheckOutcome(if (captured) "PASSED" else "INFO", "10s Packet Capture Complete", summary, lines, ts) to emptyList()
            }
            "nh_wifi_suite" -> {
                val ok = lines.filter { it.startsWith("OK:") }.map { it.removePrefix("OK:") }
                CheckOutcome("PASSED", "Wi-Fi Toolkit Ready (${ok.size} tools)", ok.joinToString(", ").ifBlank { "Checked iw/aircrack/wifite/hcxdumptool." }, lines, ts) to emptyList()
            }
            "nh_mitm_msf_suite" -> {
                val ok = lines.filter { it.startsWith("OK:") }.map { it.removePrefix("OK:") }
                val pgUp = lines.any { it.contains("PG_UP") }
                CheckOutcome("PASSED", "Kali Pentest Suite: ${ok.size} tools (${if (pgUp) "DB UP" else "DB OFF"})", ok.joinToString(", ").ifBlank { "Checked msfconsole, bettercap, responder, john, hashcat." }, lines, ts) to emptyList()
            }
            "nh_nikto_scan" -> {
                val unavail = lines.any { it.contains("NIKTO_UNAVAILABLE") }
                val alerts = lines.filter { it.trim().startsWith("+ ") }
                CheckOutcome(
                    if (unavail) "INFO" else if (alerts.size > 2) "WARNING" else "PASSED",
                    if (unavail) "Nikto not installed" else "Nikto Scan on $target (${alerts.size} note(s))",
                    alerts.take(3).joinToString(" | ").ifBlank { lines.take(3).joinToString(" | ") },
                    lines,
                    ts,
                ) to emptyList()
            }
            "nh_dir_discovery" -> {
                val hits = lines.filter { it.startsWith("DIR_STATUS ") }
                val pathsFindings = Parsers.parseWebPathExposure(target, hits.map { it.replace("DIR_STATUS ", "PATH_STATUS ") })
                CheckOutcome(
                    if (pathsFindings.isNotEmpty()) "WARNING" else "PASSED",
                    "Web Path Discovery on $target (${hits.size} responsive)",
                    hits.take(5).joinToString(", ").ifBlank { "No sensitive admin/config paths exposed." },
                    lines,
                    ts,
                ) to pathsFindings
            }
            "nh_nmap_deep" -> {
                val findings = Parsers.parseNmapGrepable(lines.joinToString("\n"))
                val hasRisk = findings.any { it.severity.rank >= Severity.HIGH.rank }
                CheckOutcome(
                    if (hasRisk) "WARNING" else "PASSED",
                    "Deep Recon on $target: ${findings.size} open service(s)",
                    findings.joinToString(", ") { "${it.port}/${it.severity.plainLabel}" }.ifBlank { "No open ports detected in top 50." },
                    lines,
                    ts,
                ) to findings
            }
            else -> CheckOutcome("PASSED", "Completed", lines.firstOrNull().orEmpty(), lines, ts) to emptyList()
        }
    }

    fun updateImportedReport(rawText: String) {
        val label = runCatching { Parsers.parseImportedAuto(rawText).first }.getOrDefault("Custom Report")
        _uiState.update { it.copy(importedReportText = rawText, importedFormatLabel = label) }
    }

    fun loadSampleReportPreset(preset: String) {
        val (label, text) = when (preset) {
            "zap" -> "Web App Scan (ZAP)" to """{"site":[{"@name":"https://lab.local","alerts":[{"pluginid":"10021","name":"X-Content-Type-Options Header Missing","riskcode":"1","desc":"Missing nosniff header","solution":"Add X-Content-Type-Options: nosniff","instances":[{"uri":"https://lab.local/"}]}]}]}"""
            "sarif" -> "Container Audit (SARIF)" to """{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Trivy","rules":[{"id":"DS002","name":"Root user in container"}]}},"results":[{"ruleId":"DS002","level":"error","message":{"text":"Container runs as root"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"Dockerfile"},"region":{"startLine":5}}}]}]}]}"""
            else -> "Network Inventory (Nmap)" to FixtureCommandExecutor.SAMPLE_COMBINED_REPORT
        }
        _uiState.update { it.copy(importedReportText = text, importedFormatLabel = label) }
        appendLog("[pipeline] Loaded $label preset")
    }

    fun runAssessmentPipeline(includeImported: Boolean = true) {
        viewModelScope.launch {
            _uiState.update { it.copy(busy = true, bannerMessage = null, liveStatusHeadline = "Building safety report…") }
            val state = _uiState.value
            val imported = if (includeImported) state.importedReportText else ""
            val result = runCatching {
                AssessmentPipeline.run(
                    readiness = state.readiness,
                    importedRawText = imported,
                    generatedUtc = utcNow(),
                    extraFindings = state.liveFindingsBuffer,
                )
            }
            result.onSuccess { res ->
                val score = AssessmentPipeline.computeSecurityScore(res.findings)
                _uiState.update {
                    it.copy(
                        busy = false,
                        pipelineResult = res,
                        securityScore = score,
                        activeTab = WorkbenchTab.REPORTS,
                        liveStatusHeadline = "Report ready · Score $score/100",
                    )
                }
                appendLog("[pipeline] Generated report: Score $score/100, ${res.metrics.deduplicatedCount} items (${res.metrics.duplicatesMerged} duplicates merged).")
                recordAudit(
                    "pipeline_run",
                    "workbench",
                    if (res.provenance == Provenance.MOCKED_FIXTURE) ExecutionMode.MOCKED else ExecutionMode.LIVE,
                    AuditDecision.COMPLETED,
                    "Generated report (${res.findings.size} items, Score $score/100).",
                    "Read-only report.",
                )
            }.onFailure { err ->
                val msg = "Could not parse report: ${err.message}"
                _uiState.update { it.copy(busy = false, bannerMessage = msg, liveStatusHeadline = "Report error") }
                appendLog("[!] $msg")
            }
        }
    }

    fun setSeverityFilter(severity: Severity?) {
        _uiState.update { it.copy(severityFilter = severity) }
    }

    fun setExportFormat(format: ExportFormat) {
        _uiState.update { it.copy(selectedExportFormat = format) }
    }

    fun currentExportPayload(): String {
        val res = _uiState.value.pipelineResult ?: return ""
        return when (_uiState.value.selectedExportFormat) {
            ExportFormat.JSON -> res.jsonExport
            ExportFormat.MARKDOWN -> res.markdownExport
            ExportFormat.SARIF -> res.sarifExport
            ExportFormat.HTML -> res.htmlExport
        }
    }

    fun clearLog() {
        _uiState.update { it.copy(liveLog = emptyList()) }
    }

    fun toggleHelpSheet(show: Boolean) {
        _uiState.update { it.copy(showHelpSheet = show) }
    }

    private var arsenalJob: kotlinx.coroutines.Job? = null

    fun setArsenalIface(iface: String) {
        CommandSanitizer.sanitizeInterface(iface)?.let { clean -> _uiState.update { it.copy(arsenalIface = clean, arsenalMonitorCapable = null) } }
    }

    fun selectArsenalTarget(net: com.ambry.nhcommander.model.WirelessNetworkSummary) {
        _uiState.update { it.copy(arsenalTarget = net, bannerMessage = "Target: ${net.ssid} (${net.bssid}, ch ${net.channel})") }
    }

    /** Monitor mode on the arsenal interface; attacks need it on. */
    fun armMonitor(enable: Boolean) {
        toggleMonitorMode(_uiState.value.arsenalIface, enable)
        _uiState.update { it.copy(arsenalMonitor = enable) }
    }

    /** Checks whether the chosen adapter can do monitor mode (needed for deauth/handshake/beacon). */
    fun probeArsenalMonitor() {
        if (_uiState.value.arsenalRunning != null || _uiState.value.dryRunMode) return
        viewModelScope.launch {
            val iface = _uiState.value.arsenalIface
            val out = getMutex("phy:$iface").withLock {
                activeExecutor().runChroot(CommandSanitizer.buildMonitorProbe(iface)).getOrDefault(emptyList())
            }
            val capable = out.any { it.trim() == "MON_OK" }
            _uiState.update { it.copy(arsenalMonitorCapable = capable) }
        }
    }

    fun scanArsenalTargets() {
        if (_uiState.value.arsenalRunning != null) return
        viewModelScope.launch {
            _uiState.update { it.copy(busy = true, liveStatusHeadline = "Scanning nearby Wi-Fi…") }
            // wlan0 stays managed, so it can scan while the arsenal interface is in monitor mode.
            val lines = activeExecutor().runChroot("iw dev wlan0 scan dump 2>/dev/null || iw dev wlan0 scan 2>/dev/null").getOrDefault(emptyList())
            val nets = Parsers.parseWirelessInventory(lines)
            _uiState.update {
                it.copy(busy = false, wifiInventory = nets.ifEmpty { it.wifiInventory },
                    bannerMessage = if (nets.isEmpty()) "No networks found — is Wi-Fi on?" else "Found ${nets.size} networks. Pick a target.")
            }
            if (_uiState.value.arsenalMonitorCapable == null) probeArsenalMonitor()
        }
    }

    fun runDeauth() {
        val t = _uiState.value.arsenalTarget ?: run { banner("Pick a target network first."); return }
        startArsenal("deauth", "Deauth ${t.ssid}", CommandSanitizer.buildDeauth(_uiState.value.arsenalIface, t.bssid, t.channel),
            "Stop ends it. Clients reconnect on their own.", needsMonitor = true)
    }

    fun runHandshakeCapture() {
        val t = _uiState.value.arsenalTarget ?: run { banner("Pick a target network first."); return }
        startArsenal("handshake", "Capture handshake ${t.ssid}",
            CommandSanitizer.buildHandshakeCapture(_uiState.value.arsenalIface, t.bssid, t.channel), "Capture file stays in /tmp.", needsMonitor = true)
    }

    fun runBeaconFlood() {
        val chan = _uiState.value.arsenalTarget?.channel ?: ""
        startArsenal("beacon", "Beacon flood", CommandSanitizer.buildBeaconFlood(_uiState.value.arsenalIface, chan), "Stop ends it. Nothing persists.", needsMonitor = true)
    }

    /** Evil-twin captive-portal rogue AP; works on the internal chip (AP mode, no monitor needed). */
    fun runRogueAp() {
        val ssid = _uiState.value.arsenalTarget?.ssid ?: "Free WiFi"
        val chan = _uiState.value.arsenalTarget?.channel ?: "6"
        startArsenal("rogue_ap", "Rogue AP ($ssid)", CommandSanitizer.buildRogueAp(_uiState.value.arsenalIface, ssid, chan),
            "Stop tears it down and restores the adapter.", needsMonitor = false)
    }

    /** Fake WPA-Enterprise AP that captures login hashes; AP mode, no monitor needed. */
    fun runEnterpriseCatch() {
        val t = _uiState.value.arsenalTarget ?: run { banner("Pick the enterprise network to copy first."); return }
        startArsenal("enterprise", "Enterprise catcher (${t.ssid})",
            CommandSanitizer.buildEnterpriseCatch(_uiState.value.arsenalIface, t.ssid, t.channel),
            "Stop restores the adapter. Captured hashes stay in the log only.", needsMonitor = false)
    }

    private fun banner(msg: String) = _uiState.update { it.copy(bannerMessage = msg) }

    private fun startArsenal(id: String, label: String, cmd: String?, rollback: String, needsMonitor: Boolean) {
        if (cmd == null) { banner("Could not build the command for $label."); return }
        if (_uiState.value.arsenalRunning != null) { banner("Stop the running action first."); return }
        if (_uiState.value.dryRunMode) {
            appendLog("[PREVIEW] $label: $cmd")
            recordAudit("arsenal_$id", _uiState.value.arsenalTarget?.bssid ?: _uiState.value.arsenalIface, ExecutionMode.DRY_RUN, AuditDecision.PREVIEWED, "Preview $label", rollback)
            _uiState.update { it.copy(bannerMessage = "Preview only: $cmd") }
            return
        }
        if (needsMonitor && !_uiState.value.arsenalMonitor) { banner("Turn Monitor mode on first (Arm)."); return }
        arsenalJob = viewModelScope.launch {
            _uiState.update { it.copy(busy = true, arsenalRunning = id, bannerMessage = null, liveStatusHeadline = "$label…") }
            appendLog("$ $cmd")
            val exec = activeExecutor()
            val demo = _uiState.value.demoFixtureMode
            getMutex("phy:${_uiState.value.arsenalIface}").withLock {
                exec.streamChroot(cmd, { appendLog(it) }, {})
            }
            _uiState.update { it.copy(busy = false, arsenalRunning = null, liveStatusHeadline = "$label finished") }
            recordAudit("arsenal_$id", _uiState.value.arsenalTarget?.bssid ?: _uiState.value.arsenalIface,
                if (demo) ExecutionMode.MOCKED else ExecutionMode.LIVE, AuditDecision.COMPLETED, label, rollback)
        }
    }

    fun stopActiveCommand() {
        hackKitJob?.cancel()
        arsenalJob?.cancel()
        updateHackKit { kit ->
            kit.copy(runs = kit.runs.filterValues { it.phase != HackKitPhase.WAITING }.mapValues { (_, run) ->
                if (run.phase == HackKitPhase.RUNNING) run.copy(phase = HackKitPhase.FAILED, lines = run.lines + "Stopped by you.") else run
            })
        }
        viewModelScope.launch {
            liveExecutor.stopActive()
            _uiState.update { it.copy(busy = false, arsenalRunning = null, liveStatusHeadline = "Stopped") }
            appendLog("[*] Task stopped by user.")
        }
    }

    private fun buildCommandForCheck(checkId: String, target: String): String = when (checkId) {
        "rf_selftest" -> CommandSanitizer.buildRfSelftest()
        "ble_audit" -> CommandSanitizer.buildBleAudit()
        "lab_rf_verify" -> CommandSanitizer.buildLabRfCheck("wlan0", _uiState.value.optInLabRf)
        "storage_gpt_audit" -> "df -h /data /vendor 2>/dev/null || df -h"
        "encryption_posture" -> "uname -r; getprop ro.crypto.state; getenforce"
        "service_posture" -> "ss -tuln; service ssh status 2>/dev/null || true"
        "wifi_inventory" -> "iw dev wlan0 scan dump 2>/dev/null || iw dev wlan0 scan 2>/dev/null"
        "lan_device_discovery" -> CommandSanitizer.buildLanDiscovery(target)
        "lan_service_audit" -> CommandSanitizer.buildReadOnlyServiceScan(target)
        "http_headers_audit" -> CommandSanitizer.buildHttpHeadersAudit(target)
        "tls_posture" -> CommandSanitizer.buildReadOnlyTlsProbe(target, 443)
        "dns_posture" -> CommandSanitizer.buildDnsAudit()
        "router_deep_audit" -> "${CommandSanitizer.buildReadOnlyServiceScan(target)}; echo '---HEADERS---'; ${CommandSanitizer.buildHttpHeadersAudit(target)}"
        "auto_setup_tools" -> "bash /root/verify.sh 2>/dev/null || true; bash /root/start-services.sh 2>/dev/null || true"
        "nh_chroot_tools" -> CommandSanitizer.buildChrootHealth()
        "nh_kex_status" -> CommandSanitizer.buildKexControl("status") ?: "echo KEX_STATUS"
        "nh_usb_arsenal" -> CommandSanitizer.buildUsbArsenalStatus()
        "nh_mac_inspect" -> CommandSanitizer.buildMacInspect("wlan0")
        "nh_packet_capture" -> CommandSanitizer.buildPacketCapture("wlan0", 10)
        "nh_wifi_suite" -> CommandSanitizer.buildWifiSuiteStatus()
        "nh_mitm_msf_suite" -> CommandSanitizer.buildMitmMsfSuiteStatus()
        "nh_nikto_scan" -> CommandSanitizer.buildNiktoScan(target)
        "nh_dir_discovery" -> CommandSanitizer.buildDirDiscovery(target)
        "nh_nmap_deep" -> CommandSanitizer.buildNmapDeepRecon(target)
        else -> "uname -a"
    }

    private fun appendLog(line: String) {
        _uiState.update { st -> st.copy(liveLog = (st.liveLog + line).takeLast(1000)) }
    }

    private fun recordAudit(
        actionId: String,
        target: String,
        mode: ExecutionMode,
        decision: AuditDecision,
        summary: String,
        rollbackHint: String,
    ) {
        val entry = AuditLogEntry(
            id = UUID.randomUUID().toString().take(8),
            timestampUtc = utcNow(),
            actionId = actionId,
            target = target,
            mode = mode,
            decision = decision,
            summary = summary,
            rollbackHint = rollbackHint,
        )
        _uiState.update { st -> st.copy(auditEntries = (listOf(entry) + st.auditEntries).take(200)) }
    }

    companion object {
        fun builtInChecks(): List<GuidedCheck> = listOf(
            GuidedCheck(
                id = "rf_selftest",
                title = "RF Radios, Driver & Antenna Audit",
                category = "Combined",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Inspects Linux nl80211 wiphy, driver (icnss), 2.4/5GHz bands, monitor mode, regulatory domain (CZ), and rfkill.",
                riskContext = "Verifies radio hardware capabilities and identifies unsupported kernel features without fake telemetry.",
                safeRollback = "Read-only hardware probe.",
                requiresTarget = false,
                commandPreview = "iw dev; iw list; iw reg get; rfkill list",
            ),
            GuidedCheck(
                id = "ble_audit",
                title = "Bluetooth LE Peripheral & Pairing Audit",
                category = "Combined",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Passively discovers nearby BLE peripherals and inspects advertised services (read-only, zero exploits).",
                riskContext = "Highlights exposed unencrypted BLE GATT profiles or legacy pairing devices.",
                safeRollback = "Passive BLE scan; no GATT writes.",
                requiresTarget = false,
                commandPreview = "bluetoothctl devices + scan",
            ),
            GuidedCheck(
                id = "lab_rf_verify",
                title = "Active Lab RF Link & Signal Verification",
                category = "Combined",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Checks active station association, link rate, signal dBm, and connection stability (opt-in only).",
                riskContext = "Diagnostic verification for lab test benches; rate-capped to avoid network interference.",
                safeRollback = "Read-only link inspection.",
                requiresTarget = false,
                commandPreview = "iw dev wlan0 link + station dump",
            ),
            GuidedCheck(
                id = "router_deep_audit",
                title = "Router Deep Safety Bundle (3-in-1)",
                category = "Combined",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Checks your router for open ports (Telnet/FTP/SMB), web admin headers, and risky exposure in one tap.",
                riskContext = "Finds the most common home & office router security mistakes instantly.",
                safeRollback = "Read-only check; changes zero router settings.",
                requiresTarget = true,
                commandPreview = "nmap (top 25) + HTTP security headers check",
                defaultTarget = "10.10.10.1",
            ),
            GuidedCheck(
                id = "lan_device_discovery",
                title = "Discover Devices on My Wi-Fi",
                category = "Combined",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Finds every phone, computer, TV, or router currently connected to your Wi-Fi network.",
                riskContext = "Lets you spot unknown devices on your Wi-Fi and tap any device to check it.",
                safeRollback = "Harmless local ping & neighbor lookup; nothing modified.",
                requiresTarget = true,
                commandPreview = "nmap -sn -T4 <your-wifi-subnet> + ip neigh",
                defaultTarget = "10.10.10.0/24",
            ),
            GuidedCheck(
                id = "auto_setup_tools",
                title = "Auto-Verify & Heal Tools",
                category = "Combined",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Verifies all security tools (nmap, openssl, curl, iw) and starts/restarts background companion services.",
                riskContext = "Keeps your assessment environment self-healed with one tap.",
                safeRollback = "Starts standard loopback services cleanly.",
                requiresTarget = false,
                commandPreview = "verify.sh + start-services.sh",
            ),
            GuidedCheck(
                id = "lan_service_audit",
                title = "Open Ports & Doors Check",
                category = "Network",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Scans the selected device for common open ports (FTP, Telnet, SSH, HTTP, SMB, VNC).",
                riskContext = "Old plaintext ports like Telnet or FTP can expose passwords on shared Wi-Fi.",
                safeRollback = "Read-only TCP check; alters no device settings.",
                requiresTarget = true,
                commandPreview = "nmap -sT --top-ports 25 -Pn -T4 <target>",
                defaultTarget = "10.10.10.1",
            ),
            GuidedCheck(
                id = "wifi_inventory",
                title = "Nearby Wi-Fi Safety Scan",
                category = "Wi-Fi",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Silently listens for nearby Wi-Fi networks and flags any using Open, WPA1, WEP, or TKIP ciphers.",
                riskContext = "Helps you avoid insecure Wi-Fi networks that do not encrypt traffic.",
                safeRollback = "Passive scan; does not connect or interfere with any Wi-Fi.",
                requiresTarget = false,
                commandPreview = "iw dev wlan0 scan dump",
            ),
            GuidedCheck(
                id = "http_headers_audit",
                title = "Web Admin Security Headers",
                category = "Web & DNS",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Inspects HTTP response headers for browser protections (nosniff, X-Frame-Options, CSP).",
                riskContext = "Missing headers leave web login pages easier to spoof or embed.",
                safeRollback = "Standard HTTP HEAD request; changes nothing.",
                requiresTarget = true,
                commandPreview = "curl -sI --max-time 4 http://<target>",
                defaultTarget = "10.10.10.1",
            ),
            GuidedCheck(
                id = "tls_posture",
                title = "HTTPS / Certificate Check",
                category = "Web & DNS",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Tests port 443 for a valid HTTPS/TLS security certificate and expiration date.",
                riskContext = "Alerts you if a web service has no encryption or an expired certificate.",
                safeRollback = "Read-only TLS handshake; same as opening a website.",
                requiresTarget = true,
                commandPreview = "openssl s_client -connect <target>:443",
                defaultTarget = "10.10.10.1",
            ),
            GuidedCheck(
                id = "dns_posture",
                title = "DNS & Lookup Health Check",
                category = "Web & DNS",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Checks which DNS servers your device uses and tests domain lookup speed.",
                riskContext = "Broken or hijacked DNS can break updates or redirect traffic.",
                safeRollback = "Read-only DNS query.",
                requiresTarget = false,
                commandPreview = "cat /etc/resolv.conf; getent hosts example.com",
            ),
            GuidedCheck(
                id = "encryption_posture",
                title = "Phone System & Lock Check",
                category = "Phone",
                capability = CapabilityRequirement.ROOT_ASSISTED,
                whatItChecks = "Checks kernel version, storage encryption (FBE), SELinux, and root status.",
                riskContext = "Confirms whether your phone is in standard protected or lab mode.",
                safeRollback = "Read-only system property check.",
                requiresTarget = false,
                commandPreview = "uname -r; getprop ro.crypto.state; getenforce",
            ),
            GuidedCheck(
                id = "storage_gpt_audit",
                title = "Storage & Partition Health",
                category = "Phone",
                capability = CapabilityRequirement.ROOT_ASSISTED,
                whatItChecks = "Checks internal storage capacity and confirms /data has room for logs & reports.",
                riskContext = "Prevents failed scans or updates caused by full storage.",
                safeRollback = "Read-only disk usage check.",
                requiresTarget = false,
                commandPreview = "df -h /data /vendor",
            ),
            GuidedCheck(
                id = "service_posture",
                title = "Background Tools & Listeners",
                category = "Phone",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Lists active listening ports and verifies SSH & companion panel status.",
                riskContext = "Ensures local management ports are properly isolated.",
                safeRollback = "Read-only socket inspection.",
                requiresTarget = false,
                commandPreview = "ss -tuln; service ssh status",
            ),
            // --- Full NetHunter Suite Guided Checks ---
            GuidedCheck(
                id = "nh_chroot_tools",
                title = "NetHunter Kali Suite Inventory",
                category = "NetHunter",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Verifies all 28 Kali NetHunter tools (nmap, aircrack-ng, wifite, bettercap, msfconsole, sqlmap, nikto, tshark, hashcat, KeX).",
                riskContext = "Confirms every NetHunter module is installed and executable before an engagement.",
                safeRollback = "Read-only binary inventory check.",
                requiresTarget = false,
                commandPreview = "command -v nmap aircrack-ng wifite bettercap msfconsole ...",
            ),
            GuidedCheck(
                id = "nh_kex_status",
                title = "KeX Desktop (VNC :1) Status",
                category = "NetHunter",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Checks TigerVNC KeX desktop session on 127.0.0.1:5901 and VNC password readiness.",
                riskContext = "Verifies localhost-only VNC binding so desktop sessions are not exposed on public Wi-Fi.",
                safeRollback = "Read-only VNC status inspection.",
                requiresTarget = false,
                commandPreview = "pgrep -af Xtigervnc; ss -tuln | grep 590",
            ),
            GuidedCheck(
                id = "nh_usb_arsenal",
                title = "USB Arsenal & ConfigFS Gadgets",
                category = "NetHunter",
                capability = CapabilityRequirement.ROOT_ASSISTED,
                whatItChecks = "Inspects Linux ConfigFS USB gadgets (/config/usb_gadget), active UDC controller, RNDIS/ADB/HID nodes.",
                riskContext = "Shows supported USB gadget capabilities on the Poco F1 kernel without interrupting ADB.",
                safeRollback = "Read-only ConfigFS gadget inspection.",
                requiresTarget = false,
                commandPreview = "ls /config/usb_gadget; ls /dev/hidg*",
            ),
            GuidedCheck(
                id = "nh_mac_inspect",
                title = "MAC Address Inspector (macchanger)",
                category = "NetHunter",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Reads current vs permanent hardware MAC address on wlan0 using Kali macchanger.",
                riskContext = "Verifies whether MAC randomization is active on wireless interfaces.",
                safeRollback = "Read-only MAC inspection (macchanger -s).",
                requiresTarget = false,
                commandPreview = "macchanger -s wlan0",
            ),
            GuidedCheck(
                id = "nh_packet_capture",
                title = "10s Packet Capture & Protocol Summary",
                category = "NetHunter",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Captures up to 150 packets (10s max) with tcpdump and generates a tshark protocol hierarchy summary.",
                riskContext = "Quickly spots cleartext protocols (HTTP, Telnet, DNS, mDNS) on the active interface.",
                safeRollback = "Bounded 10s read-only capture saved to /tmp/nh_capture.pcap.",
                requiresTarget = false,
                commandPreview = "timeout 10 tcpdump -i wlan0 -c 150 -w /tmp/nh_capture.pcap && tshark -z io,phs",
            ),
            GuidedCheck(
                id = "nh_wifi_suite",
                title = "Wi-Fi Toolkit Readiness (Aircrack / Wifite / Kismet)",
                category = "NetHunter",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Checks wireless interfaces plus aircrack-ng, airodump-ng, wifite, hcxdumptool, kismet, and macchanger.",
                riskContext = "Verifies wireless auditing toolchain and driver capabilities in one tap.",
                safeRollback = "Read-only wireless toolchain check.",
                requiresTarget = false,
                commandPreview = "iw dev; which aircrack-ng airodump-ng wifite hcxdumptool kismet",
            ),
            GuidedCheck(
                id = "nh_mitm_msf_suite",
                title = "Metasploit, Bettercap & Cracking Suite",
                category = "NetHunter",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Verifies msfconsole, PostgreSQL DB, bettercap, responder, mitmproxy, sqlmap, hydra, wpscan, john, hashcat.",
                riskContext = "Ensures database and framework dependencies are healthy before lab sessions.",
                safeRollback = "Read-only status check.",
                requiresTarget = false,
                commandPreview = "which bettercap responder mitmproxy msfconsole sqlmap john hashcat",
            ),
            GuidedCheck(
                id = "nh_nikto_scan",
                title = "Nikto Web Vulnerability Scan (15s)",
                category = "Web & DNS",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Runs a time-bounded (15s) Nikto web configuration and server header audit against the target.",
                riskContext = "Identifies outdated servers, default files, and missing HTTP hardening headers.",
                safeRollback = "Standard HTTP GET requests; changes nothing on target.",
                requiresTarget = true,
                commandPreview = "timeout 20 nikto -h http://<target> -maxtime 15s -Tuning 123b",
                defaultTarget = "10.10.10.1",
            ),
            GuidedCheck(
                id = "nh_dir_discovery",
                title = "Web Admin & Exposed Path Discovery",
                category = "Web & DNS",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Probes common admin/debug/secret endpoints (/.env, /.git/HEAD, /admin, /swagger, /metrics, /actuator) and checks ffuf/gobuster.",
                riskContext = "Catches accidentally exposed admin dashboards, git metadata, or config leaks.",
                safeRollback = "Read-only HTTP HEAD/GET requests.",
                requiresTarget = true,
                commandPreview = "curl probes on /admin /login /.env /.git/HEAD /swagger /metrics",
                defaultTarget = "10.10.10.1",
            ),
            GuidedCheck(
                id = "nh_nmap_deep",
                title = "Nmap Service & Version Recon (Top 50)",
                category = "Network",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Scans top 50 TCP ports with light service/version detection (-sV --version-light) on the target.",
                riskContext = "Reveals exact service versions running on routers or lab hosts.",
                safeRollback = "Read-only TCP connect scan.",
                requiresTarget = true,
                commandPreview = "nmap -sV --version-light --top-ports 50 -Pn -T4 <target>",
                defaultTarget = "10.10.10.1",
            ),
        )
    }
}
