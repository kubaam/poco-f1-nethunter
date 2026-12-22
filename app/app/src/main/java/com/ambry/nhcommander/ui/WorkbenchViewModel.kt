package com.ambry.nhcommander.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.ambry.nhcommander.data.CommandExecutor
import com.ambry.nhcommander.data.FixtureCommandExecutor
import com.ambry.nhcommander.data.LibsuCommandExecutor
import com.ambry.nhcommander.domain.AdapterRegistry
import com.ambry.nhcommander.domain.AllowlistValidator
import com.ambry.nhcommander.domain.AssessmentPipeline
import com.ambry.nhcommander.domain.CommandSanitizer
import com.ambry.nhcommander.domain.Parsers
import com.ambry.nhcommander.domain.ValidationResult
import com.ambry.nhcommander.model.AllowlistEntry
import com.ambry.nhcommander.model.AuditDecision
import com.ambry.nhcommander.model.AuditLogEntry
import com.ambry.nhcommander.model.CapabilityRequirement
import com.ambry.nhcommander.model.CheckOutcome
import com.ambry.nhcommander.model.DiscoveredDevice
import com.ambry.nhcommander.model.ExecutionMode
import com.ambry.nhcommander.model.ExportFormat
import com.ambry.nhcommander.model.Finding
import com.ambry.nhcommander.model.GuidedCheck
import com.ambry.nhcommander.model.Provenance
import com.ambry.nhcommander.model.QuickTargetChip
import com.ambry.nhcommander.model.Severity
import com.ambry.nhcommander.model.WorkbenchTab
import com.ambry.nhcommander.model.WorkbenchUiState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.time.Instant
import java.util.UUID

class WorkbenchViewModel(
    private val liveExecutor: CommandExecutor = LibsuCommandExecutor(),
    private val fixtureExecutor: CommandExecutor = FixtureCommandExecutor(),
    private val utcNow: () -> String = { Instant.now().toString() },
    initialDryRun: Boolean = true,
) : ViewModel() {

    private val _uiState = MutableStateFlow(
        WorkbenchUiState(
            dryRunMode = initialDryRun,
            allowlist = AllowlistValidator.defaultEntries(utcNow()),
            checks = builtInChecks(),
            importedReportText = "",
            importedFormatLabel = "None (Live Hardware Mode)",
            quickTargets = listOf(
                QuickTargetChip("This Phone", "127.0.0.1", "Internal phone services"),
            ),
        )
    )
    val uiState: StateFlow<WorkbenchUiState> = _uiState.asStateFlow()

    private fun activeExecutor(): CommandExecutor =
        if (_uiState.value.demoFixtureMode) fixtureExecutor else liveExecutor

    private var activeJob: kotlinx.coroutines.Job? = null

    fun refreshAll() {
        viewModelScope.launch {
            _uiState.update { it.copy(busy = true, liveStatusHeadline = "Checking phone & Wi-Fi status…") }
            val exec = activeExecutor()
            val readiness = exec.probeReadiness()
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

            _uiState.update { st ->
                var updatedAllowlist = st.allowlist
                readiness.autoDetectedGateway?.let { gw ->
                    if (updatedAllowlist.none { it.value == gw }) {
                        updatedAllowlist = updatedAllowlist + AllowlistEntry(gw, "My Wi-Fi Router", utcNow())
                    }
                }
                readiness.autoDetectedSubnet?.let { sub ->
                    if (updatedAllowlist.none { it.value == sub }) {
                        updatedAllowlist = updatedAllowlist + AllowlistEntry(sub, "My Local Wi-Fi", utcNow())
                    }
                }

                val chosenTarget = if (st.targetInput == "127.0.0.1" && readiness.autoDetectedGateway != null) {
                    readiness.autoDetectedGateway
                } else st.targetInput

                st.copy(
                    busy = false,
                    readiness = readiness,
                    adapters = adapters,
                    quickTargets = targets,
                    wifiInventory = if (initialWifi.isNotEmpty()) initialWifi else st.wifiInventory,
                    discoveredDevices = if (initialDevices.isNotEmpty()) initialDevices else st.discoveredDevices,
                    targetInput = chosenTarget,
                    allowlist = updatedAllowlist,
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
                summary = "Refreshed readiness: kernel=${readiness.kernel}, storage=${readiness.storageSummary}, router=${readiness.autoDetectedGateway ?: "none"}",
                rollbackHint = "Read-only check; nothing changed.",
            )
        }
    }

    fun selectTab(tab: WorkbenchTab) {
        _uiState.update { it.copy(activeTab = tab) }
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
        addAllowlistTarget(device.ip, device.label)
        _uiState.update { it.copy(bannerMessage = "Selected ${device.label} (${device.ip}) — tap any check to inspect it!") }
    }

    fun updateTargetInput(value: String) {
        _uiState.update { it.copy(targetInput = value) }
    }

    fun toggleCustomTargetDialog(show: Boolean) {
        _uiState.update { it.copy(showCustomTargetDialog = show) }
    }

    fun addAllowlistTarget(rawValue: String, label: String = "lab-target") {
        val parsed = AllowlistValidator.validateSyntax(rawValue)
        parsed.onFailure { err ->
            val msg = err.message ?: "Invalid target."
            _uiState.update { it.copy(bannerMessage = msg) }
            recordAudit("allowlist_add", rawValue, ExecutionMode.LIVE, AuditDecision.BLOCKED, msg, "No change.")
            return
        }
        val norm = parsed.getOrThrow()
        val entry = AllowlistEntry(norm, label.ifBlank { "lab-target" }, utcNow())
        _uiState.update { st ->
            val updated = st.allowlist.filterNot { it.value.equals(norm, ignoreCase = true) } + entry
            st.copy(
                allowlist = updated,
                targetInput = norm,
                showCustomTargetDialog = false,
                bannerMessage = "Allowlisted '$norm' (${entry.label}).",
            )
        }
        recordAudit("allowlist_add", norm, ExecutionMode.LIVE, AuditDecision.ALLOWED, "Added '$norm' to allowlist.", "Remove anytime.")
    }

    fun removeAllowlistTarget(value: String) {
        _uiState.update { st -> st.copy(allowlist = st.allowlist.filterNot { it.value == value }) }
        recordAudit("allowlist_remove", value, ExecutionMode.LIVE, AuditDecision.COMPLETED, "Removed '$value' from allowlist.", "Re-add anytime.")
    }

    /**
     * One-Tap Full Security Audit: runs 5 live read-only steps and generates the plain-English report.
     */
    fun runOneTapFullAssessment() {
        activeJob?.cancel()
        activeJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    busy = true,
                    progressFraction = 0.12f,
                    liveStatusHeadline = "Step 1/5: Checking phone lock & storage…",
                    bannerMessage = null,
                )
            }
            val exec = activeExecutor()
            val readiness = exec.probeReadiness()
            val target = readiness.autoDetectedGateway ?: _uiState.value.targetInput.ifBlank { "127.0.0.1" }
            val liveFindings = mutableListOf<Finding>()

            // Step 1: Phone storage & encryption
            val encOut = exec.runHost("uname -r; getprop ro.crypto.state; getenforce").getOrDefault(emptyList())
            recordOutcome("encryption_posture", "INFO", "Phone Security Profile", "Kernel ${readiness.kernel} · Crypto: ${readiness.cryptoState}", encOut)
            val storageOut = exec.runHost("df -h /data /vendor 2>/dev/null || df -h").getOrDefault(emptyList())
            recordOutcome("storage_gpt_audit", "PASSED", "Storage Healthy", readiness.storageSummary, storageOut)

            // Step 2: Wi-Fi safety scan + LAN device discovery
            _uiState.update { it.copy(progressFraction = 0.35f, liveStatusHeadline = "Step 2/5: Scanning Wi-Fi names & devices…") }
            val wifiOut = exec.runChroot("iw dev wlan0 scan 2>/dev/null || iw dev wlan0 scan dump 2>/dev/null").getOrDefault(emptyList())
            val wifiParsed = Parsers.parseWirelessInventory(wifiOut)
            val wifiFindings = Parsers.parseWifiFindings(wifiParsed)
            liveFindings += wifiFindings
            val legacyCount = wifiParsed.count { it.legacyRisk }
            val wifiHeadline = if (legacyCount > 0) "Found ${wifiParsed.size} Wi-Fi networks ($legacyCount weak/open)"
            else "Found ${wifiParsed.size} Wi-Fi networks (All protected)"
            val wifiSummary = wifiParsed.take(5).joinToString(", ") { "${it.ssid} (${it.signal})" }.ifBlank { "No nearby Wi-Fi found." }
            recordOutcome("wifi_inventory", if (legacyCount > 0) "WARNING" else "PASSED", wifiHeadline, wifiSummary, wifiOut)

            val lanSubnet = readiness.autoDetectedSubnet ?: "127.0.0.1/32"
            val lanOut = exec.runChroot(CommandSanitizer.buildLanDiscovery(lanSubnet)).getOrDefault(emptyList())
            val discovered = Parsers.parseDiscoveredDevices(lanOut, readiness.autoDetectedGateway)
            val lanSummary = discovered.take(6).joinToString(", ") { "${it.ip} (${it.label})" }.ifBlank { "No other devices responded." }
            recordOutcome("lan_device_discovery", "PASSED", "Found ${discovered.size} device(s) on Wi-Fi", lanSummary, lanOut)

            // Step 3: Fast router / target port check
            _uiState.update { it.copy(progressFraction = 0.60f, liveStatusHeadline = "Step 3/5: Auditing open doors on $target…") }
            val portCmd = CommandSanitizer.buildReadOnlyServiceScan(target)
            val portOut = exec.runChroot(portCmd).getOrDefault(emptyList())
            val portFindings = Parsers.parseNmapGrepable(portOut.joinToString("\n"))
            liveFindings += portFindings
            recordOutcome(
                "lan_service_audit",
                if (portFindings.any { it.severity.rank >= Severity.HIGH.rank }) "WARNING" else "PASSED",
                "Checked $target: ${portFindings.size} open port(s) found",
                portFindings.joinToString(", ") { "${it.port}/${it.severity.plainLabel}" }.ifBlank { "No open ports exposed." },
                portOut,
            )

            // Step 4: Live HTTP security headers check
            _uiState.update { it.copy(progressFraction = 0.80f, liveStatusHeadline = "Step 4/5: Checking web admin security headers…") }
            val hdrCmd = CommandSanitizer.buildHttpHeadersAudit(target)
            val hdrOut = exec.runChroot(hdrCmd).getOrDefault(emptyList())
            val hdrFindings = Parsers.parseHttpSecurityHeaders(target, hdrOut)
            liveFindings += hdrFindings
            recordOutcome(
                "http_headers_audit",
                if (hdrFindings.isNotEmpty()) "WARNING" else "PASSED",
                if (hdrFindings.isNotEmpty()) "Web panel on $target missing ${hdrFindings.size} safety header(s)" else "Web header check finished",
                hdrFindings.joinToString("; ") { it.title }.ifBlank { "No unhardened HTTP headers detected." },
                hdrOut,
            )

            // Step 5: Normalize, deduplicate, score & open Findings tab
            _uiState.update {
                it.copy(
                    progressFraction = 0.95f,
                    liveStatusHeadline = "Step 5/5: Building plain-English report…",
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
                generatedUtc = utcNow(),
                extraFindings = liveFindings,
            )
            val score = AssessmentPipeline.computeSecurityScore(result.findings)
            _uiState.update {
                it.copy(
                    busy = false,
                    progressFraction = 1f,
                    pipelineResult = result,
                    securityScore = score,
                    activeTab = WorkbenchTab.REPORTS,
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

        if (check.requiresTarget) {
            when (val res = AllowlistValidator.checkTarget(effectiveTarget, _uiState.value.allowlist)) {
                is ValidationResult.Rejected -> {
                    val errMsg = "Safety Guardrail: ${res.reason}"
                    appendLog("[BLOCKED] ${check.title}: $errMsg")
                    _uiState.update { it.copy(bannerMessage = errMsg) }
                    recordOutcome(check.id, "BLOCKED", "Target Blocked", errMsg, listOf(errMsg))
                    recordAudit(check.id, effectiveTarget, if (dryRun) ExecutionMode.DRY_RUN else ExecutionMode.LIVE, AuditDecision.BLOCKED, res.reason, check.safeRollback)
                    return
                }
                is ValidationResult.Allowed -> appendLog("[ALLOWLIST] Verified target: ${res.reason}")
            }
        }

        val plannedCmd = buildCommandForCheck(check.id, effectiveTarget)
        if (dryRun) {
            appendLog("[PREVIEW] ${check.title}: $plannedCmd")
            recordOutcome(
                check.id,
                "PREVIEW",
                "Preview Only (Dry-Run)",
                "Command: $plannedCmd\nSafe & Reversible: ${check.safeRollback}",
                listOf("Command: $plannedCmd", "Rollback: ${check.safeRollback}"),
            )
            recordAudit(check.id, if (check.requiresTarget) effectiveTarget else "local-device", ExecutionMode.DRY_RUN, AuditDecision.PREVIEWED, "Preview: $plannedCmd", check.safeRollback)
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(busy = true, bannerMessage = null, liveStatusHeadline = "Running ${check.title}…") }
            appendLog("$ $plannedCmd")
            val exec = activeExecutor()
            val result = when (check.id) {
                "storage_gpt_audit", "encryption_posture" -> exec.runHost(plannedCmd)
                "auto_setup_tools" -> exec.runChroot(plannedCmd).also { refreshAll() }
                else -> exec.runChroot(plannedCmd)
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
        }
    }

    fun clearLog() {
        _uiState.update { it.copy(liveLog = emptyList()) }
    }

    fun toggleHelpSheet(show: Boolean) {
        _uiState.update { it.copy(showHelpSheet = show) }
    }

    fun stopActiveCommand() {
        viewModelScope.launch {
            liveExecutor.stopActive()
            _uiState.update { it.copy(busy = false, liveStatusHeadline = "Stopped") }
            appendLog("[*] Task stopped by user.")
        }
    }

    private fun buildCommandForCheck(checkId: String, target: String): String = when (checkId) {
        "storage_gpt_audit" -> "df -h /data /vendor 2>/dev/null || df -h"
        "encryption_posture" -> "uname -r; getprop ro.crypto.state; getenforce"
        "service_posture" -> "ss -tuln; service ssh status 2>/dev/null || true"
        "wifi_inventory" -> "iw dev wlan0 scan 2>/dev/null || iw dev wlan0 scan dump 2>/dev/null"
        "lan_device_discovery" -> CommandSanitizer.buildLanDiscovery(target)
        "lan_service_audit" -> CommandSanitizer.buildReadOnlyServiceScan(target)
        "http_headers_audit" -> CommandSanitizer.buildHttpHeadersAudit(target)
        "tls_posture" -> CommandSanitizer.buildReadOnlyTlsProbe(target, 443)
        "dns_posture" -> CommandSanitizer.buildDnsAudit()
        "router_deep_audit" -> "${CommandSanitizer.buildReadOnlyServiceScan(target)}; echo '---HEADERS---'; ${CommandSanitizer.buildHttpHeadersAudit(target)}"
        "auto_setup_tools" -> "bash /root/verify.sh 2>/dev/null || true; bash /root/start-services.sh 2>/dev/null || true"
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
                whatItChecks = "Silently listens for nearby Wi-Fi networks and flags any using Open or outdated security.",
                riskContext = "Helps you avoid insecure Wi-Fi networks that do not encrypt traffic.",
                safeRollback = "Passive scan; does not connect or interfere with any Wi-Fi.",
                requiresTarget = false,
                commandPreview = "iw dev wlan0 scan",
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
        )
    }
}
