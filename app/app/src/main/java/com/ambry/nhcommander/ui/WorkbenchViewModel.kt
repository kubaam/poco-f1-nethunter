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
import com.ambry.nhcommander.model.ExecutionMode
import com.ambry.nhcommander.model.ExportFormat
import com.ambry.nhcommander.model.GuidedCheck
import com.ambry.nhcommander.model.Provenance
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
) : ViewModel() {

    private val _uiState = MutableStateFlow(
        WorkbenchUiState(
            allowlist = AllowlistValidator.defaultEntries(utcNow()),
            checks = builtInChecks(),
            importedReportText = FixtureCommandExecutor.SAMPLE_COMBINED_REPORT,
            importedFormatLabel = "Sample Nmap XML Fixture",
        )
    )
    val uiState: StateFlow<WorkbenchUiState> = _uiState.asStateFlow()

    private fun activeExecutor(): CommandExecutor =
        if (_uiState.value.demoFixtureMode) fixtureExecutor else liveExecutor

    fun refreshAll() {
        viewModelScope.launch {
            _uiState.update { it.copy(busy = true) }
            val exec = activeExecutor()
            val readiness = exec.probeReadiness()
            val bins = exec.probeChrootBinaries(AdapterRegistry.pinnedAdapters.map { it.requiredBinary })
            val adapters = AdapterRegistry.pinnedAdapters.map { spec ->
                AdapterRegistry.verifyAdapter(spec, binaryPresent = bins[spec.requiredBinary] == true)
            }
            _uiState.update {
                it.copy(
                    busy = false,
                    readiness = readiness,
                    adapters = adapters,
                    bannerMessage = if (readiness.rootAvailable == false && !it.demoFixtureMode) {
                        "Root not granted — local report pipeline & dry-run previews remain available."
                    } else null,
                )
            }
            recordAudit(
                actionId = "inventory_refresh",
                target = "local-device",
                mode = if (readiness.provenance == Provenance.MOCKED_FIXTURE) ExecutionMode.MOCKED else ExecutionMode.LIVE,
                decision = AuditDecision.COMPLETED,
                summary = "Refreshed readiness (${readiness.provenance.badge}): kernel=${readiness.kernel}, root=${readiness.rootAvailable}",
                rollbackHint = "Read-only probe; no system files touched.",
            )
        }
    }

    fun selectTab(tab: WorkbenchTab) {
        _uiState.update { it.copy(activeTab = tab) }
    }

    fun toggleDryRun(enabled: Boolean) {
        _uiState.update { it.copy(dryRunMode = enabled) }
        appendLog("[guardrail] Dry-Run Mode ${if (enabled) "ENABLED" else "DISABLED (live execution armed)"}")
    }

    fun toggleDemoFixtureMode(enabled: Boolean) {
        _uiState.update { it.copy(demoFixtureMode = enabled) }
        appendLog("[mode] Switched provenance source to ${if (enabled) "DEMO FIXTURE" else "HARDWARE"}")
        refreshAll()
    }

    fun updateTargetInput(value: String) {
        _uiState.update { it.copy(targetInput = value) }
    }

    fun addAllowlistTarget(rawValue: String, label: String = "lab-target") {
        val parsed = AllowlistValidator.validateSyntax(rawValue)
        parsed.onFailure { err ->
            val msg = err.message ?: "Invalid target."
            _uiState.update { it.copy(bannerMessage = msg) }
            recordAudit(
                actionId = "allowlist_add",
                target = rawValue,
                mode = ExecutionMode.LIVE,
                decision = AuditDecision.BLOCKED,
                summary = msg,
                rollbackHint = "No change applied.",
            )
            return
        }
        val norm = parsed.getOrThrow()
        val entry = AllowlistEntry(norm, label.ifBlank { "lab-target" }, utcNow())
        _uiState.update { st ->
            val updated = st.allowlist.filterNot { it.value.equals(norm, ignoreCase = true) } + entry
            st.copy(allowlist = updated, targetInput = norm, bannerMessage = "Added '$norm' to explicit allowlist.")
        }
        recordAudit(
            actionId = "allowlist_add",
            target = norm,
            mode = ExecutionMode.LIVE,
            decision = AuditDecision.ALLOWED,
            summary = "Added '$norm' to explicit target allowlist.",
            rollbackHint = "Tap remove on the allowlist chip to revoke.",
        )
    }

    fun removeAllowlistTarget(value: String) {
        _uiState.update { st ->
            st.copy(allowlist = st.allowlist.filterNot { it.value == value })
        }
        recordAudit(
            actionId = "allowlist_remove",
            target = value,
            mode = ExecutionMode.LIVE,
            decision = AuditDecision.COMPLETED,
            summary = "Removed '$value' from explicit target allowlist.",
            rollbackHint = "Re-add '$value' via Allowlist manager.",
        )
    }

    fun executeGuidedCheck(check: GuidedCheck, forceDryRun: Boolean? = null) {
        val dryRun = forceDryRun ?: _uiState.value.dryRunMode
        val target = _uiState.value.targetInput.trim().ifBlank { "127.0.0.1" }

        if (check.requiresTarget) {
            when (val res = AllowlistValidator.checkTarget(target, _uiState.value.allowlist)) {
                is ValidationResult.Rejected -> {
                    appendLog("[BLOCKED] ${check.title}: ${res.reason}")
                    _uiState.update { it.copy(bannerMessage = res.reason) }
                    recordAudit(
                        actionId = check.id,
                        target = target,
                        mode = if (dryRun) ExecutionMode.DRY_RUN else ExecutionMode.LIVE,
                        decision = AuditDecision.BLOCKED,
                        summary = res.reason,
                        rollbackHint = check.safeRollback,
                    )
                    return
                }
                is ValidationResult.Allowed -> appendLog("[ALLOWLIST] ${res.reason}")
            }
        }

        val plannedCmd = buildCommandForCheck(check.id, target)
        if (dryRun) {
            appendLog("[DRY-RUN] ${check.title}")
            appendLog("  What it checks : ${check.whatItChecks}")
            appendLog("  Planned cmd    : $plannedCmd")
            appendLog("  Safe rollback  : ${check.safeRollback}")
            recordAudit(
                actionId = check.id,
                target = if (check.requiresTarget) target else "local-device",
                mode = ExecutionMode.DRY_RUN,
                decision = AuditDecision.PREVIEWED,
                summary = "Dry-run preview: $plannedCmd",
                rollbackHint = check.safeRollback,
            )
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(busy = true, bannerMessage = null) }
            appendLog("$ $plannedCmd")
            val exec = activeExecutor()
            val result = when (check.id) {
                "storage_gpt_audit", "encryption_posture" -> exec.runHost(plannedCmd)
                "service_posture", "wifi_inventory", "tls_posture", "lan_service_audit" -> exec.runChroot(plannedCmd)
                else -> exec.runHost(plannedCmd)
            }
            result.onSuccess { lines ->
                lines.forEach { appendLog(it) }
                if (check.id == "wifi_inventory") {
                    val parsedWifi = Parsers.parseWirelessInventory(lines)
                    _uiState.update { it.copy(wifiInventory = parsedWifi) }
                    appendLog("[*] Parsed ${parsedWifi.size} nearby wireless AP(s) (read-only posture view).")
                }
                recordAudit(
                    actionId = check.id,
                    target = if (check.requiresTarget) target else "local-device",
                    mode = if (_uiState.value.demoFixtureMode) ExecutionMode.MOCKED else ExecutionMode.LIVE,
                    decision = AuditDecision.COMPLETED,
                    summary = "Completed ${check.title} (${lines.size} output lines).",
                    rollbackHint = check.safeRollback,
                )
            }.onFailure { err ->
                appendLog("[!] Check failed: ${err.message}")
                recordAudit(
                    actionId = check.id,
                    target = if (check.requiresTarget) target else "local-device",
                    mode = ExecutionMode.LIVE,
                    decision = AuditDecision.FAILED,
                    summary = err.message ?: "Execution failed",
                    rollbackHint = check.safeRollback,
                )
            }
            _uiState.update { it.copy(busy = false) }
        }
    }

    fun updateImportedReport(rawText: String) {
        val label = runCatching { Parsers.parseImportedAuto(rawText).first }.getOrDefault("Unrecognized")
        _uiState.update { it.copy(importedReportText = rawText, importedFormatLabel = label) }
    }

    fun loadSampleReportPreset(preset: String) {
        val (label, text) = when (preset) {
            "zap" -> "Sample ZAP JSON" to """{"site":[{"@name":"https://lab.local","alerts":[{"pluginid":"10021","name":"X-Content-Type-Options Header Missing","riskcode":"1","desc":"Missing nosniff header","solution":"Add X-Content-Type-Options: nosniff","instances":[{"uri":"https://lab.local/"}]}]}]}"""
            "sarif" -> "Sample SARIF 2.1.0" to """{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Trivy","rules":[{"id":"DS002","name":"Root user in container"}]}},"results":[{"ruleId":"DS002","level":"error","message":{"text":"Container runs as root"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"Dockerfile"},"region":{"startLine":5}}}]}]}]}"""
            else -> "Sample Nmap XML" to FixtureCommandExecutor.SAMPLE_COMBINED_REPORT
        }
        _uiState.update { it.copy(importedReportText = text, importedFormatLabel = label) }
        appendLog("[pipeline] Loaded $label (${text.length} bytes)")
    }

    fun runAssessmentPipeline(includeImported: Boolean = true) {
        viewModelScope.launch {
            _uiState.update { it.copy(busy = true, bannerMessage = null) }
            val state = _uiState.value
            val imported = if (includeImported) state.importedReportText else ""
            val result = runCatching {
                AssessmentPipeline.run(
                    readiness = state.readiness,
                    importedRawText = imported,
                    generatedUtc = utcNow(),
                )
            }
            result.onSuccess { res ->
                _uiState.update {
                    it.copy(
                        busy = false,
                        pipelineResult = res,
                        activeTab = WorkbenchTab.REPORTS,
                    )
                }
                appendLog(
                    "[pipeline] Completed 5 stages: ${res.metrics.rawCount} raw -> ${res.metrics.deduplicatedCount} deduped (merged ${res.metrics.duplicatesMerged})."
                )
                recordAudit(
                    actionId = "pipeline_run",
                    target = "workbench",
                    mode = if (res.provenance == Provenance.MOCKED_FIXTURE) ExecutionMode.MOCKED else ExecutionMode.LIVE,
                    decision = AuditDecision.COMPLETED,
                    summary = "Pipeline produced ${res.metrics.deduplicatedCount} findings (merged ${res.metrics.duplicatesMerged} duplicates).",
                    rollbackHint = "Read-only normalization & report generation.",
                )
            }.onFailure { err ->
                val msg = "Report parse error: ${err.message}"
                _uiState.update { it.copy(busy = false, bannerMessage = msg) }
                appendLog("[!] $msg")
                recordAudit(
                    actionId = "pipeline_run",
                    target = "workbench",
                    mode = ExecutionMode.LIVE,
                    decision = AuditDecision.FAILED,
                    summary = msg,
                    rollbackHint = "Check imported Nmap/ZAP/SARIF syntax.",
                )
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
            _uiState.update { it.copy(busy = false) }
            appendLog("[*] Stop requested for active diagnostic task.")
        }
    }

    private fun buildCommandForCheck(checkId: String, target: String): String = when (checkId) {
        "storage_gpt_audit" -> "df -h /data /vendor; ls -l /dev/block/by-name/userdata 2>/dev/null || true"
        "encryption_posture" -> "uname -r; getprop ro.crypto.state; getenforce; id"
        "service_posture" -> "ss -tuln; grep -iE '^(PasswordAuthentication|PermitRootLogin)' /etc/ssh/sshd_config 2>/dev/null || true"
        "wifi_inventory" -> "iw dev wlan0 scan"
        "tls_posture" -> CommandSanitizer.buildReadOnlyTlsProbe(target, 443)
        "lan_service_audit" -> CommandSanitizer.buildReadOnlyServiceScan(target)
        else -> "uname -a"
    }

    private fun appendLog(line: String) {
        _uiState.update { st ->
            val next = (st.liveLog + line).takeLast(1000)
            st.copy(liveLog = next)
        }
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
        _uiState.update { st ->
            st.copy(auditEntries = (listOf(entry) + st.auditEntries).take(200))
        }
    }

    companion object {
        fun builtInChecks(): List<GuidedCheck> = listOf(
            GuidedCheck(
                id = "encryption_posture",
                title = "Encryption & Kernel Readiness",
                category = "Device Readiness",
                capability = CapabilityRequirement.ROOT_ASSISTED,
                whatItChecks = "Reads kernel release, ro.crypto.state (FBE), SELinux mode, and root capability.",
                riskContext = "Flags unencrypted userdata or permissive SELinux before running lab assessments.",
                safeRollback = "Read-only query; run `setenforce 1` if SELinux was toggled during diagnostics.",
                requiresTarget = false,
                commandPreview = "uname -r; getprop ro.crypto.state; getenforce",
            ),
            GuidedCheck(
                id = "storage_gpt_audit",
                title = "Storage & Partition Health",
                category = "Storage Integrity",
                capability = CapabilityRequirement.ROOT_ASSISTED,
                whatItChecks = "Inspects /data capacity, mount state, and userdata block device mapping.",
                riskContext = "Confirms available space for reports and chroot integrity before pipeline runs.",
                safeRollback = "Read-only inspection; use gpt/fix_gpt.py audit + rollback manifest for GPT recovery.",
                requiresTarget = false,
                commandPreview = "df -h /data /vendor; ls -l /dev/block/by-name/userdata",
            ),
            GuidedCheck(
                id = "service_posture",
                title = "Chroot Services & SSH Policy",
                category = "Service Hardening",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Audits active listening sockets and SSH PasswordAuthentication / PermitRootLogin.",
                riskContext = "Catches wildcard listeners (0.0.0.0) or password SSH left open on lab Wi-Fi.",
                safeRollback = "Restore /etc/ssh/sshd_config backup and run `service ssh reload`.",
                requiresTarget = false,
                commandPreview = "ss -tuln; grep -iE 'PasswordAuthentication|PermitRootLogin' /etc/ssh/sshd_config",
            ),
            GuidedCheck(
                id = "wifi_inventory",
                title = "Passive Wireless Posture Scan",
                category = "Wireless Audit",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Performs a passive managed-mode scan on wlan0 to flag legacy WEP/WPA1/Open APs.",
                riskContext = "Identifies unencrypted or legacy-cipher access points in the lab without transmitting probes/frames.",
                safeRollback = "Passive read-only scan; interface state is unchanged.",
                requiresTarget = false,
                commandPreview = "iw dev wlan0 scan",
            ),
            GuidedCheck(
                id = "tls_posture",
                title = "Allowlisted TLS & Certificate Audit",
                category = "TLS Posture",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Verifies TLS handshake, certificate subject, issuer, and expiry on an allowlisted target.",
                riskContext = "Detects expired or misconfigured TLS certificates on lab endpoints.",
                safeRollback = "Read-only TLS handshake; no target state is modified.",
                requiresTarget = true,
                commandPreview = "openssl s_client -connect <allowlisted>:443 | openssl x509 -dates",
            ),
            GuidedCheck(
                id = "lan_service_audit",
                title = "Allowlisted Service Inventory",
                category = "Network Posture",
                capability = CapabilityRequirement.CHROOT_OPTIONAL,
                whatItChecks = "Runs a bounded TCP connect/version inventory (--top-ports 50) against an allowlisted target.",
                riskContext = "Surfaces unintended plaintext ports (FTP/Telnet/HTTP/VNC) inside the lab scope.",
                safeRollback = "Read-only TCP connect scan; revert firewall rules if ports are restricted afterward.",
                requiresTarget = true,
                commandPreview = "nmap -sT -sV --top-ports 50 -Pn -T3 <allowlisted> -oG -",
            ),
        )
    }
}
