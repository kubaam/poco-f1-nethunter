package com.ambry.nhcommander.model

enum class Severity(val rank: Int, val label: String) {
    CRITICAL(4, "CRITICAL"),
    HIGH(3, "HIGH"),
    MEDIUM(2, "MEDIUM"),
    LOW(1, "LOW"),
    INFO(0, "INFO"),
}

enum class ExecutionMode {
    DRY_RUN,
    LIVE,
    MOCKED,
}

enum class AuditDecision {
    ALLOWED,
    BLOCKED,
    PREVIEWED,
    COMPLETED,
    FAILED,
}

enum class Provenance(val badge: String) {
    HARDWARE("REAL HARDWARE"),
    MOCKED_FIXTURE("DEMO FIXTURE"),
}

enum class ExportFormat(val label: String, val extension: String) {
    JSON("JSON", "json"),
    MARKDOWN("Markdown", "md"),
    SARIF("SARIF 2.1.0", "sarif.json"),
}

enum class WorkbenchTab(val title: String) {
    READINESS("Readiness"),
    CHECKS("Checks"),
    PIPELINE("Pipeline"),
    REPORTS("Reports"),
    AUDIT("Audit"),
}

enum class CapabilityRequirement(val label: String) {
    LOCAL_ONLY("Local OK"),
    ROOT_ASSISTED("Root Assisted"),
    CHROOT_OPTIONAL("Chroot Optional"),
}

data class DeviceReadiness(
    val kernel: String = "unknown",
    val cryptoState: String = "unknown",
    val selinuxMode: String = "unknown",
    val wlanIp: String = "down",
    val externalAdapter: String? = null,
    val rootAvailable: Boolean? = null,
    val chrootPresent: Boolean = false,
    val gptHealthy: Boolean? = null,
    val sshPasswordAuth: String = "unknown",
    val services: Map<String, Boolean> = emptyMap(),
    val listeningPorts: List<String> = emptyList(),
    val provenance: Provenance = Provenance.MOCKED_FIXTURE,
)

data class AllowlistEntry(
    val value: String,
    val label: String,
    val addedAtUtc: String,
)

data class GuidedCheck(
    val id: String,
    val title: String,
    val category: String,
    val capability: CapabilityRequirement,
    val whatItChecks: String,
    val riskContext: String,
    val safeRollback: String,
    val requiresTarget: Boolean,
    val commandPreview: String,
)

data class WirelessNetworkSummary(
    val ssid: String,
    val bssid: String,
    val channel: String,
    val signal: String,
    val securityPosture: String,
    val legacyRisk: Boolean,
)

data class Finding(
    val fingerprint: String,
    val ruleId: String,
    val title: String,
    val severity: Severity,
    val category: String,
    val asset: String,
    val evidence: String,
    val whatItChecks: String,
    val riskContext: String,
    val remediation: String,
    val safeRollback: String,
    val sourceTool: String,
    val confidence: Double = 0.9,
    val sources: List<String> = listOf(sourceTool),
    val duplicateCount: Int = 1,
    val port: Int? = null,
) {
    fun priorityScore(): Double {
        val base = when (severity) {
            Severity.CRITICAL -> 100.0
            Severity.HIGH -> 75.0
            Severity.MEDIUM -> 45.0
            Severity.LOW -> 20.0
            Severity.INFO -> 5.0
        }
        return kotlin.math.round(base * confidence.coerceIn(0.1, 1.0) * 100.0) / 100.0
    }
}

data class PipelineStageState(
    val id: String,
    val title: String,
    val status: String,
    val inputCount: Int,
    val outputCount: Int,
    val notes: String,
)

data class PipelineMetrics(
    val rawCount: Int = 0,
    val deduplicatedCount: Int = 0,
    val duplicatesMerged: Int = 0,
    val elapsedMs: Long = 0L,
)

data class PipelineResult(
    val generatedUtc: String,
    val provenance: Provenance,
    val stages: List<PipelineStageState>,
    val findings: List<Finding>,
    val metrics: PipelineMetrics,
    val jsonExport: String,
    val markdownExport: String,
    val sarifExport: String,
)

data class AuditLogEntry(
    val id: String,
    val timestampUtc: String,
    val actionId: String,
    val target: String,
    val mode: ExecutionMode,
    val decision: AuditDecision,
    val summary: String,
    val rollbackHint: String,
)

data class AdapterSpec(
    val id: String,
    val name: String,
    val version: String,
    val requiredBinary: String,
    val expectedSha256: String,
    val license: String,
    val whatItChecks: String,
    val fallbackBehavior: String,
)

data class AdapterStatus(
    val spec: AdapterSpec,
    val binaryFound: Boolean,
    val checksumVerified: Boolean?,
    val stateLabel: String,
)

data class WorkbenchUiState(
    val activeTab: WorkbenchTab = WorkbenchTab.READINESS,
    val dryRunMode: Boolean = true,
    val demoFixtureMode: Boolean = false,
    val busy: Boolean = false,
    val readiness: DeviceReadiness = DeviceReadiness(),
    val targetInput: String = "127.0.0.1",
    val allowlist: List<AllowlistEntry> = emptyList(),
    val checks: List<GuidedCheck> = emptyList(),
    val adapters: List<AdapterStatus> = emptyList(),
    val wifiInventory: List<WirelessNetworkSummary> = emptyList(),
    val importedReportText: String = "",
    val importedFormatLabel: String = "Auto-detect (Nmap / ZAP / SARIF)",
    val pipelineResult: PipelineResult? = null,
    val severityFilter: Severity? = null,
    val selectedExportFormat: ExportFormat = ExportFormat.MARKDOWN,
    val liveLog: List<String> = emptyList(),
    val auditEntries: List<AuditLogEntry> = emptyList(),
    val bannerMessage: String? = null,
    val showHelpSheet: Boolean = false,
)
