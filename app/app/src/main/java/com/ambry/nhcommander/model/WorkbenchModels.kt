package com.ambry.nhcommander.model

enum class Severity(val rank: Int, val label: String, val plainLabel: String) {
    CRITICAL(4, "CRITICAL", "Immediate Action"),
    HIGH(3, "HIGH", "High Priority"),
    MEDIUM(2, "MEDIUM", "Caution / Review"),
    LOW(1, "LOW", "Advisory"),
    INFO(0, "INFO", "Good to Know"),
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
    MARKDOWN("Summary (Markdown)", "md"),
    JSON("JSON Data", "json"),
    SARIF("Security Standard (SARIF)", "sarif.json"),
}

enum class WorkbenchTab(val title: String, val shortBadge: String) {
    READINESS("Status", "STAT"),
    CHECKS("Checks", "CHK"),
    PIPELINE("Auto Report", "AUTO"),
    REPORTS("Findings", "FIND"),
    AUDIT("History", "HIST"),
}

enum class CapabilityRequirement(val label: String) {
    LOCAL_ONLY("Phone Local"),
    ROOT_ASSISTED("Phone System"),
    CHROOT_OPTIONAL("Security Suite"),
}

data class CheckOutcome(
    val status: String, // "PASSED", "WARNING", "INFO", "FAILED", "PREVIEW", "BLOCKED"
    val headline: String,
    val plainSummary: String,
    val rawLines: List<String> = emptyList(),
    val timestampUtc: String = "",
)

data class QuickTargetChip(
    val label: String,
    val value: String,
    val description: String,
)

data class DiscoveredDevice(
    val ip: String,
    val mac: String = "",
    val label: String = "Device on Wi-Fi",
    val state: String = "Online",
)

data class DeviceReadiness(
    val kernel: String = "unknown",
    val cryptoState: String = "unknown",
    val selinuxMode: String = "unknown",
    val wlanIp: String = "down",
    val autoDetectedGateway: String? = null,
    val autoDetectedSubnet: String? = null,
    val storageSummary: String = "Storage ready",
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
    val defaultTarget: String = "127.0.0.1",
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
    val progressFraction: Float = 0f,
    val liveStatusHeadline: String = "System ready to scan",
    val securityScore: Int = 100,
    val checkCategoryFilter: String = "All",
    val readiness: DeviceReadiness = DeviceReadiness(),
    val quickTargets: List<QuickTargetChip> = emptyList(),
    val discoveredDevices: List<DiscoveredDevice> = emptyList(),
    val targetInput: String = "127.0.0.1",
    val allowlist: List<AllowlistEntry> = emptyList(),
    val checks: List<GuidedCheck> = emptyList(),
    val checkOutcomes: Map<String, CheckOutcome> = emptyMap(),
    val adapters: List<AdapterStatus> = emptyList(),
    val wifiInventory: List<WirelessNetworkSummary> = emptyList(),
    val liveFindingsBuffer: List<Finding> = emptyList(),
    val importedReportText: String = "",
    val importedFormatLabel: String = "Built-in Sample Fixture",
    val pipelineResult: PipelineResult? = null,
    val severityFilter: Severity? = null,
    val selectedExportFormat: ExportFormat = ExportFormat.MARKDOWN,
    val liveLog: List<String> = emptyList(),
    val auditEntries: List<AuditLogEntry> = emptyList(),
    val bannerMessage: String? = null,
    val showHelpSheet: Boolean = false,
    val showCustomTargetDialog: Boolean = false,
)
