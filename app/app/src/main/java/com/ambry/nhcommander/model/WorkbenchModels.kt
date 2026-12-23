package com.ambry.nhcommander.model

enum class Severity(val rank: Int, val label: String, val plainLabel: String, val defaultCvss: Double) {
    CRITICAL(4, "CRITICAL", "Immediate Action", 9.1),
    HIGH(3, "HIGH", "High Priority", 7.4),
    MEDIUM(2, "MEDIUM", "Caution / Review", 5.3),
    LOW(1, "LOW", "Advisory", 3.1),
    INFO(0, "INFO", "Good to Know", 0.0),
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
    HTML("Print HTML / PDF", "html"),
}

enum class WorkbenchTab(val title: String, val shortBadge: String) {
    READINESS("Status", "STAT"),
    CHECKS("Checks", "CHK"),
    ARSENAL("Arsenal", "ATK"),
    HACKKIT("Hack Kit", "KIT"),
    PIPELINE("Report", "AUTO"),
    REPORTS("Findings", "FIND"),
    AUDIT("History", "HIST"),
}

enum class UiMode(val label: String) {
    BEGINNER("Beginner"),
    EXPERT("Expert"),
}

enum class WizardStep(val stepNumber: Int, val label: String) {
    TARGET(1, "TARGET"),
    PREFLIGHT(2, "PREFLIGHT"),
    RUNNING(3, "RUNNING"),
    PARSED_OUTPUT(4, "PARSED"),
    REMEDIATION(5, "FIX"),
}

enum class DiffStatus(val label: String) {
    NEW("new"),
    UNCHANGED("unchanged"),
    DRIFTED("drifted"),
    MISSING("missing"),
}

enum class CapabilityRequirement(val label: String) {
    LOCAL_ONLY("Phone Local"),
    ROOT_ASSISTED("Phone System"),
    CHROOT_OPTIONAL("Security Suite"),
}

data class CheckOutcome(
    val status: String, // "PASSED", "WARNING", "INFO", "FAILED", "PREVIEW", "BLOCKED", "UNSUPPORTED"
    val headline: String,
    val plainSummary: String,
    val rawLines: List<String> = emptyList(),
    val timestampUtc: String = "",
    val durationMs: Long = 0L,
    val executedCommand: String = "",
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

data class ScopeNote(
    val noteId: String,
    val operatorName: String,
    val engagementLabel: String,
    val authorizedTargets: String,
    val createdUtc: String,
)

data class RfAdapterCapability(
    val interfaceName: String,
    val phy: String,
    val transport: String, // "wifi" | "ble"
    val driver: String,
    val busType: String,
    val bandsGhz: List<String> = emptyList(),
    val htSupported: Boolean = false,
    val vhtSupported: Boolean = false,
    val heSupported: Boolean = false,
    val dfsSupported: Boolean = false,
    val monitorSupported: Boolean = false,
    val monitorActive: Boolean = false,
    val injectionStatus: String = "UNSUPPORTED",
    val rfkillBlocked: Boolean = false,
    val supportedModes: List<String> = emptyList(),
    val regulatoryDomain: String = "UNKNOWN",
    val txPower: String = "unknown",
    val posture: String = "warn",
    val remediation: String? = null,
)

data class NormalizedAsset(
    val assetId: String,
    val authorizationNoteId: String? = null,
    val transport: String, // "wifi" | "ble" | "lan" | "web" | "rf"
    val identifier: String,
    val firstSeenUtc: String,
    val lastSeenUtc: String,
    val securityPosture: String, // "pass" | "warn" | "fail" | "unsupported"
    val diffStatus: DiffStatus,
    val evidenceSha256: String,
    val metadataSummary: String,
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
    val regulatoryDomain: String = "UNKNOWN",
    val bluetoothSummary: String = "unknown",
    val rfAdapters: List<RfAdapterCapability> = emptyList(),
    val services: Map<String, Boolean> = emptyMap(),
    val listeningPorts: List<String> = emptyList(),
    val kexRunning: Boolean = false,
    val usbGadgetSummary: String = "unknown",
    val installedToolsCount: Int = 0,
    val installedTools: Map<String, Boolean> = emptyMap(),
    val provenance: Provenance = Provenance.MOCKED_FIXTURE,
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
    val ciphers: List<String> = emptyList(),
    val akms: List<String> = emptyList(),
    val pmfStatus: String = "unknown",
    val wpsEnabled: Boolean = false,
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
    val cvssScore: Double = severity.defaultCvss,
    val cvssVector: String = "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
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
    val htmlExport: String = "",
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

data class HackKitTool(
    val id: String,
    val name: String,
    val category: String,
    val url: String,
    val summary: String,
    val task: String,
    val shows: String,
    val next: String,
    val runsOnPhone: Boolean,
    val storageMb: Int,
    val fileNames: List<String>,
) {
    /** The original Hack Kit prompt, ready to paste into an AI assistant. */
    val prompt: String
        get() = "Help me use $name in my own project. $task\n\n" +
            "Use the official project docs ($url) for version-specific details. Flag anything you cannot verify. " +
            "Use fictional data and placeholders only. Do not run commands or change live systems."
}

data class HackKitFile(val name: String, val content: String)

enum class HackKitPhase { WAITING, RUNNING, PASSED, FAILED, PREVIEW }

data class HackKitRun(val phase: HackKitPhase, val lines: List<String> = emptyList())

data class HackKitState(
    val category: String = "",
    val toolId: String = "",
    val runs: Map<String, HackKitRun> = emptyMap(),
    val passed: Set<String> = emptySet(),
) {
    val running: Boolean get() = runs.values.any { it.phase == HackKitPhase.RUNNING || it.phase == HackKitPhase.WAITING }
}

data class WorkbenchUiState(
    val activeTab: WorkbenchTab = WorkbenchTab.READINESS,
    val uiMode: UiMode = UiMode.BEGINNER,
    val wizardStep: WizardStep = WizardStep.TARGET,
    val dryRunMode: Boolean = true,
    val demoFixtureMode: Boolean = false,
    val optInLabRf: Boolean = false,
    val busy: Boolean = false,
    val progressFraction: Float = 0f,
    val liveStatusHeadline: String = "System ready to scan",
    val securityScore: Int = 100,
    val checkCategoryFilter: String = "All",
    val diffFirstOnly: Boolean = true,
    val readiness: DeviceReadiness = DeviceReadiness(),
    val quickTargets: List<QuickTargetChip> = emptyList(),
    val discoveredDevices: List<DiscoveredDevice> = emptyList(),
    val inventoryAssets: List<NormalizedAsset> = emptyList(),
    val scopeNotes: List<ScopeNote> = emptyList(),
    val selectedScopeNoteId: String? = null,
    val targetInput: String = "127.0.0.1",
    val checks: List<GuidedCheck> = emptyList(),
    val checkOutcomes: Map<String, CheckOutcome> = emptyMap(),
    val adapters: List<AdapterStatus> = emptyList(),
    val wifiInventory: List<WirelessNetworkSummary> = emptyList(),
    val channelCongestion: Map<String, Int> = emptyMap(),
    val autoMonitorRunning: Boolean = false,
    val autoCycleCount: Int = 0,
    val autoStageHeadline: String = "",
    val assetTransportFilter: String = "all",
    val liveFindingsBuffer: List<Finding> = emptyList(),
    val importedReportText: String = "",
    val importedFormatLabel: String = "Built-in Sample Fixture",
    val pipelineResult: PipelineResult? = null,
    val severityFilter: Severity? = null,
    val selectedExportFormat: ExportFormat = ExportFormat.MARKDOWN,
    val liveLog: List<String> = emptyList(),
    val auditEntries: List<AuditLogEntry> = emptyList(),
    val bannerMessage: String? = null,
    val hackKit: HackKitState = HackKitState(),
    val arsenalIface: String = "wlan1",
    val arsenalMonitor: Boolean = false,
    val arsenalMonitorCapable: Boolean? = null,
    val arsenalTarget: WirelessNetworkSummary? = null,
    val arsenalRunning: String? = null,
    val showHelpSheet: Boolean = false,
    val showCustomTargetDialog: Boolean = false,
    val showScopeDialog: Boolean = false,
)
