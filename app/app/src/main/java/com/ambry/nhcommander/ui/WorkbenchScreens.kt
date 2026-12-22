package com.ambry.nhcommander.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.ambry.nhcommander.model.AdapterStatus
import com.ambry.nhcommander.model.AuditDecision
import com.ambry.nhcommander.model.ExportFormat
import com.ambry.nhcommander.model.Finding
import com.ambry.nhcommander.model.GuidedCheck
import com.ambry.nhcommander.model.Provenance
import com.ambry.nhcommander.model.Severity
import com.ambry.nhcommander.model.WorkbenchTab
import com.ambry.nhcommander.model.WorkbenchUiState
import com.ambry.nhcommander.ui.theme.NhAmber
import com.ambry.nhcommander.ui.theme.NhBlue
import com.ambry.nhcommander.ui.theme.NhGreen
import com.ambry.nhcommander.ui.theme.NhRed
import java.io.File

private val MONO = FontFamily.Monospace

@Composable
fun WorkbenchApp(viewModel: WorkbenchViewModel) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    WorkbenchScaffold(
        state = state,
        onSelectTab = viewModel::selectTab,
        onToggleDryRun = viewModel::toggleDryRun,
        onToggleDemoFixture = viewModel::toggleDemoFixtureMode,
        onRefresh = viewModel::refreshAll,
        onTargetInputChange = viewModel::updateTargetInput,
        onAddAllowlist = viewModel::addAllowlistTarget,
        onRemoveAllowlist = viewModel::removeAllowlistTarget,
        onRunCheck = viewModel::executeGuidedCheck,
        onStop = viewModel::stopActiveCommand,
        onImportedTextChange = viewModel::updateImportedReport,
        onLoadSamplePreset = viewModel::loadSampleReportPreset,
        onRunPipeline = viewModel::runAssessmentPipeline,
        onSeverityFilter = viewModel::setSeverityFilter,
        onSelectExportFormat = viewModel::setExportFormat,
        onCurrentExportPayload = viewModel::currentExportPayload,
        onClearLog = viewModel::clearLog,
        onToggleHelp = viewModel::toggleHelpSheet,
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WorkbenchScaffold(
    state: WorkbenchUiState,
    onSelectTab: (WorkbenchTab) -> Unit,
    onToggleDryRun: (Boolean) -> Unit,
    onToggleDemoFixture: (Boolean) -> Unit,
    onRefresh: () -> Unit,
    onTargetInputChange: (String) -> Unit,
    onAddAllowlist: (String, String) -> Unit,
    onRemoveAllowlist: (String) -> Unit,
    onRunCheck: (GuidedCheck, Boolean?) -> Unit,
    onStop: () -> Unit,
    onImportedTextChange: (String) -> Unit,
    onLoadSamplePreset: (String) -> Unit,
    onRunPipeline: (Boolean) -> Unit,
    onSeverityFilter: (Severity?) -> Unit,
    onSelectExportFormat: (ExportFormat) -> Unit,
    onCurrentExportPayload: () -> String,
    onClearLog: () -> Unit,
    onToggleHelp: (Boolean) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    Scaffold(
        containerColor = cs.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = cs.surface,
                    titleContentColor = cs.onSurface,
                ),
                title = {
                    Column {
                        Text(
                            "NH Commander",
                            fontWeight = FontWeight.Bold,
                            fontSize = 18.sp,
                            modifier = Modifier.testTag("app_title"),
                        )
                        Text(
                            "Defensive Workbench · ${state.readiness.provenance.badge}",
                            color = cs.primary,
                            fontFamily = MONO,
                            fontSize = 11.sp,
                        )
                    }
                },
                actions = {
                    if (state.busy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = cs.primary,
                        )
                        Spacer(Modifier.width(8.dp))
                        TextButton(onClick = onStop) { Text("Stop", color = cs.error) }
                    }
                    TextButton(
                        onClick = { onToggleHelp(true) },
                        modifier = Modifier.testTag("help_button"),
                    ) {
                        Text("Policy", color = cs.secondary)
                    }
                },
            )
        },
        bottomBar = {
            NavigationBar(containerColor = cs.surface) {
                WorkbenchTab.entries.forEach { tab ->
                    NavigationBarItem(
                        selected = state.activeTab == tab,
                        onClick = { onSelectTab(tab) },
                        modifier = Modifier.testTag("tab_${tab.name.lowercase()}"),
                        icon = {
                            val badge = when (tab) {
                                WorkbenchTab.READINESS -> "DEV"
                                WorkbenchTab.CHECKS -> "CHK"
                                WorkbenchTab.PIPELINE -> "PIP"
                                WorkbenchTab.REPORTS -> "RPT"
                                WorkbenchTab.AUDIT -> "LOG"
                            }
                            Text(badge, fontFamily = MONO, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                        },
                        label = { Text(tab.title, maxLines = 1, overflow = TextOverflow.Ellipsis, fontSize = 11.sp) },
                    )
                }
            }
        },
    ) { pad ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(pad)
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            GuardrailStrip(
                state = state,
                onToggleDryRun = onToggleDryRun,
                onToggleDemoFixture = onToggleDemoFixture,
            )

            state.bannerMessage?.let { msg ->
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(cs.secondaryContainer)
                        .padding(10.dp),
                ) {
                    Text(msg, color = cs.onSecondaryContainer, fontSize = 12.sp)
                }
            }

            Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                when (state.activeTab) {
                    WorkbenchTab.READINESS -> ReadinessTab(
                        state = state,
                        onRefresh = onRefresh,
                        onTargetInputChange = onTargetInputChange,
                        onAddAllowlist = onAddAllowlist,
                        onRemoveAllowlist = onRemoveAllowlist,
                    )
                    WorkbenchTab.CHECKS -> ChecksTab(
                        state = state,
                        onTargetInputChange = onTargetInputChange,
                        onRunCheck = onRunCheck,
                    )
                    WorkbenchTab.PIPELINE -> PipelineTab(
                        state = state,
                        onImportedTextChange = onImportedTextChange,
                        onLoadSamplePreset = onLoadSamplePreset,
                        onRunPipeline = onRunPipeline,
                    )
                    WorkbenchTab.REPORTS -> ReportsTab(
                        state = state,
                        onSeverityFilter = onSeverityFilter,
                        onSelectExportFormat = onSelectExportFormat,
                        onCurrentExportPayload = onCurrentExportPayload,
                        onGoToPipeline = { onSelectTab(WorkbenchTab.PIPELINE) },
                    )
                    WorkbenchTab.AUDIT -> AuditTab(
                        state = state,
                        onClearLog = onClearLog,
                    )
                }
            }
        }
    }

    if (state.showHelpSheet) {
        AlertDialog(
            onDismissRequest = { onToggleHelp(false) },
            title = { Text("Defensive Scope & Responsible Use") },
            text = {
                Text(
                    "NH Commander is strictly white-hat and lab-scoped:\n\n" +
                        "1. Explicit Allowlist: Target-scoped checks validate IP/CIDR/hostname before building commands.\n" +
                        "2. Dry-Run Default: Preview exact commands and safe rollbacks before running live checks.\n" +
                        "3. No Offensive Payloads: Exploit builders, deauth floods, and password crackers are excluded.\n" +
                        "4. Structured Audit Trail: Every preview, block, execution, and export is logged with UTC timestamps.",
                    fontSize = 13.sp,
                )
            },
            confirmButton = {
                Button(onClick = { onToggleHelp(false) }) { Text("Understood") }
            },
        )
    }
}

@Composable
private fun GuardrailStrip(
    state: WorkbenchUiState,
    onToggleDryRun: (Boolean) -> Unit,
    onToggleDemoFixture: (Boolean) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    ElevatedCard(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Dry-Run", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.width(6.dp))
                Switch(
                    checked = state.dryRunMode,
                    onCheckedChange = onToggleDryRun,
                    modifier = Modifier.testTag("switch_dry_run"),
                )
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Demo Fixture", fontSize = 12.sp, color = cs.onSurfaceVariant)
                Spacer(Modifier.width(6.dp))
                Switch(
                    checked = state.demoFixtureMode,
                    onCheckedChange = onToggleDemoFixture,
                    modifier = Modifier.testTag("switch_demo_fixture"),
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ReadinessTab(
    state: WorkbenchUiState,
    onRefresh: () -> Unit,
    onTargetInputChange: (String) -> Unit,
    onAddAllowlist: (String, String) -> Unit,
    onRemoveAllowlist: (String) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val r = state.readiness
    var labelInput by remember { mutableStateOf("lab-host") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Device & Kernel Posture", fontWeight = FontWeight.Bold, fontSize = 16.sp)
                    OutlinedButton(onClick = onRefresh, modifier = Modifier.testTag("btn_refresh_readiness")) {
                        Text("Refresh")
                    }
                }
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    StatusChip("kernel: ${r.kernel.substringBefore("-")}", cs.primary)
                    StatusChip("crypto: ${r.cryptoState}", if (r.cryptoState == "encrypted") NhGreen else NhAmber)
                    StatusChip("selinux: ${r.selinuxMode}", if (r.selinuxMode.equals("Enforcing", true)) NhGreen else NhAmber)
                    StatusChip("root: ${r.rootAvailable ?: "checking"}", if (r.rootAvailable == true) NhGreen else NhBlue)
                    StatusChip("chroot: ${if (r.chrootPresent) "ready" else "absent"}", if (r.chrootPresent) NhGreen else NhAmber)
                    StatusChip("wlan0: ${r.wlanIp}", cs.secondary)
                }
                if (r.services.isNotEmpty()) {
                    Text("Core Services", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        r.services.forEach { (svc, up) ->
                            StatusChip("${if (up) "UP" else "DOWN"} $svc", if (up) NhGreen else cs.onSurfaceVariant)
                        }
                    }
                }
            }
        }

        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Explicit Target Allowlist", fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Text(
                    "Active network/TLS checks only run against targets listed here (IP, CIDR, or hostname).",
                    color = cs.onSurfaceVariant,
                    fontSize = 12.sp,
                )
                OutlinedTextField(
                    value = state.targetInput,
                    onValueChange = onTargetInputChange,
                    label = { Text("IP / CIDR / Hostname") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().testTag("input_allowlist_target"),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = labelInput,
                        onValueChange = { labelInput = it },
                        label = { Text("Label") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    Button(
                        onClick = { onAddAllowlist(state.targetInput, labelInput) },
                        modifier = Modifier.testTag("btn_add_allowlist"),
                    ) { Text("Allowlist") }
                }
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    state.allowlist.forEach { entry ->
                        FilterChip(
                            selected = true,
                            onClick = { onRemoveAllowlist(entry.value) },
                            label = { Text("${entry.value} ×", fontFamily = MONO, fontSize = 11.sp) },
                        )
                    }
                }
            }
        }

        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Pinned Optional Adapters", fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Text(
                    "External tools use pinned versions + SHA-256 verification and degrade cleanly when absent.",
                    color = cs.onSurfaceVariant,
                    fontSize = 12.sp,
                )
                state.adapters.forEach { ad -> AdapterRow(ad) }
            }
        }
    }
}

@Composable
private fun AdapterRow(ad: AdapterStatus) {
    val cs = MaterialTheme.colorScheme
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(cs.surfaceVariant)
            .padding(10.dp),
        verticalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("${ad.spec.name} v${ad.spec.version}", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
            Text(ad.stateLabel, fontFamily = MONO, fontSize = 11.sp, color = if (ad.binaryFound) NhGreen else NhAmber)
        }
        Text("Fallback: ${ad.spec.fallbackBehavior}", color = cs.onSurfaceVariant, fontSize = 11.5.sp)
    }
}

@Composable
private fun ChecksTab(
    state: WorkbenchUiState,
    onTargetInputChange: (String) -> Unit,
    onRunCheck: (GuidedCheck, Boolean?) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            OutlinedTextField(
                value = state.targetInput,
                onValueChange = onTargetInputChange,
                label = { Text("Target for allowlisted checks") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth().testTag("input_check_target"),
            )
        }
        items(state.checks, key = { it.id }) { check ->
            ElevatedCard(modifier = Modifier.fillMaxWidth().testTag("check_card_${check.id}")) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(check.title, fontWeight = FontWeight.Bold, fontSize = 15.sp, modifier = Modifier.weight(1f))
                        StatusChip(check.capability.label, cs.secondary)
                    }
                    Text("What it checks: ${check.whatItChecks}", fontSize = 12.sp, color = cs.onSurface)
                    Text("Risk context: ${check.riskContext}", fontSize = 12.sp, color = cs.onSurfaceVariant)
                    Text("Safe rollback: ${check.safeRollback}", fontSize = 12.sp, color = NhGreen)
                    Text(
                        check.commandPreview,
                        fontFamily = MONO,
                        fontSize = 11.sp,
                        color = cs.onSurfaceVariant,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(Color(0xFF06090D))
                            .padding(8.dp),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = { onRunCheck(check, true) },
                            modifier = Modifier.weight(1f).testTag("btn_dryrun_${check.id}"),
                        ) { Text("Preview Dry-Run") }
                        Button(
                            onClick = { onRunCheck(check, null) },
                            modifier = Modifier.weight(1f).testTag("btn_run_${check.id}"),
                        ) { Text(if (state.dryRunMode) "Run (Dry)" else "Run Live") }
                    }
                }
            }
        }
        if (state.wifiInventory.isNotEmpty()) {
            item {
                ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Passive Wireless Posture (${state.wifiInventory.size} APs)", fontWeight = FontWeight.Bold)
                        state.wifiInventory.forEach { ap ->
                            Text(
                                "${ap.ssid} · ch ${ap.channel} · ${ap.signal} · ${ap.securityPosture}",
                                fontFamily = MONO,
                                fontSize = 11.5.sp,
                                color = if (ap.legacyRisk) NhAmber else NhGreen,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PipelineTab(
    state: WorkbenchUiState,
    onImportedTextChange: (String) -> Unit,
    onLoadSamplePreset: (String) -> Unit,
    onRunPipeline: (Boolean) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("5-Stage Assessment Pipeline", fontWeight = FontWeight.Bold, fontSize = 16.sp)
                Text(
                    "inventory -> posture_audit -> normalize -> deduplicate -> prioritized export",
                    fontFamily = MONO,
                    fontSize = 11.5.sp,
                    color = cs.primary,
                )
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(onClick = { onLoadSamplePreset("nmap") }) { Text("Load Sample Nmap") }
                    OutlinedButton(onClick = { onLoadSamplePreset("zap") }) { Text("Load Sample ZAP") }
                    OutlinedButton(onClick = { onLoadSamplePreset("sarif") }) { Text("Load Sample SARIF") }
                }
                Text("Detected input format: ${state.importedFormatLabel}", fontSize = 12.sp, color = cs.secondary)
                OutlinedTextField(
                    value = state.importedReportText,
                    onValueChange = onImportedTextChange,
                    label = { Text("Imported Nmap XML / gnmap / OWASP ZAP JSON / SARIF 2.1.0") },
                    minLines = 5,
                    maxLines = 9,
                    modifier = Modifier.fillMaxWidth().testTag("input_pipeline_report"),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { onRunPipeline(true) },
                        modifier = Modifier.weight(1f).testTag("btn_run_pipeline_full"),
                    ) { Text("Run Full Pipeline") }
                    OutlinedButton(
                        onClick = { onRunPipeline(false) },
                        modifier = Modifier.weight(1f).testTag("btn_run_pipeline_device"),
                    ) { Text("Device Posture Only") }
                }
            }
        }

        state.pipelineResult?.let { res ->
            ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        "Last Run: ${res.metrics.rawCount} raw -> ${res.metrics.deduplicatedCount} deduped (merged ${res.metrics.duplicatesMerged})",
                        fontWeight = FontWeight.Bold,
                        color = cs.primary,
                    )
                    res.stages.forEach { st ->
                        Text(
                            "[${st.status}] ${st.title}: in=${st.inputCount} out=${st.outputCount} — ${st.notes}",
                            fontFamily = MONO,
                            fontSize = 11.5.sp,
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ReportsTab(
    state: WorkbenchUiState,
    onSeverityFilter: (Severity?) -> Unit,
    onSelectExportFormat: (ExportFormat) -> Unit,
    onCurrentExportPayload: () -> String,
    onGoToPipeline: () -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    var saveStatus by remember { mutableStateOf<String?>(null) }
    val res = state.pipelineResult

    if (res == null) {
        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("No assessment report generated yet", fontWeight = FontWeight.Bold, fontSize = 16.sp)
                Text(
                    "Run the 5-stage Pipeline to normalize device posture and imported scanner findings into JSON, Markdown, or SARIF 2.1.0.",
                    color = cs.onSurfaceVariant,
                    fontSize = 13.sp,
                )
                Button(onClick = onGoToPipeline) { Text("Open Pipeline") }
            }
        }
        return
    }

    val filtered = res.findings.filter { state.severityFilter == null || it.severity == state.severityFilter }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Remediation Queue (${filtered.size} / ${res.findings.size})",
                        fontWeight = FontWeight.Bold,
                        fontSize = 16.sp,
                        modifier = Modifier.testTag("reports_header"),
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        FilterChip(
                            selected = state.severityFilter == null,
                            onClick = { onSeverityFilter(null) },
                            label = { Text("All") },
                        )
                        Severity.entries.forEach { sev ->
                            FilterChip(
                                selected = state.severityFilter == sev,
                                onClick = { onSeverityFilter(sev) },
                                label = { Text(sev.label) },
                            )
                        }
                    }
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        ExportFormat.entries.forEach { fmt ->
                            FilterChip(
                                selected = state.selectedExportFormat == fmt,
                                onClick = { onSelectExportFormat(fmt) },
                                modifier = Modifier.testTag("chip_export_${fmt.name.lowercase()}"),
                                label = { Text(fmt.label) },
                            )
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = {
                                val text = onCurrentExportPayload()
                                clipboard.setText(AnnotatedString(text))
                                saveStatus = "Copied ${state.selectedExportFormat.label} (${text.length} chars) to clipboard."
                            },
                            modifier = Modifier.weight(1f).testTag("btn_copy_export"),
                        ) { Text("Copy Export") }
                        OutlinedButton(
                            onClick = {
                                val text = onCurrentExportPayload()
                                val dir = File(context.getExternalFilesDir("reports"), "")
                                dir.mkdirs()
                                val outFile = File(dir, "nhcommander-report.${state.selectedExportFormat.extension}")
                                outFile.writeText(text, Charsets.UTF_8)
                                saveStatus = "Saved to ${outFile.absolutePath}"
                            },
                            modifier = Modifier.weight(1f).testTag("btn_save_export"),
                        ) { Text("Save File") }
                    }
                    saveStatus?.let { Text(it, color = cs.primary, fontFamily = MONO, fontSize = 11.sp) }
                }
            }
        }
        items(filtered, key = { it.fingerprint }) { finding ->
            FindingCard(finding)
        }
    }
}

@Composable
private fun FindingCard(f: Finding) {
    val cs = MaterialTheme.colorScheme
    val sevColor = when (f.severity) {
        Severity.CRITICAL, Severity.HIGH -> NhRed
        Severity.MEDIUM -> NhAmber
        Severity.LOW -> NhBlue
        Severity.INFO -> NhGreen
    }
    ElevatedCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(f.title, fontWeight = FontWeight.Bold, fontSize = 14.5.sp, modifier = Modifier.weight(1f))
                StatusChip(f.severity.label, sevColor)
            }
            Text(
                "${f.ruleId} · ${f.asset} · score ${f.priorityScore()} · merged ${f.duplicateCount}x (${f.sources.joinToString(",")})",
                fontFamily = MONO,
                fontSize = 11.sp,
                color = cs.onSurfaceVariant,
            )
            Text("Evidence: ${f.evidence}", fontSize = 12.sp, color = cs.onSurface)
            Text("Remediation: ${f.remediation}", fontSize = 12.sp, color = NhGreen)
            Text("Safe rollback: ${f.safeRollback}", fontSize = 11.5.sp, color = cs.onSurfaceVariant)
        }
    }
}

@Composable
private fun AuditTab(
    state: WorkbenchUiState,
    onClearLog: () -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val clipboard = LocalClipboardManager.current
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        item {
            ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("Live Structured Output (${state.liveLog.size})", fontWeight = FontWeight.Bold)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            TextButton(onClick = { clipboard.setText(AnnotatedString(state.liveLog.joinToString("\n"))) }) {
                                Text("Copy")
                            }
                            TextButton(onClick = onClearLog) { Text("Clear") }
                        }
                    }
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 90.dp, max = 200.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .background(Color(0xFF05080B))
                            .padding(8.dp)
                            .verticalScroll(rememberScrollState()),
                    ) {
                        Text(
                            state.liveLog.ifEmpty { listOf("No command output yet.") }.joinToString("\n"),
                            fontFamily = MONO,
                            fontSize = 11.sp,
                            color = cs.primary,
                        )
                    }
                }
            }
        }
        item {
            Text("UTC Audit Ledger (${state.auditEntries.size})", fontWeight = FontWeight.Bold, fontSize = 15.sp)
        }
        items(state.auditEntries, key = { it.id }) { entry ->
            val color = when (entry.decision) {
                AuditDecision.BLOCKED, AuditDecision.FAILED -> NhRed
                AuditDecision.PREVIEWED -> NhBlue
                AuditDecision.ALLOWED, AuditDecision.COMPLETED -> NhGreen
            }
            ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("${entry.actionId} (${entry.target})", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        StatusChip("${entry.decision.name}/${entry.mode.name}", color)
                    }
                    Text(entry.timestampUtc, fontFamily = MONO, fontSize = 10.5.sp, color = cs.onSurfaceVariant)
                    Text(entry.summary, fontSize = 12.sp)
                    Text("Rollback: ${entry.rollbackHint}", fontSize = 11.sp, color = cs.onSurfaceVariant)
                }
            }
        }
    }
}

@Composable
private fun StatusChip(text: String, accent: Color) {
    val cs = MaterialTheme.colorScheme
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(cs.surfaceVariant)
            .border(1.dp, accent.copy(alpha = 0.65f), RoundedCornerShape(50))
            .padding(horizontal = 9.dp, vertical = 3.dp),
    ) {
        Text(text, color = accent, fontFamily = MONO, fontSize = 10.5.sp, fontWeight = FontWeight.Medium)
    }
}
