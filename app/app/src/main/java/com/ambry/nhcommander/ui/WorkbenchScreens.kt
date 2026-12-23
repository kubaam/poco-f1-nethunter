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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.ui.graphics.Brush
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
import com.ambry.nhcommander.model.AuditDecision
import com.ambry.nhcommander.model.DiffStatus
import com.ambry.nhcommander.model.DiscoveredDevice
import com.ambry.nhcommander.model.ExportFormat
import com.ambry.nhcommander.model.Finding
import com.ambry.nhcommander.model.GuidedCheck
import com.ambry.nhcommander.model.HackKitTool
import com.ambry.nhcommander.model.NormalizedAsset
import com.ambry.nhcommander.model.QuickTargetChip
import com.ambry.nhcommander.model.RfAdapterCapability
import com.ambry.nhcommander.model.ScopeNote
import com.ambry.nhcommander.model.Severity
import com.ambry.nhcommander.model.UiMode
import com.ambry.nhcommander.model.WizardStep
import com.ambry.nhcommander.model.WorkbenchTab
import com.ambry.nhcommander.model.WorkbenchUiState
import com.ambry.nhcommander.ui.theme.NhAmber
import com.ambry.nhcommander.ui.theme.NhBlue
import com.ambry.nhcommander.ui.theme.NhGreen
import com.ambry.nhcommander.ui.theme.NhRed
import java.io.File

private val MONO = FontFamily.Monospace
private val CATEGORIES = listOf("All", "Combined", "NetHunter", "Network", "Wi-Fi", "Web & DNS", "Phone")

@Composable
fun WorkbenchApp(viewModel: WorkbenchViewModel) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    WorkbenchScaffold(
        state = state,
        onSelectTab = viewModel::selectTab,
        onSelectCategory = viewModel::setCheckCategoryFilter,
        onToggleUiMode = viewModel::toggleUiMode,
        onSetWizardStep = viewModel::setWizardStep,
        onToggleDiffFirst = viewModel::toggleDiffFirstOnly,
        onToggleOptInLabRf = viewModel::toggleOptInLabRf,
        onToggleDryRun = viewModel::toggleDryRun,
        onToggleDemoFixture = viewModel::toggleDemoFixtureMode,
        onRefresh = viewModel::refreshAll,
        onSelectQuickTarget = viewModel::selectQuickTarget,
        onSelectDiscoveredDevice = viewModel::selectDiscoveredDevice,
        onToggleCustomTargetDialog = viewModel::toggleCustomTargetDialog,
        onToggleScopeDialog = viewModel::toggleScopeDialog,
        onSelectScopeNote = viewModel::selectScopeNote,
        onCreateScopeNote = viewModel::createScopeNote,
        onToggleAutoMonitor = {
            if (state.autoMonitorRunning) viewModel.stopAutoMonitor() else viewModel.startAutoMonitor()
        },
        onToggleKex = viewModel::toggleKexDesktop,
        onControlService = viewModel::controlService,
        onSelectAssetTransport = viewModel::setAssetTransportFilter,
        onSoftReset = viewModel::softResetAdapter,
        onSetCustomTarget = viewModel::setCustomTarget,
        onRunOneTapFull = viewModel::runOneTapFullAssessment,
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
        onSelectKitCategory = viewModel::selectHackKitCategory,
        onSelectKitTool = viewModel::selectHackKitTool,
        onRunKit = viewModel::runHackKit,
        onSetArsenalIface = viewModel::setArsenalIface,
        onArmMonitor = viewModel::armMonitor,
        onScanArsenal = viewModel::scanArsenalTargets,
        onSelectArsenalTarget = viewModel::selectArsenalTarget,
        onRogueAp = viewModel::runRogueAp,
        onEnterprise = viewModel::runEnterpriseCatch,
        onDeauth = viewModel::runDeauth,
        onHandshake = viewModel::runHandshakeCapture,
        onBeacon = viewModel::runBeaconFlood,
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WorkbenchScaffold(
    state: WorkbenchUiState,
    onSelectTab: (WorkbenchTab) -> Unit,
    onSelectCategory: (String) -> Unit,
    onToggleUiMode: (UiMode) -> Unit,
    onSetWizardStep: (WizardStep) -> Unit,
    onToggleDiffFirst: (Boolean) -> Unit,
    onToggleOptInLabRf: (Boolean) -> Unit,
    onToggleDryRun: (Boolean) -> Unit,
    onToggleDemoFixture: (Boolean) -> Unit,
    onRefresh: () -> Unit,
    onSelectQuickTarget: (QuickTargetChip) -> Unit,
    onSelectDiscoveredDevice: (DiscoveredDevice) -> Unit,
    onToggleCustomTargetDialog: (Boolean) -> Unit,
    onToggleScopeDialog: (Boolean) -> Unit,
    onSelectScopeNote: (String?) -> Unit,
    onCreateScopeNote: (String, String, String) -> Unit,
    onToggleAutoMonitor: () -> Unit,
    onToggleKex: (Boolean) -> Unit,
    onControlService: (String, Boolean) -> Unit,
    onSelectAssetTransport: (String) -> Unit,
    onSoftReset: (String) -> Unit,
    onSetCustomTarget: (String, String) -> Unit,
    onRunOneTapFull: () -> Unit,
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
    onSelectKitCategory: (String) -> Unit,
    onSelectKitTool: (String) -> Unit,
    onRunKit: (List<HackKitTool>) -> Unit,
    onSetArsenalIface: (String) -> Unit,
    onArmMonitor: (Boolean) -> Unit,
    onScanArsenal: () -> Unit,
    onSelectArsenalTarget: (com.ambry.nhcommander.model.WirelessNetworkSummary) -> Unit,
    onRogueAp: () -> Unit,
    onEnterprise: () -> Unit,
    onDeauth: () -> Unit,
    onHandshake: () -> Unit,
    onBeacon: () -> Unit,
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
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                "NH Commander",
                                fontWeight = FontWeight.Bold,
                                fontSize = 17.sp,
                                modifier = Modifier.testTag("app_title"),
                            )
                            Spacer(Modifier.width(6.dp))
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(if (state.uiMode == UiMode.BEGINNER) cs.primaryContainer else cs.tertiaryContainer)
                                    .clickable {
                                        onToggleUiMode(if (state.uiMode == UiMode.BEGINNER) UiMode.EXPERT else UiMode.BEGINNER)
                                    }
                                    .padding(horizontal = 6.dp, vertical = 2.dp),
                            ) {
                                Text(
                                    "${state.uiMode.label} Mode",
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = if (state.uiMode == UiMode.BEGINNER) cs.onPrimaryContainer else cs.onTertiaryContainer,
                                    modifier = Modifier.testTag("btn_toggle_ui_mode"),
                                )
                            }
                        }
                        Text(
                            state.liveStatusHeadline,
                            color = cs.primary,
                            fontSize = 11.5.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                },
                actions = {
                    if (state.busy || state.hackKit.running) {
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
                        Text("Safety Guide", color = cs.secondary)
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
                            Text(tab.shortBadge, fontFamily = MONO, fontSize = 11.sp, fontWeight = FontWeight.Bold)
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
                .padding(horizontal = 12.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            EasyControlBar(
                state = state,
                onToggleDryRun = onToggleDryRun,
                onToggleDemoFixture = onToggleDemoFixture,
                onToggleOptInLabRf = onToggleOptInLabRf,
            )

            // 5-Step Wizard Progress Bar
            if (state.activeTab != WorkbenchTab.HACKKIT && state.activeTab != WorkbenchTab.ARSENAL) {
                WizardBar(
                    activeStep = state.wizardStep,
                    onSelectStep = onSetWizardStep,
                )
            }

            if (state.busy && state.progressFraction > 0f) {
                LinearProgressIndicator(
                    progress = { state.progressFraction },
                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(4.dp)),
                    color = cs.primary,
                )
            }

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
                    WorkbenchTab.READINESS -> EasyReadinessTab(
                        state = state,
                        onRefresh = onRefresh,
                        onSelectQuickTarget = onSelectQuickTarget,
                        onSelectDiscoveredDevice = onSelectDiscoveredDevice,
                        onRunOneTapFull = onRunOneTapFull,
                        onRunCheck = onRunCheck,
                        onSoftReset = onSoftReset,
                        onOpenCustomDialog = { onToggleCustomTargetDialog(true) },
                        onOpenScopeDialog = { onToggleScopeDialog(true) },
                        onSelectScopeNote = onSelectScopeNote,
                        onToggleDiffFirst = onToggleDiffFirst,
                        onToggleAutoMonitor = onToggleAutoMonitor,
                        onToggleKex = onToggleKex,
                        onControlService = onControlService,
                        onSelectAssetTransport = onSelectAssetTransport,
                        onOpenChecksTab = { onSelectTab(WorkbenchTab.CHECKS) },
                    )
                    WorkbenchTab.CHECKS -> EasyChecksTab(
                        state = state,
                        onSelectCategory = onSelectCategory,
                        onSelectQuickTarget = onSelectQuickTarget,
                        onSelectDiscoveredDevice = onSelectDiscoveredDevice,
                        onOpenCustomDialog = { onToggleCustomTargetDialog(true) },
                        onRunCheck = onRunCheck,
                    )
                    WorkbenchTab.ARSENAL -> ArsenalTab(
                        state = state,
                        onSetIface = onSetArsenalIface,
                        onArm = onArmMonitor,
                        onScan = onScanArsenal,
                        onSelectTarget = onSelectArsenalTarget,
                        onRogueAp = onRogueAp,
                        onEnterprise = onEnterprise,
                        onDeauth = onDeauth,
                        onHandshake = onHandshake,
                        onBeacon = onBeacon,
                        onStop = onStop,
                    )
                    WorkbenchTab.HACKKIT -> HackKitTab(
                        kit = state.hackKit,
                        busy = state.busy || state.hackKit.running,
                        preview = state.dryRunMode,
                        onSelectCategory = onSelectKitCategory,
                        onSelectTool = onSelectKitTool,
                        onRun = onRunKit,
                    )
                    WorkbenchTab.PIPELINE -> EasyPipelineTab(
                        state = state,
                        onRunOneTapFull = onRunOneTapFull,
                        onRunPipeline = onRunPipeline,
                        onLoadSamplePreset = onLoadSamplePreset,
                        onImportedTextChange = onImportedTextChange,
                    )
                    WorkbenchTab.REPORTS -> EasyReportsTab(
                        state = state,
                        onSeverityFilter = onSeverityFilter,
                        onSelectExportFormat = onSelectExportFormat,
                        onCurrentExportPayload = onCurrentExportPayload,
                        onGoToPipeline = { onSelectTab(WorkbenchTab.PIPELINE) },
                    )
                    WorkbenchTab.AUDIT -> EasyAuditTab(
                        state = state,
                        onClearLog = onClearLog,
                    )
                }
            }
        }
    }

    if (state.showScopeDialog) {
        ScopeNoteDialog(
            onDismiss = { onToggleScopeDialog(false) },
            onCreate = onCreateScopeNote,
        )
    }

    if (state.showCustomTargetDialog) {
        CustomTargetDialog(
            currentTarget = state.targetInput,
            onDismiss = { onToggleCustomTargetDialog(false) },
            onSetTarget = onSetCustomTarget,
        )
    }

    if (state.showHelpSheet) {
        AlertDialog(
            onDismissRequest = { onToggleHelp(false) },
            title = { Text("Plain-English Safety Guide") },
            text = {
                Text(
                    "NH Commander makes security auditing easy for everyone:\n\n" +
                        "1. Zero Typing: Tap 'Run Full Safety Check Now' or pick your Router/Wi-Fi chip.\n" +
                        "2. Safe & Read-Only: Every check only inspects settings or standard ports — it never attacks or breaks devices.\n" +
                        "3. Security Score (0-100): Shows how safe your phone and Wi-Fi router are right now.\n" +
                        "4. Preview Mode: Turn 'Preview Only' ON if you want to see the command without running it.",
                    fontSize = 13.sp,
                )
            },
            confirmButton = {
                Button(onClick = { onToggleHelp(false) }) { Text("Got it") }
            },
        )
    }
}

@Composable
private fun EasyControlBar(
    state: WorkbenchUiState,
    onToggleDryRun: (Boolean) -> Unit,
    onToggleDemoFixture: (Boolean) -> Unit,
    onToggleOptInLabRf: (Boolean) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    ElevatedCard(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        if (state.dryRunMode) "Preview Only" else "Live Mode",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = if (state.dryRunMode) NhAmber else NhGreen,
                    )
                    Spacer(Modifier.width(6.dp))
                    Switch(
                        checked = state.dryRunMode,
                        onCheckedChange = onToggleDryRun,
                        modifier = Modifier.testTag("switch_dry_run"),
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Demo Mode", fontSize = 11.5.sp, color = cs.onSurfaceVariant)
                    Spacer(Modifier.width(6.dp))
                    Switch(
                        checked = state.demoFixtureMode,
                        onCheckedChange = onToggleDemoFixture,
                        modifier = Modifier.testTag("switch_demo_fixture"),
                    )
                }
            }
            if (state.uiMode == UiMode.EXPERT) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text("Opt-In Lab RF Active Probes", fontSize = 11.5.sp, color = cs.onSurfaceVariant)
                    Switch(
                        checked = state.optInLabRf,
                        onCheckedChange = onToggleOptInLabRf,
                        modifier = Modifier.testTag("switch_opt_in_rf"),
                    )
                }
            }
        }
    }
}

@Composable
private fun WizardBar(
    activeStep: WizardStep,
    onSelectStep: (WizardStep) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        WizardStep.entries.forEach { step ->
            val isCurrent = activeStep == step
            val isPassed = activeStep.stepNumber > step.stepNumber
            val bg = when {
                isCurrent -> cs.primary
                isPassed -> cs.primaryContainer
                else -> cs.surfaceVariant
            }
            val textColor = when {
                isCurrent -> cs.onPrimary
                isPassed -> cs.onPrimaryContainer
                else -> cs.onSurfaceVariant
            }
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .background(bg)
                    .clickable { onSelectStep(step) }
                    .padding(horizontal = 9.dp, vertical = 4.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    "${step.stepNumber}.${step.label}",
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    color = textColor,
                    fontFamily = MONO,
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun EasyReadinessTab(
    state: WorkbenchUiState,
    onRefresh: () -> Unit,
    onSelectQuickTarget: (QuickTargetChip) -> Unit,
    onSelectDiscoveredDevice: (DiscoveredDevice) -> Unit,
    onRunOneTapFull: () -> Unit,
    onRunCheck: (GuidedCheck, Boolean?) -> Unit,
    onSoftReset: (String) -> Unit,
    onOpenCustomDialog: () -> Unit,
    onOpenScopeDialog: () -> Unit,
    onSelectScopeNote: (String?) -> Unit,
    onToggleDiffFirst: (Boolean) -> Unit,
    onToggleAutoMonitor: () -> Unit,
    onToggleKex: (Boolean) -> Unit,
    onControlService: (String, Boolean) -> Unit,
    onSelectAssetTransport: (String) -> Unit,
    onOpenChecksTab: () -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val r = state.readiness
    val scoreColor = when {
        state.securityScore >= 80 -> NhGreen
        state.securityScore >= 50 -> NhAmber
        else -> NhRed
    }
    val scoreVerdict = when {
        state.securityScore >= 80 -> "Looking Good — low risk detected"
        state.securityScore >= 50 -> "Fair — a few simple fixes recommended"
        else -> "Action Needed — check Findings tab"
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        // Hero Gradient Card + Security Score
        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(
                        Brush.verticalGradient(listOf(cs.primaryContainer, cs.surface))
                    )
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Check Everything", fontWeight = FontWeight.Bold, fontSize = 18.sp, color = cs.onPrimaryContainer)
                        Text(scoreVerdict, fontSize = 12.sp, color = scoreColor, fontWeight = FontWeight.SemiBold)
                    }
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(14.dp))
                            .background(cs.surface)
                            .border(1.5.dp, scoreColor, RoundedCornerShape(14.dp))
                            .padding(horizontal = 12.dp, vertical = 6.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Text("${state.securityScore}", fontWeight = FontWeight.Bold, fontSize = 20.sp, color = scoreColor)
                            Text("SCORE", fontSize = 9.sp, color = cs.onSurfaceVariant)
                        }
                    }
                }
                Text(
                    "One tap tests your phone's security, nearby Wi-Fi, router open ports, and web protections — zero typing.",
                    fontSize = 12.5.sp,
                    color = cs.onSurface,
                )
                Button(
                    onClick = onRunOneTapFull,
                    modifier = Modifier.fillMaxWidth().testTag("btn_run_one_tap_full"),
                    colors = ButtonDefaults.buttonColors(containerColor = cs.primary, contentColor = cs.onPrimary),
                ) {
                    Text(if (state.busy) "Scanning…" else "Run Full Safety Check Now", fontWeight = FontWeight.Bold, fontSize = 14.sp)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    state.checks.find { it.id == "lan_device_discovery" }?.let { disc ->
                        OutlinedButton(
                            onClick = { onRunCheck(disc, null) },
                            enabled = !state.busy,
                            modifier = Modifier.weight(1f).testTag("btn_home_discover_wifi"),
                        ) { Text("Find Wi-Fi Devices", fontSize = 12.sp) }
                    }
                    OutlinedButton(
                        onClick = onOpenChecksTab,
                        modifier = Modifier.weight(1f),
                    ) { Text("All ${state.checks.size} Checks", fontSize = 12.sp) }
                }
                Row(
                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).background(cs.surface.copy(alpha = 0.6f)).padding(8.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            if (state.autoMonitorRunning) "Auto-Monitor: Active" else "Auto-Monitor: Idle",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold,
                            color = if (state.autoMonitorRunning) NhGreen else cs.onSurface,
                        )
                        Text(
                            state.autoStageHeadline.ifBlank { "Runs 1-by-1 sequential checks with zero typing" },
                            fontSize = 10.5.sp,
                            color = cs.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Button(
                        onClick = onToggleAutoMonitor,
                        modifier = Modifier.testTag("btn_toggle_auto_monitor"),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (state.autoMonitorRunning) cs.error else cs.secondary,
                            contentColor = if (state.autoMonitorRunning) cs.onError else cs.onSecondary,
                        ),
                    ) {
                        Text(if (state.autoMonitorRunning) "Stop Loop" else "Start Auto-Monitor", fontSize = 11.5.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        // NetHunter Quick Controls (1-Tap KeX, Services, USB Arsenal, Tools)
        ElevatedCard(modifier = Modifier.fillMaxWidth().testTag("nh_quick_controls_card")) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("NetHunter Command Center", fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                        Text(
                            "${r.installedToolsCount} Kali tools · USB: ${r.usbGadgetSummary}",
                            fontSize = 11.sp,
                            color = cs.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    StatusChip(
                        if (r.kexRunning) "KeX ON :5901" else "KeX OFF",
                        if (r.kexRunning) NhGreen else cs.onSurfaceVariant,
                    )
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { onToggleKex(!r.kexRunning) },
                        enabled = !state.busy,
                        modifier = Modifier.weight(1f).testTag("btn_toggle_kex"),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (r.kexRunning) cs.error else cs.primary,
                            contentColor = if (r.kexRunning) cs.onError else cs.onPrimary,
                        ),
                    ) {
                        Text(if (r.kexRunning) "Stop KeX VNC" else "Start KeX VNC", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                    OutlinedButton(
                        onClick = { onControlService("all", true) },
                        enabled = !state.busy,
                        modifier = Modifier.weight(1f).testTag("btn_start_all_services"),
                    ) {
                        Text("Start All Svcs", fontSize = 12.sp)
                    }
                }

                if (r.services.isNotEmpty()) {
                    Text("Tap a service to Start / Stop:", fontSize = 11.5.sp, color = cs.onSurfaceVariant)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        r.services.forEach { (svc, up) ->
                            FilterChip(
                                selected = up,
                                onClick = { onControlService(svc, !up) },
                                enabled = !state.busy,
                                label = { Text("${if (up) "ON" else "OFF"} $svc", fontSize = 10.5.sp) },
                            )
                        }
                    }
                }

                val quickNhIds = listOf(
                    "nh_chroot_tools" to "28 Kali Tools",
                    "nh_usb_arsenal" to "USB Arsenal",
                    "nh_packet_capture" to "10s Capture",
                    "nh_wifi_suite" to "Wi-Fi Suite",
                    "nh_mac_inspect" to "MAC Info",
                    "nh_mitm_msf_suite" to "MSF & MITM",
                )
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    quickNhIds.forEach { (id, label) ->
                        state.checks.find { it.id == id }?.let { chk ->
                            OutlinedButton(
                                onClick = { onRunCheck(chk, null) },
                                enabled = !state.busy,
                                modifier = Modifier.height(32.dp),
                            ) { Text(label, fontSize = 11.sp) }
                        }
                    }
                }
            }
        }

        // Quick Tap-Only Target Selector + Discovered Devices
        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Device to Check (Tap Only)", fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                    TextButton(onClick = onOpenCustomDialog) { Text("+ Custom IP", fontSize = 12.sp) }
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    state.quickTargets.forEach { chip ->
                        FilterChip(
                            selected = state.targetInput == chip.value,
                            onClick = { onSelectQuickTarget(chip) },
                            label = { Text("${chip.label} (${chip.value})", fontSize = 11.5.sp) },
                        )
                    }
                }
                if (state.discoveredDevices.isNotEmpty()) {
                    Text("Devices found on your Wi-Fi (${state.discoveredDevices.size}) — tap to select:", fontSize = 12.sp, color = cs.primary)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        state.discoveredDevices.take(12).forEach { dev ->
                            FilterChip(
                                selected = state.targetInput == dev.ip,
                                onClick = { onSelectDiscoveredDevice(dev) },
                                label = { Text("${dev.ip} · ${dev.label}", fontSize = 11.sp) },
                            )
                        }
                    }
                }
            }
        }

        // RF, Antennas & Regulatory Domain Card
        ElevatedCard(modifier = Modifier.fillMaxWidth().testTag("rf_antenna_card")) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("RF, Antennas & Regulatory Domain", fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                    StatusChip("RegDom: ${r.regulatoryDomain}", cs.primary)
                }
                if (r.rfAdapters.isEmpty()) {
                    Text("No active RF adapters probed yet. Tap Refresh to detect.", fontSize = 12.sp, color = cs.onSurfaceVariant)
                } else {
                    r.rfAdapters.forEach { a ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(cs.surfaceVariant)
                                .padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(3.dp),
                        ) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Text("${a.interfaceName} (${a.phy})", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                                StatusChip(a.driver, NhGreen)
                            }
                            Text(
                                "Bands: ${a.bandsGhz.joinToString("/")} GHz · Bus: ${a.busType} · Monitor: ${if (a.monitorSupported) (if (a.monitorActive) "ACTIVE" else "SUPPORTED") else "UNSUPPORTED"}",
                                fontSize = 11.sp,
                                fontFamily = MONO,
                                color = cs.onSurface,
                            )
                            Text(a.injectionStatus, fontSize = 10.5.sp, color = cs.onSurfaceVariant)
                            a.remediation?.let { Text("Fix: $it", fontSize = 11.sp, color = NhAmber) }
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                                OutlinedButton(onClick = { onSoftReset(a.interfaceName) }, modifier = Modifier.height(30.dp)) {
                                    Text("Soft-Reset Radio", fontSize = 11.sp)
                                }
                            }
                        }
                    }
                }
            }
        }

        // Scope Note & Diff-First Inventory Card (SQLite WAL)
        ElevatedCard(modifier = Modifier.fillMaxWidth().testTag("scope_inventory_card")) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Scope & Diff Inventory", fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                        val scopeText = if (state.selectedScopeNoteId != null) "VERIFIED_SCOPE_NOTE (${state.selectedScopeNoteId})"
                        else "WARN_UNVERIFIED_SCOPE (running without scope attestation)"
                        Text(scopeText, fontSize = 10.5.sp, color = if (state.selectedScopeNoteId != null) NhGreen else NhAmber, fontWeight = FontWeight.SemiBold)
                    }
                    TextButton(onClick = onOpenScopeDialog) { Text("+ Scope Note", fontSize = 12.sp) }
                }
                // Scope Note Selector Chips
                if (state.scopeNotes.isNotEmpty()) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        FilterChip(
                            selected = state.selectedScopeNoteId == null,
                            onClick = { onSelectScopeNote(null) },
                            label = { Text("Unverified (WARN)", fontSize = 10.5.sp) },
                        )
                        state.scopeNotes.forEach { sn ->
                            FilterChip(
                                selected = state.selectedScopeNoteId == sn.noteId,
                                onClick = { onSelectScopeNote(sn.noteId) },
                                label = { Text("${sn.engagementLabel} (${sn.operatorName})", fontSize = 10.5.sp) },
                            )
                        }
                    }
                }

                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Baseline Assets (${state.inventoryAssets.size})", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("New/Drifted only", fontSize = 11.sp, color = cs.onSurfaceVariant)
                        Spacer(Modifier.width(4.dp))
                        Switch(
                            checked = state.diffFirstOnly,
                            onCheckedChange = onToggleDiffFirst,
                            modifier = Modifier.testTag("switch_diff_first"),
                        )
                    }
                }
                // Transport Filter Chips
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    listOf("all" to "All", "wifi" to "Wi-Fi", "lan" to "LAN", "ble" to "BLE", "web" to "Web", "rf" to "RF").forEach { (tr, label) ->
                        FilterChip(
                            selected = state.assetTransportFilter == tr,
                            onClick = { onSelectAssetTransport(tr) },
                            label = { Text(label, fontSize = 10.5.sp) },
                        )
                    }
                }

                val filteredAssets = state.inventoryAssets.filter {
                    state.assetTransportFilter == "all" || it.transport.equals(state.assetTransportFilter, ignoreCase = true)
                }
                if (filteredAssets.isNotEmpty()) {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        filteredAssets.take(6).forEach { asset ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(cs.surfaceVariant)
                                    .padding(horizontal = 8.dp, vertical = 5.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text(asset.identifier, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Text("Hash: ${asset.evidenceSha256.take(12)}… · ${asset.metadataSummary}", fontSize = 10.sp, fontFamily = MONO, color = cs.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                                StatusChip(asset.diffStatus.label.uppercase(), when (asset.diffStatus) {
                                    DiffStatus.NEW -> NhBlue
                                    DiffStatus.DRIFTED -> NhAmber
                                    DiffStatus.MISSING -> NhRed
                                    DiffStatus.UNCHANGED -> NhGreen
                                })
                            }
                        }
                    }
                }
            }
        }

        // Nearby Wi-Fi Networks (Real Live SSIDs)
        if (state.wifiInventory.isNotEmpty()) {
            ElevatedCard(modifier = Modifier.fillMaxWidth().testTag("home_wifi_card")) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("Nearby Wi-Fi Networks (${state.wifiInventory.size})", fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                        state.checks.find { it.id == "wifi_inventory" }?.let { wifiCheck ->
                            TextButton(onClick = { onRunCheck(wifiCheck, null) }, enabled = !state.busy) {
                                Text("Rescan", fontSize = 12.sp)
                            }
                        }
                    }
                    if (state.channelCongestion.isNotEmpty()) {
                        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            state.channelCongestion.forEach { (ch, count) ->
                                StatusChip("Ch $ch: $count AP${if (count > 1) "s" else ""}", if (count >= 3) NhAmber else cs.primary)
                            }
                        }
                    }
                    state.wifiInventory.take(8).forEach { net ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(cs.surfaceVariant)
                                .padding(horizontal = 10.dp, vertical = 6.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(net.ssid, fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                val ciphers = if (net.ciphers.isNotEmpty()) " · " + net.ciphers.joinToString("/") else ""
                                Text("Ch ${net.channel} · ${net.signal}$ciphers", fontFamily = MONO, fontSize = 10.5.sp, color = cs.onSurfaceVariant)
                            }
                            StatusChip(net.securityPosture, if (net.legacyRisk) NhAmber else NhGreen)
                        }
                    }
                }
            }
        }

        // Phone Status & Auto-Setup Card
        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Phone & Tools Status", fontWeight = FontWeight.Bold, fontSize = 15.sp)
                    OutlinedButton(onClick = onRefresh, modifier = Modifier.testTag("btn_refresh_readiness")) {
                        Text("Refresh", fontSize = 12.sp)
                    }
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    StatusChip("Storage: ${r.storageSummary}", NhGreen)
                    StatusChip("Wi-Fi IP: ${r.wlanIp}", cs.secondary)
                    StatusChip("Root: ${if (r.rootAvailable == true) "Ready" else "Limited"}", if (r.rootAvailable == true) NhGreen else NhAmber)
                    StatusChip("Suite: ${if (r.chrootPresent) "Ready" else "Fallback"}", if (r.chrootPresent) NhGreen else NhAmber)
                    StatusChip("Lock: ${if (r.cryptoState == "encrypted") "Encrypted" else "Lab Mode"}", if (r.cryptoState == "encrypted") NhGreen else NhAmber)
                }
                if (r.services.isNotEmpty()) {
                    Text("Background Services:", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        r.services.forEach { (svc, up) ->
                            StatusChip("${if (up) "ON" else "OFF"} $svc", if (up) NhGreen else cs.onSurfaceVariant)
                        }
                    }
                }
                state.checks.find { it.id == "auto_setup_tools" }?.let { setupCheck ->
                    OutlinedButton(
                        onClick = { onRunCheck(setupCheck, null) },
                        enabled = !state.busy,
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Auto-Verify & Start Services", fontSize = 12.5.sp) }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun EasyChecksTab(
    state: WorkbenchUiState,
    onSelectCategory: (String) -> Unit,
    onSelectQuickTarget: (QuickTargetChip) -> Unit,
    onSelectDiscoveredDevice: (DiscoveredDevice) -> Unit,
    onOpenCustomDialog: () -> Unit,
    onRunCheck: (GuidedCheck, Boolean?) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val filteredChecks = state.checks.filter {
        state.checkCategoryFilter == "All" || it.category == state.checkCategoryFilter
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("Active Target: ${state.targetInput}", fontWeight = FontWeight.Bold, fontSize = 13.5.sp, color = cs.primary)
                        TextButton(onClick = onOpenCustomDialog) { Text("+ Custom IP", fontSize = 11.5.sp) }
                    }
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        state.quickTargets.forEach { chip ->
                            FilterChip(
                                selected = state.targetInput == chip.value,
                                onClick = { onSelectQuickTarget(chip) },
                                label = { Text(chip.label, fontSize = 11.5.sp) },
                            )
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        CATEGORIES.forEach { cat ->
                            FilterChip(
                                selected = state.checkCategoryFilter == cat,
                                onClick = { onSelectCategory(cat) },
                                label = { Text(cat, fontSize = 11.sp) },
                            )
                        }
                    }
                }
            }
        }

        items(filteredChecks, key = { it.id }) { check ->
            val outcome = state.checkOutcomes[check.id]
            var showDetails by remember { mutableStateOf(false) }

            ElevatedCard(modifier = Modifier.fillMaxWidth().testTag("check_card_${check.id}")) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text(check.title, fontWeight = FontWeight.Bold, fontSize = 15.sp, modifier = Modifier.weight(1f))
                        StatusChip(check.category, cs.secondary)
                    }
                    Text(check.whatItChecks, fontSize = 12.5.sp, color = cs.onSurface)
                    Text("Why it matters: ${check.riskContext}", fontSize = 11.5.sp, color = cs.onSurfaceVariant)

                    if (outcome != null) {
                        val boxColor = when (outcome.status) {
                            "PASSED" -> NhGreen
                            "WARNING" -> NhAmber
                            "BLOCKED", "FAILED" -> NhRed
                            else -> NhBlue
                        }
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(cs.surfaceVariant)
                                .border(1.dp, boxColor.copy(alpha = 0.5f), RoundedCornerShape(8.dp))
                                .padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(3.dp),
                        ) {
                            Text(outcome.headline, fontWeight = FontWeight.Bold, fontSize = 13.sp, color = boxColor)
                            Text(outcome.plainSummary, fontSize = 12.sp, color = cs.onSurface)
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                                TextButton(onClick = { showDetails = !showDetails }) {
                                    Text(if (showDetails) "Hide details" else "Show details", fontSize = 11.sp)
                                }
                            }
                            if (showDetails) {
                                Text(
                                    outcome.rawLines.joinToString("\n"),
                                    fontFamily = MONO,
                                    fontSize = 10.5.sp,
                                    color = cs.onSurfaceVariant,
                                    modifier = Modifier.fillMaxWidth().background(Color(0xFF06090D)).padding(6.dp),
                                )
                            }
                        }
                    }

                    if (check.id == "wifi_inventory" && state.wifiInventory.isNotEmpty()) {
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            state.wifiInventory.take(5).forEach { net ->
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(6.dp))
                                        .background(cs.surfaceVariant)
                                        .padding(horizontal = 8.dp, vertical = 4.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text("${net.ssid} (ch ${net.channel})", fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Text("${net.signal} · ${net.securityPosture}", fontFamily = MONO, fontSize = 10.5.sp, color = if (net.legacyRisk) NhAmber else NhGreen)
                                }
                            }
                        }
                    }

                    if (check.id == "lan_device_discovery" && state.discoveredDevices.isNotEmpty()) {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            state.discoveredDevices.take(8).forEach { dev ->
                                FilterChip(
                                    selected = state.targetInput == dev.ip,
                                    onClick = { onSelectDiscoveredDevice(dev) },
                                    label = { Text("${dev.ip} · ${dev.label}", fontSize = 10.5.sp) },
                                )
                            }
                        }
                    }

                    if (state.uiMode == UiMode.EXPERT) {
                        Text("Command: ${check.commandPreview}", fontFamily = MONO, fontSize = 10.sp, color = cs.secondary)
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { onRunCheck(check, null) },
                            enabled = !state.busy,
                            modifier = Modifier.weight(1.3f).testTag("btn_run_${check.id}"),
                        ) {
                            Text(if (state.dryRunMode) "Preview Check" else "Run Check", fontWeight = FontWeight.Bold)
                        }
                        OutlinedButton(
                            onClick = { onRunCheck(check, true) },
                            modifier = Modifier.weight(0.7f).testTag("btn_dryrun_${check.id}"),
                        ) { Text("Preview") }
                    }
                }
            }
        }

        if (state.discoveredDevices.isNotEmpty()) {
            item {
                ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Discovered Devices on Wi-Fi (${state.discoveredDevices.size})", fontWeight = FontWeight.Bold)
                        state.discoveredDevices.forEach { dev ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(cs.surfaceVariant)
                                    .clickable { onSelectDiscoveredDevice(dev) }
                                    .padding(8.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text("${dev.ip} (${dev.label})", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                Text(dev.mac.ifBlank { dev.state }, fontFamily = MONO, fontSize = 11.sp, color = cs.primary)
                            }
                        }
                    }
                }
            }
        }

        if (state.wifiInventory.isNotEmpty()) {
            item {
                ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Nearby Wi-Fi Networks (${state.wifiInventory.size})", fontWeight = FontWeight.Bold)
                        state.wifiInventory.forEach { net ->
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text("${net.ssid} (ch ${net.channel})", fontSize = 12.sp, modifier = Modifier.weight(1f))
                                Text(
                                    "${net.signal} · ${net.securityPosture}",
                                    fontFamily = MONO,
                                    fontSize = 11.sp,
                                    color = if (net.legacyRisk) NhAmber else NhGreen,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun EasyPipelineTab(
    state: WorkbenchUiState,
    onRunOneTapFull: () -> Unit,
    onRunPipeline: (Boolean) -> Unit,
    onLoadSamplePreset: (String) -> Unit,
    onImportedTextChange: (String) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    var showAdvancedImport by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        ElevatedCard(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.elevatedCardColors(containerColor = cs.primaryContainer),
        ) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Generate Automatic Safety Report", fontWeight = FontWeight.Bold, fontSize = 16.sp, color = cs.onPrimaryContainer)
                Text(
                    "Tests your phone, Wi-Fi, and router, removes duplicate warnings, and sorts fixes from most urgent to least urgent.",
                    fontSize = 12.5.sp,
                    color = cs.onPrimaryContainer.copy(alpha = 0.85f),
                )
                Button(
                    onClick = onRunOneTapFull,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth().testTag("btn_run_pipeline_full"),
                    colors = ButtonDefaults.buttonColors(containerColor = cs.primary, contentColor = cs.onPrimary),
                ) {
                    Text("Generate Safety Report (One-Tap)", fontWeight = FontWeight.Bold, fontSize = 14.sp)
                }
            }
        }

        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("5-Stage Assessment Flow", fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                Text("1. Inventory — Reads phone hardware, kernel, and Wi-Fi info", fontSize = 12.sp, color = cs.onSurfaceVariant)
                Text("2. Posture Audit — Checks encryption, storage, and background listeners", fontSize = 12.sp, color = cs.onSurfaceVariant)
                Text("3. Normalize — Combines router ports, web headers, and Wi-Fi results", fontSize = 12.sp, color = cs.onSurfaceVariant)
                Text("4. Deduplicate — Merges repeated alerts automatically", fontSize = 12.sp, color = cs.onSurfaceVariant)
                Text("5. Export — Outputs plain Markdown, JSON, or SARIF 2.1.0", fontSize = 12.sp, color = NhGreen, fontWeight = FontWeight.SemiBold)
            }
        }

        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Import External Scan (Optional)", fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                    TextButton(onClick = { showAdvancedImport = !showAdvancedImport }) {
                        Text(if (showAdvancedImport) "Hide" else "Show")
                    }
                }
                if (showAdvancedImport) {
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        OutlinedButton(onClick = { onLoadSamplePreset("nmap") }) { Text("Network Sample") }
                        OutlinedButton(onClick = { onLoadSamplePreset("zap") }) { Text("Web Sample") }
                        OutlinedButton(onClick = { onLoadSamplePreset("sarif") }) { Text("Container Sample") }
                    }
                    OutlinedTextField(
                        value = state.importedReportText,
                        onValueChange = onImportedTextChange,
                        label = { Text("Paste Nmap XML / ZAP JSON / SARIF 2.1.0") },
                        minLines = 4,
                        maxLines = 8,
                        modifier = Modifier.fillMaxWidth().testTag("input_pipeline_report"),
                    )
                    Button(
                        onClick = { onRunPipeline(true) },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Analyze & Merge Report") }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun EasyReportsTab(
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
                Text("No Safety Report Yet", fontWeight = FontWeight.Bold, fontSize = 16.sp)
                Text(
                    "Tap 'Run Full Safety Check Now' on the Status tab to inspect your phone and router with one tap.",
                    color = cs.onSurfaceVariant,
                    fontSize = 13.sp,
                )
                Button(onClick = onGoToPipeline) { Text("Go to Auto Report") }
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
                        "Safety Recommendations (${filtered.size} items · Score ${state.securityScore}/100)",
                        fontWeight = FontWeight.Bold,
                        fontSize = 15.5.sp,
                        modifier = Modifier.testTag("reports_header"),
                    )
                    Text(
                        "Reviewed ${res.metrics.rawCount} checks and merged ${res.metrics.duplicatesMerged} duplicate alerts.",
                        fontSize = 12.sp,
                        color = cs.onSurfaceVariant,
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        FilterChip(
                            selected = state.severityFilter == null,
                            onClick = { onSeverityFilter(null) },
                            label = { Text("All (${res.findings.size})") },
                        )
                        Severity.entries.forEach { sev ->
                            val count = res.findings.count { it.severity == sev }
                            if (count > 0) {
                                FilterChip(
                                    selected = state.severityFilter == sev,
                                    onClick = { onSeverityFilter(sev) },
                                    label = { Text("${sev.plainLabel} ($count)") },
                                )
                            }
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
                                saveStatus = "Copied to clipboard."
                            },
                            modifier = Modifier.weight(1f).testTag("btn_copy_export"),
                        ) { Text("Copy Report") }
                        OutlinedButton(
                            onClick = {
                                val text = onCurrentExportPayload()
                                val dir = File(context.getExternalFilesDir("reports"), "")
                                dir.mkdirs()
                                val outFile = File(dir, "safety-report.${state.selectedExportFormat.extension}")
                                outFile.writeText(text, Charsets.UTF_8)
                                saveStatus = "Saved: ${outFile.name}"
                            },
                            modifier = Modifier.weight(1f).testTag("btn_save_export"),
                        ) { Text("Save File") }
                    }
                    saveStatus?.let { Text(it, color = cs.primary, fontSize = 11.5.sp) }
                }
            }
        }

        items(filtered, key = { it.fingerprint }) { finding ->
            EasyFindingCard(finding)
        }
    }
}

@Composable
private fun EasyFindingCard(f: Finding) {
    val cs = MaterialTheme.colorScheme
    val sevColor = when (f.severity) {
        Severity.CRITICAL, Severity.HIGH -> NhRed
        Severity.MEDIUM -> NhAmber
        Severity.LOW -> NhBlue
        Severity.INFO -> NhGreen
    }
    ElevatedCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text(f.title, fontWeight = FontWeight.Bold, fontSize = 14.5.sp, modifier = Modifier.weight(1f))
                StatusChip(f.severity.plainLabel, sevColor)
            }
            Text("Where: ${f.asset}", fontFamily = MONO, fontSize = 11.sp, color = cs.onSurfaceVariant)
            Text("What this means: ${f.riskContext}", fontSize = 12.sp, color = cs.onSurface)
            Text("How to fix: ${f.remediation}", fontSize = 12.sp, color = NhGreen, fontWeight = FontWeight.Medium)
            Text("Safe undo: ${f.safeRollback}", fontSize = 11.5.sp, color = cs.onSurfaceVariant)
        }
    }
}

@Composable
private fun EasyAuditTab(
    state: WorkbenchUiState,
    onClearLog: () -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val clipboard = LocalClipboardManager.current
    var showTechLog by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        item {
            ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("Technical Log (${state.liveLog.size} lines)", fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                        Row {
                            TextButton(onClick = { showTechLog = !showTechLog }) {
                                Text(if (showTechLog) "Collapse" else "Expand")
                            }
                            TextButton(onClick = { clipboard.setText(AnnotatedString(state.liveLog.joinToString("\n"))) }) {
                                Text("Copy")
                            }
                            TextButton(onClick = onClearLog) { Text("Clear") }
                        }
                    }
                    if (showTechLog) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 90.dp, max = 220.dp)
                                .clip(RoundedCornerShape(8.dp))
                                .background(Color(0xFF05080B))
                                .padding(8.dp)
                                .verticalScroll(rememberScrollState()),
                        ) {
                            Text(
                                state.liveLog.ifEmpty { listOf("No terminal logs recorded yet.") }.joinToString("\n"),
                                fontFamily = MONO,
                                fontSize = 11.sp,
                                color = cs.primary,
                            )
                        }
                    }
                }
            }
        }

        item {
            Text("Audit History (${state.auditEntries.size} events)", fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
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
                        Text("${entry.actionId} on ${entry.target}", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        StatusChip(entry.decision.name, color)
                    }
                    Text(entry.summary, fontSize = 12.sp)
                    Text("Undo: ${entry.rollbackHint}", fontSize = 11.sp, color = cs.onSurfaceVariant)
                }
            }
        }
    }
}

@Composable
private fun CustomTargetDialog(
    currentTarget: String,
    onDismiss: () -> Unit,
    onSetTarget: (String, String) -> Unit,
) {
    var ip by remember { mutableStateOf(currentTarget) }
    var label by remember { mutableStateOf("My Device") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Set Custom Target") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Enter an IP, subnet, or hostname to inspect:", fontSize = 12.5.sp)
                OutlinedTextField(
                    value = ip,
                    onValueChange = { ip = it },
                    label = { Text("IP / CIDR / Hostname") },
                    singleLine = true,
                    modifier = Modifier.testTag("input_custom_target"),
                )
                OutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = { Text("Friendly Name") },
                    singleLine = true,
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { onSetTarget(ip, label) },
                modifier = Modifier.testTag("btn_set_custom_target"),
            ) { Text("Set Target") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

@Composable
private fun ScopeNoteDialog(
    onDismiss: () -> Unit,
    onCreate: (String, String, String) -> Unit,
) {
    var op by remember { mutableStateOf("operator") }
    var eng by remember { mutableStateOf("lab-audit") }
    var targets by remember { mutableStateOf("10.10.10.0/24") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Record Authorization Scope Note") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Attest legal authorization for audit targets (persisted to SQLite WAL):", fontSize = 12.sp)
                OutlinedTextField(
                    value = op,
                    onValueChange = { op = it },
                    label = { Text("Operator Name") },
                    singleLine = true,
                )
                OutlinedTextField(
                    value = eng,
                    onValueChange = { eng = it },
                    label = { Text("Engagement / Lab Label") },
                    singleLine = true,
                )
                OutlinedTextField(
                    value = targets,
                    onValueChange = { targets = it },
                    label = { Text("Authorized Scope (CIDR / SSIDs)") },
                    singleLine = true,
                )
            }
        },
        confirmButton = {
            Button(onClick = { onCreate(op, eng, targets) }) {
                Text("Save Scope Note")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

@Composable
internal fun StatusChip(text: String, accent: Color) {
    val cs = MaterialTheme.colorScheme
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(cs.surfaceVariant)
            .border(1.dp, accent.copy(alpha = 0.65f), RoundedCornerShape(50))
            .padding(horizontal = 9.dp, vertical = 3.dp),
    ) {
        Text(text, color = accent, fontSize = 11.sp, fontWeight = FontWeight.Medium)
    }
}
