package com.ambry.nhcommander.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ambry.nhcommander.model.WirelessNetworkSummary
import com.ambry.nhcommander.model.WorkbenchUiState
import com.ambry.nhcommander.ui.theme.NhAmber
import com.ambry.nhcommander.ui.theme.NhGreen
import com.ambry.nhcommander.ui.theme.NhRed

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ArsenalTab(
    state: WorkbenchUiState,
    onSetIface: (String) -> Unit,
    onArm: (Boolean) -> Unit,
    onScan: () -> Unit,
    onSelectTarget: (WirelessNetworkSummary) -> Unit,
    onRogueAp: () -> Unit,
    onEnterprise: () -> Unit,
    onDeauth: () -> Unit,
    onHandshake: () -> Unit,
    onBeacon: () -> Unit,
    onStop: () -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val running = state.arsenalRunning != null
    val hasTarget = state.arsenalTarget != null
    val monitorCapable = state.arsenalMonitorCapable != false

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        ElevatedCard(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Wi-Fi Arsenal", fontWeight = FontWeight.Bold, fontSize = 18.sp)
                Text(
                    "Real NetHunter Wi-Fi tools, one tap each. Use only on networks you own or are allowed to test.",
                    fontSize = 12.5.sp, color = cs.onSurfaceVariant,
                )
                Text("Step 1 — Attack adapter", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("wlan1", "wlan0").forEach { iface ->
                        FilterChip(
                            selected = state.arsenalIface == iface,
                            onClick = { onSetIface(iface) },
                            enabled = !running,
                            label = { Text(if (iface == "wlan1") "External (wlan1)" else "Phone (wlan0)", fontSize = 12.sp) },
                            modifier = Modifier.testTag("arsenal_iface_$iface"),
                        )
                    }
                }
                Row(Modifier.fillMaxWidth(), Arrangement.SpaceBetween, Alignment.CenterVertically) {
                    Text(
                        if (state.arsenalMonitor) "Monitor mode: ON (${state.arsenalIface})" else "Monitor mode: OFF",
                        fontSize = 13.sp, fontWeight = FontWeight.Bold,
                        color = if (state.arsenalMonitor) NhGreen else cs.onSurface,
                    )
                    Switch(
                        checked = state.arsenalMonitor,
                        onCheckedChange = onArm,
                        enabled = !running,
                        modifier = Modifier.testTag("arsenal_arm"),
                    )
                }
                Text("Attacks need monitor mode on. Turn it off to use the adapter normally again.", fontSize = 11.sp, color = cs.onSurfaceVariant)
            }
        }

        ElevatedCard(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(Modifier.fillMaxWidth(), Arrangement.SpaceBetween, Alignment.CenterVertically) {
                    Text("Step 2 — Pick a target", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                    OutlinedButton(onClick = onScan, enabled = !running, modifier = Modifier.testTag("arsenal_scan")) {
                        Text(if (state.busy && !running) "Scanning…" else "Scan Wi-Fi")
                    }
                }
                if (state.wifiInventory.isEmpty()) {
                    Text("Tap Scan to list nearby networks.", fontSize = 12.sp, color = cs.onSurfaceVariant)
                } else {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        state.wifiInventory.forEach { net ->
                            FilterChip(
                                selected = state.arsenalTarget?.bssid == net.bssid,
                                onClick = { onSelectTarget(net) },
                                enabled = !running,
                                label = { Text("${net.ssid} · ch ${net.channel}", fontSize = 11.5.sp) },
                            )
                        }
                    }
                }
                state.arsenalTarget?.let { t ->
                    Text("Target: ${t.ssid} — ${t.bssid} (ch ${t.channel})", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = cs.primary)
                }
            }
        }

        ElevatedCard(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Step 3 — Attack", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                Text("Works on this phone (fake AP, no monitor needed):", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = NhGreen)
                AttackButton("Evil Twin captive portal (steal Wi-Fi password)", "arsenal_rogue", enabled = !running, preview = state.dryRunMode, onClick = onRogueAp)
                Text("Makes a fake copy of the picked network with a login page. No monitor mode used.", fontSize = 11.sp, color = cs.onSurfaceVariant)
                AttackButton("Enterprise catcher (grab 802.1X login hash)", "arsenal_enterprise", enabled = !running && hasTarget, preview = state.dryRunMode, onClick = onEnterprise)
                Text("Fake company Wi-Fi; a device signing in leaks its username and password hash. Needs a target.", fontSize = 11.sp, color = cs.onSurfaceVariant)

                Text("Need an adapter with monitor mode:", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = if (monitorCapable) NhGreen else NhAmber)
                AttackButton("Deauth (kick clients off)", "arsenal_deauth", enabled = !running && hasTarget && monitorCapable, preview = state.dryRunMode, onClick = onDeauth)
                AttackButton("Capture WPA handshake / PMKID", "arsenal_handshake", enabled = !running && hasTarget && monitorCapable, preview = state.dryRunMode, onClick = onHandshake)
                AttackButton("Beacon flood (fake networks)", "arsenal_beacon", enabled = !running && monitorCapable, preview = state.dryRunMode, onClick = onBeacon)
                if (state.arsenalMonitorCapable == false) {
                    Text("This adapter can't do monitor mode, so the three above are off. Plug in a USB Wi-Fi adapter that supports it, or use the Evil Twin above.", fontSize = 11.sp, color = NhAmber)
                } else if (!hasTarget) {
                    Text("Deauth and handshake need a target; beacon flood does not.", fontSize = 11.sp, color = cs.onSurfaceVariant)
                }
                if (state.dryRunMode) Text("Preview Only is on — buttons just show the command. Turn it off on the Status bar to run for real.", fontSize = 11.sp, color = NhAmber)
            }
        }

        if (running) {
            Button(
                onClick = onStop,
                modifier = Modifier.fillMaxWidth().testTag("arsenal_stop"),
                colors = ButtonDefaults.buttonColors(containerColor = cs.error, contentColor = cs.onError),
            ) { Text("Stop", fontWeight = FontWeight.Bold) }
        }

        if (state.liveLog.isNotEmpty()) {
            SelectionContainer {
                Text(
                    state.liveLog.takeLast(40).joinToString("\n"),
                    fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = cs.onSurfaceVariant,
                    overflow = TextOverflow.Clip,
                    modifier = Modifier.fillMaxWidth().heightIn(max = 260.dp).clip(RoundedCornerShape(8.dp)).background(cs.surfaceVariant).padding(8.dp),
                )
            }
        }
    }
}

@Composable
private fun AttackButton(label: String, tag: String, enabled: Boolean, preview: Boolean, onClick: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = Modifier.fillMaxWidth().testTag(tag),
        colors = ButtonDefaults.buttonColors(containerColor = if (preview) cs.secondary else NhRed, contentColor = cs.onError),
    ) { Text(if (preview) "Preview: $label" else label, fontWeight = FontWeight.Bold) }
}
