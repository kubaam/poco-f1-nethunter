package com.ambry.nhcommander

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ambry.nhcommander.ui.theme.NHTheme
import com.topjohnwu.superuser.Shell
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { NHTheme { CommanderScreen() } }
    }

    companion object {
        init {
            Shell.enableVerboseLogging = false
            Shell.setDefaultBuilder(
                Shell.Builder.create()
                    .setFlags(Shell.FLAG_MOUNT_MASTER)
                    .setTimeout(10)
            )
        }
    }
}

// --- Root / chroot execution ------------------------------------------------

/** Run a command directly in the Android root shell. */
private fun runRoot(cmd: String): Shell.Result = Shell.cmd(cmd).exec()

/**
 * Run a command inside the Kali chroot via the on-device helper:
 *   su -c 'sh /data/local/tmp/kali-chroot.sh bash -lc "<cmd>"'
 * Double quotes are escaped for the inner `bash -lc`, then single quotes for `su -c`.
 */
private fun runChroot(cmd: String): Shell.Result {
    val dq = cmd.replace("\\", "\\\\").replace("\"", "\\\"")
    val inner = "sh /data/local/tmp/kali-chroot.sh bash -lc \"$dq\""
    val sq = inner.replace("'", "'\\''")
    return runRoot("su -c '$sq'")
}

/** Wrap a command in a detached tmux session so long attacks persist. */
private fun tmux(key: String, cmd: String): String =
    "tmux kill-session -t $key 2>/dev/null; tmux new-session -d -s $key '$cmd; exec bash'"

private fun outOf(r: Shell.Result): String = r.out.joinToString("\n").trim()

// --- Status -----------------------------------------------------------------

private data class NhStatus(
    val kernel: String = "…",
    val crypto: String = "…",
    val wlanIp: String = "…",
    val services: Map<String, Boolean> = emptyMap(),
)

/** service label -> process name checked via pgrep inside the chroot. */
private val SERVICES: List<Pair<String, String>> = listOf(
    "apache2" to "apache2",
    "postgresql" to "postgres",
    "ssh" to "sshd",
    "dnsmasq" to "dnsmasq",
    "bluetooth" to "bluetoothd",
)

private fun collectStatus(): NhStatus {
    val kernel = outOf(runRoot("uname -r")).ifEmpty { "unknown" }
    val crypto = outOf(runRoot("getprop ro.crypto.state")).ifEmpty { "unknown" }
    val wlanIp = outOf(runRoot("ip -4 addr show wlan0 | awk '/inet/{print \$2}'")).ifEmpty { "down" }
    val services = SERVICES.associate { (label, proc) ->
        label to runChroot("pgrep -x $proc >/dev/null 2>&1").isSuccess
    }
    return NhStatus(kernel, crypto, wlanIp, services)
}

// --- Actions ----------------------------------------------------------------

private data class Action(
    val label: String,
    val key: String,
    val build: (ssid: String, channel: String) -> String,
)

private val ACTIONS: List<Action> = listOf(
    Action("Wi-Fi Scan", "wscan") { _, _ -> "wscan wlan0" },
    Action("Evil Twin", "eviltwin") { s, c -> "eviltwin \"$s\" \"$c\"" },
    Action("airgeddon", "airgeddon") { _, _ -> "airgeddon" },
    Action("wifite", "wifite") { _, _ -> "wifite" },
    Action("Recon LAN", "recon") { _, _ ->
        "nmap -sn \$(ip route | awk '/default/{print \$3}' | sed 's/\\.[0-9]*\$/.0\\/24/')"
    },
    Action("Bettercap MITM", "bettercap") { _, _ -> "bettercap" },
    Action("BLE Scan", "ble") { _, _ -> "bettercap -eval 'ble.recon on'" },
    Action("Metasploit", "msf") { _, _ -> "msfconsole" },
    Action("Monitor (ext)", "wmon") { _, _ -> "wmon" },
    Action("Start services", "services") { _, _ -> "bash /root/start-services.sh" },
)

// --- UI ---------------------------------------------------------------------

@Composable
fun CommanderScreen() {
    val scope = rememberCoroutineScope()
    val snackbar = remember { SnackbarHostState() }
    var status by remember { mutableStateOf(NhStatus()) }
    var ssid by remember { mutableStateOf("") }
    var channel by remember { mutableStateOf("6") }
    var output by remember { mutableStateOf("Ready.") }

    LaunchedEffect(Unit) {
        val rooted = withContext(Dispatchers.IO) { Shell.getShell().isRoot }
        if (!rooted) snackbar.showSnackbar("Root denied")
        while (true) {
            status = withContext(Dispatchers.IO) { collectStatus() }
            delay(4000)
        }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        containerColor = Color.Black,
    ) { pad ->
        Column(
            modifier = Modifier
                .padding(pad)
                .padding(12.dp)
                .fillMaxSize()
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            StatusCard(status)

            OutlinedTextField(
                value = ssid,
                onValueChange = { ssid = it },
                label = { Text("Target SSID") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = channel,
                onValueChange = { channel = it },
                label = { Text("Channel") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            ACTIONS.chunked(2).forEach { pair ->
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    pair.forEach { action ->
                        Button(
                            onClick = {
                                scope.launch {
                                    output = "Launching ${action.label}…"
                                    val r = withContext(Dispatchers.IO) {
                                        runChroot(tmux(action.key, action.build(ssid, channel)))
                                    }
                                    if (!r.isSuccess) snackbar.showSnackbar("Root denied")
                                    val text = (r.out + r.err).joinToString("\n").trim()
                                    output = if (text.isEmpty())
                                        "[${action.label}] started in tmux session '${action.key}'"
                                    else text
                                }
                            },
                            modifier = Modifier.weight(1f),
                        ) { Text(action.label) }
                    }
                    if (pair.size == 1) Spacer(Modifier.weight(1f))
                }
            }

            OutputArea(output)

            Text(
                text = "KeX Desktop: VNC server on display :1 (password already set). " +
                    "Connect a VNC client to localhost:5901 after 'kex --start'.",
                color = Color(0xFF00AA44),
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
            )
        }
    }
}

@Composable
private fun StatusCard(s: NhStatus) {
    Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF0A0A0A))) {
        Column(
            modifier = Modifier.padding(12.dp).fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(
                "NH Commander",
                color = Color(0xFF00FF66),
                fontFamily = FontFamily.Monospace,
                fontSize = 18.sp,
            )
            MonoLine("kernel : ${s.kernel}")
            MonoLine("crypto : ${s.crypto}")
            MonoLine("wlan0  : ${s.wlanIp}")
            Row(
                modifier = Modifier.padding(top = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                s.services.forEach { (name, up) -> ServiceDot(name, up) }
            }
        }
    }
}

@Composable
private fun MonoLine(text: String) {
    Text(text, color = Color(0xFF00FF66), fontFamily = FontFamily.Monospace, fontSize = 13.sp)
}

@Composable
private fun ServiceDot(name: String, up: Boolean) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Box(
            modifier = Modifier
                .size(10.dp)
                .clip(CircleShape)
                .background(if (up) Color(0xFF00FF00) else Color(0xFFFF3030)),
        )
        Text(name, color = Color(0xFF00FF66), fontFamily = FontFamily.Monospace, fontSize = 11.sp)
    }
}

@Composable
private fun OutputArea(text: String) {
    Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF060606))) {
        Text(
            text = text,
            color = Color(0xFF00FF66),
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 120.dp, max = 320.dp)
                .verticalScroll(rememberScrollState())
                .padding(10.dp),
        )
    }
}
