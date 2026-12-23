package com.ambry.nhcommander.data

import com.ambry.nhcommander.domain.CommandSanitizer
import com.ambry.nhcommander.domain.HackKitCatalog
import com.ambry.nhcommander.model.DeviceReadiness
import com.ambry.nhcommander.model.Provenance
import com.topjohnwu.superuser.Shell
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

const val CHROOT_LAUNCHER = "/data/local/tmp/kali-chroot.sh"
private val ANSI_ESCAPE = Regex("\u001B\\[[0-9;?]*[ -/]*[@-~]")
private val PGID_MARKER = Regex("__NHPGID__(\\d+)")

interface CommandExecutor {
    suspend fun probeReadiness(): DeviceReadiness
    suspend fun probeChrootBinaries(binaries: List<String>): Map<String, Boolean>
    suspend fun runHost(command: String): Result<List<String>>
    suspend fun runChroot(innerCommand: String): Result<List<String>>
    suspend fun streamChroot(
        innerCommand: String,
        onLine: (String) -> Unit,
        onComplete: (Int) -> Unit,
    )
    suspend fun stopActive()
}

/**
 * Production executor backed by topjohnwu libsu.
 * Gracefully degrades when root or the Kali chroot are absent without crashing.
 */
class LibsuCommandExecutor : CommandExecutor {
    @Volatile
    private var activeProcess: Process? = null

    @Volatile
    private var activePgid: String? = null

    override suspend fun probeReadiness(): DeviceReadiness = withContext(Dispatchers.IO) {
        val root = runCatching { Shell.getShell().isRoot }.getOrDefault(false)
        if (!root) {
            return@withContext DeviceReadiness(
                kernel = System.getProperty("os.version") ?: "unknown",
                rootAvailable = false,
                provenance = Provenance.HARDWARE,
            )
        }

        val script = """
            echo "KRN=$(uname -r)"
            echo "CRP=$(getprop ro.crypto.state)"
            echo "SEL=$(getenforce 2>/dev/null || echo unknown)"
            echo "IP=$(ip -4 addr show wlan0 2>/dev/null | awk '/inet /{print $2; exit}')"
            echo "GW=$(ip route 2>/dev/null | awk '/default/{print $3; exit}')"
            echo "STG=$(df -h /data 2>/dev/null | tail -n 1 | awk '{print $2 " total · " $4 " free (" $5 " used)"}')"
            echo "CHR=$([ -x /data/local/nhsystem/kali-arm64/bin/bash ] && echo yes || echo no)"
            echo "GPT=$([ -b /dev/block/by-name/userdata ] || [ -b /dev/block/sda1 ] && echo ok || echo no)"
            echo "SSH=$(grep -iE '^PasswordAuthentication' /data/local/nhsystem/kali-arm64/etc/ssh/sshd_config 2>/dev/null | awk '{print $2}' | head -n 1)"
            echo "ADP=$(iw dev 2>/dev/null | awk '/Interface/{print $2}' | grep -vE '^(wlan0|wlan1|ap0|p2p)' | head -n 1)"
            echo "DRV=$(basename $(readlink -f /sys/class/net/wlan0/device/driver 2>/dev/null) 2>/dev/null || echo icnss)"
            echo "SVC_apache2=$(pgrep -x apache2 >/dev/null 2>&1 && echo 1 || echo 0)"
            echo "SVC_postgresql=$(pgrep -x postgres >/dev/null 2>&1 && echo 1 || echo 0)"
            echo "SVC_ssh=$(pgrep -x sshd >/dev/null 2>&1 && echo 1 || echo 0)"
            echo "SVC_dnsmasq=$(pgrep -f dnsmasq >/dev/null 2>&1 && echo 1 || echo 0)"
            echo "SVC_bluetooth=$(pgrep -x bluetoothd >/dev/null 2>&1 && echo 1 || echo 0)"
            echo "SVC_dbus=$(pgrep -x dbus-daemon >/dev/null 2>&1 && echo 1 || echo 0)"
            echo "SVC_nh-panel=$(pgrep -f nh-panel >/dev/null 2>&1 && echo 1 || echo 0)"
            echo "KEX=$(pgrep -f 'Xtigervnc|Xvnc' >/dev/null 2>&1 && echo 1 || echo 0)"
            echo "USB=$(ls /config/usb_gadget/g1/configs/b.1/ 2>/dev/null | grep -E 'function|rndis|hid|mass|ffs' | tr '\n' ',' | sed 's/,$//' || echo none)"
            echo "---IW_DEV---"
            iw dev 2>/dev/null || true
            echo "---IW_LIST---"
            iw list 2>/dev/null | grep -E 'Wiphy|Supported interface modes|\* (managed|AP|monitor|IBSS|P2P)|Supported TX frame|\* [256][0-9]{3}(\.0)? MHz|Band [0-9]|HT20|VHT Cap|HE |DFS|radar detection' | head -n 110 || true
            echo "---IW_REG---"
            iw reg get 2>/dev/null | grep -E '^(global|phy#|country )' | head -n 15 || true
            echo "---RFKILL---"
            rfkill list 2>/dev/null || true
            echo "---BT_DUMP---"
            dumpsys bluetooth_manager 2>/dev/null | head -n 10 || true
            echo "---LISTENERS---"
            ss -tuln 2>/dev/null | tail -n +2 | head -n 20 | sed 's/^/LST=/'
        """.trimIndent()

        val lines = runCatching { Shell.cmd(script).exec().out }.getOrDefault(emptyList())
        val kv = mutableMapOf<String, String>()
        val services = linkedMapOf<String, Boolean>()
        val listeners = mutableListOf<String>()
        val iwDevLines = mutableListOf<String>()
        val iwListLines = mutableListOf<String>()
        val iwRegLines = mutableListOf<String>()
        val rfkillLines = mutableListOf<String>()
        val btDumpLines = mutableListOf<String>()
        var section = "KV"

        for (raw in lines) {
            when (raw) {
                "---IW_DEV---" -> { section = "IW_DEV"; continue }
                "---IW_LIST---" -> { section = "IW_LIST"; continue }
                "---IW_REG---" -> { section = "IW_REG"; continue }
                "---RFKILL---" -> { section = "RFKILL"; continue }
                "---BT_DUMP---" -> { section = "BT_DUMP"; continue }
                "---LISTENERS---" -> { section = "LISTENERS"; continue }
            }
            when (section) {
                "IW_DEV" -> iwDevLines += raw
                "IW_LIST" -> iwListLines += raw
                "IW_REG" -> iwRegLines += raw
                "RFKILL" -> rfkillLines += raw
                "BT_DUMP" -> btDumpLines += raw
                "LISTENERS" -> {
                    if (raw.startsWith("LST=")) {
                        val l = raw.removePrefix("LST=").trim()
                        if (l.isNotEmpty()) listeners += l
                    }
                }
                else -> {
                    if (raw.startsWith("SVC_")) {
                        val rest = raw.removePrefix("SVC_")
                        val eq = rest.indexOf('=')
                        if (eq > 0) services[rest.substring(0, eq)] = rest.substring(eq + 1).trim() == "1"
                    } else {
                        val eq = raw.indexOf('=')
                        if (eq > 0) kv[raw.substring(0, eq)] = raw.substring(eq + 1).trim()
                    }
                }
            }
        }

        val wlanIp = kv["IP"].orEmpty().ifBlank { "down" }
        val gateway = kv["GW"].orEmpty().ifBlank {
            if (wlanIp.contains(".")) wlanIp.substringBefore("/").substringBeforeLast(".") + ".1" else null
        }
        val subnet = if (wlanIp.contains("/")) {
            wlanIp.substringBefore("/").substringBeforeLast(".") + ".0/" + wlanIp.substringAfter("/")
        } else null

        val wlanDriver = kv["DRV"].orEmpty().ifBlank { "icnss" }
        val regDom = com.ambry.nhcommander.domain.RfEngine.parseRegDomain(iwRegLines)
        val btSummary = btDumpLines.joinToString("\n").ifBlank { "Bluetooth enabled" }
        val rfAdapters = com.ambry.nhcommander.domain.RfEngine.buildRfAdapters(
            iwDevLines = iwDevLines,
            iwListLines = iwListLines,
            regDomLines = iwRegLines,
            rfkillLines = rfkillLines,
            wlanDriver = wlanDriver,
            bluetoothSummary = btSummary,
        )

        val nhToolsList = listOf(
            "nmap", "aircrack-ng", "airodump-ng", "wifite", "hcxdumptool",
            "bettercap", "responder", "sqlmap", "hydra", "nikto", "gobuster",
            "ffuf", "msfconsole", "macchanger", "tcpdump", "tshark", "kismet",
            "bluetoothctl", "hcitool", "tigervncserver", "python3", "curl",
            "openssl", "arpspoof", "mitmproxy", "wpscan", "john", "hashcat",
        )
        val installedTools = if (kv["CHR"] == "yes") probeChrootBinaries(nhToolsList) else emptyMap()
        val usbSummary = kv["USB"].orEmpty().ifBlank { "ConfigFS ready" }.let { rawUsb ->
            if (rawUsb == "none") "ConfigFS idle" else rawUsb
        }

        DeviceReadiness(
            kernel = kv["KRN"].orEmpty().ifBlank { System.getProperty("os.version") ?: "unknown" },
            cryptoState = kv["CRP"].orEmpty().ifBlank { "unknown" },
            selinuxMode = kv["SEL"].orEmpty().ifBlank { "unknown" },
            wlanIp = wlanIp,
            autoDetectedGateway = gateway,
            autoDetectedSubnet = subnet,
            storageSummary = kv["STG"].orEmpty().ifBlank { "Storage ready" },
            externalAdapter = kv["ADP"]?.ifBlank { null },
            rootAvailable = true,
            chrootPresent = kv["CHR"] == "yes",
            gptHealthy = kv["GPT"] == "ok",
            sshPasswordAuth = kv["SSH"].orEmpty().ifBlank { "unknown" },
            regulatoryDomain = regDom,
            bluetoothSummary = btSummary,
            rfAdapters = rfAdapters,
            services = services,
            listeningPorts = listeners,
            kexRunning = kv["KEX"] == "1",
            usbGadgetSummary = usbSummary,
            installedToolsCount = installedTools.count { it.value },
            installedTools = installedTools,
            provenance = Provenance.HARDWARE,
        )
    }

    override suspend fun probeChrootBinaries(binaries: List<String>): Map<String, Boolean> = withContext(Dispatchers.IO) {
        val root = runCatching { Shell.getShell().isRoot }.getOrDefault(false)
        if (!root) {
            return@withContext binaries.associateWith { false }
        }
        val probe = binaries.joinToString("; ") { bin ->
            val safe = CommandSanitizer.sanitizeInterface(bin) ?: return@joinToString ""
            "command -v $safe >/dev/null 2>&1 && echo '$safe=1' || echo '$safe=0'"
        }
        val cmd = "if [ -f $CHROOT_LAUNCHER ]; then sh $CHROOT_LAUNCHER bash -c ${CommandSanitizer.shq(probe)}; else $probe; fi"
        val out = runCatching { Shell.cmd(cmd).exec().out }.getOrDefault(emptyList())
        val map = binaries.associateWith { false }.toMutableMap()
        for (line in out) {
            val clean = ANSI_ESCAPE.replace(line, "").trim()
            val eq = clean.indexOf('=')
            if (eq > 0) {
                val k = clean.substring(0, eq)
                val v = clean.substring(eq + 1) == "1"
                if (k in map) map[k] = v
            }
        }
        map
    }

    override suspend fun runHost(command: String): Result<List<String>> = withContext(Dispatchers.IO) {
        runCatching {
            val res = Shell.cmd(command).exec()
            res.out.map { ANSI_ESCAPE.replace(it, "") }
        }
    }

    override suspend fun runChroot(innerCommand: String): Result<List<String>> = withContext(Dispatchers.IO) {
        runCatching {
            val full = "if [ -f $CHROOT_LAUNCHER ]; then sh $CHROOT_LAUNCHER bash -c ${CommandSanitizer.shq(innerCommand)}; " +
                "else echo '[!] Kali chroot launcher missing at $CHROOT_LAUNCHER'; fi"
            val res = Shell.cmd(full).exec()
            res.out.map { ANSI_ESCAPE.replace(it, "") }
        }
    }

    override suspend fun streamChroot(
        innerCommand: String,
        onLine: (String) -> Unit,
        onComplete: (Int) -> Unit,
    ) {
        withContext(Dispatchers.IO) {
            stopActive()
            val arg = "if [ -f $CHROOT_LAUNCHER ]; then sh $CHROOT_LAUNCHER bash -c ${CommandSanitizer.shq(innerCommand)}; " +
                "else sh -c ${CommandSanitizer.shq(innerCommand)}; fi"
            val wrapped = "setsid sh -c ${CommandSanitizer.shq(arg)} & echo __NHPGID__\$!; wait\n"
            val process = runCatching {
                ProcessBuilder("su").redirectErrorStream(true).start()
            }.getOrElse { exc ->
                onLine("[!] Root shell unavailable (${exc.message}); falling back to non-root demo/fixture checks.")
                onComplete(1)
                return@withContext
            }
            activeProcess = process
            runCatching {
                process.outputStream.write(wrapped.toByteArray())
                process.outputStream.flush()
                process.outputStream.close()
            }
            runCatching {
                process.inputStream.bufferedReader().forEachLine { raw ->
                    val clean = ANSI_ESCAPE.replace(raw, "")
                    val m = PGID_MARKER.find(clean)
                    if (m != null) {
                        activePgid = m.groupValues[1]
                    } else {
                        onLine(clean)
                    }
                }
            }
            val code = runCatching { process.waitFor() }.getOrDefault(0)
            // A newer run may already own these fields.
            if (activeProcess === process) {
                activeProcess = null
                activePgid = null
            }
            onComplete(code)
        }
    }

    override suspend fun stopActive() {
        withContext(Dispatchers.IO) {
            val g = activePgid
            val p = activeProcess
            activePgid = null
            activeProcess = null
            if (g != null) {
                runCatching { Shell.cmd("kill -TERM -$g 2>/dev/null; sleep 1; kill -KILL -$g 2>/dev/null").exec() }
            }
            runCatching { p?.destroy() }
        }
    }

    private fun hostOut(cmd: String): String =
        runCatching { Shell.cmd(cmd).exec().out.joinToString("\n").trim() }.getOrDefault("")
}

/**
 * Deterministic fixture executor for Demo Mode, non-rooted devices, and JVM/instrumentation tests.
 * Explicitly labels provenance as MOCKED_FIXTURE.
 */
class FixtureCommandExecutor(
    private val readiness: DeviceReadiness = defaultDemoReadiness(),
    private val availableBinaries: Map<String, Boolean> = mapOf(
        "nmap" to true,
        "openssl" to true,
        "lynis" to false,
    ),
) : CommandExecutor {

    override suspend fun probeReadiness(): DeviceReadiness = readiness

    override suspend fun probeChrootBinaries(binaries: List<String>): Map<String, Boolean> =
        binaries.associateWith { availableBinaries[it] ?: false }

    override suspend fun runHost(command: String): Result<List<String>> = Result.success(
        listOf(
            "[MOCKED_FIXTURE] Host command simulated: $command",
            "kernel=${readiness.kernel} crypto=${readiness.cryptoState} selinux=${readiness.selinuxMode}",
            "storage=${readiness.storageSummary}",
        )
    )

    override suspend fun runChroot(innerCommand: String): Result<List<String>> {
        val lines = when {
            innerCommand.contains("NH_TOOLS") -> listOf(
                "===KALI_CHROOT===",
                "Linux kali 4.9.337-perf-nethunter #2 aarch64",
                "===NH_TOOLS===",
                "OK:nmap", "OK:aircrack-ng", "OK:wifite", "OK:hcxdumptool",
                "OK:bettercap", "OK:responder", "OK:sqlmap", "OK:nikto",
                "OK:gobuster", "OK:ffuf", "OK:msfconsole", "OK:macchanger",
                "OK:tcpdump", "OK:tshark", "OK:kismet", "OK:tigervncserver",
            )
            innerCommand.contains("USB_CONFIGFS") -> listOf(
                "===USB_CONFIGFS===",
                "GADGET:/config/usb_gadget/g1 UDC=a600000.dwc3 FUNCS=ffs.adb",
                "===HID_NODES===",
                "NO_HIDG",
            )
            innerCommand.contains("KEX_STATUS") -> listOf("===KEX_STATUS===", "KEX_DOWN")
            else -> listOf(
                "[MOCKED_FIXTURE] Chroot diagnostic simulated: $innerCommand",
                "BSS 00:11:22:33:44:55(on wlan0)",
                "\tSSID: Home-Wi-Fi-Secure",
                "\tsignal: -48.00 dBm",
                "\tDS Parameter set: channel 36",
                "\tRSN: * Version: 1",
                "BSS 66:77:88:99:aa:bb(on wlan0)",
                "\tSSID: Guest-Open",
                "\tsignal: -67.00 dBm",
                "\tDS Parameter set: channel 6",
            )
        }
        return Result.success(lines)
    }

    override suspend fun streamChroot(
        innerCommand: String,
        onLine: (String) -> Unit,
        onComplete: (Int) -> Unit,
    ) {
        if (innerCommand.contains("HK_ID=")) {
            onLine("[MOCKED_FIXTURE] Demo Mode: nothing was installed.")
            onLine(HackKitCatalog.RESULT_OK)
            onComplete(0)
            return
        }
        onLine("[MOCKED_FIXTURE] Running check: $innerCommand")
        onLine("Host: 127.0.0.1 ()\tPorts: 22/open/tcp//ssh///, 80/open/tcp//http///")
        onComplete(0)
    }

    override suspend fun stopActive() = Unit

    companion object {
        fun defaultDemoReadiness(): DeviceReadiness = DeviceReadiness(
            kernel = "4.9.337-perf-nethunter",
            cryptoState = "unsupported",
            selinuxMode = "Enforcing",
            wlanIp = "192.168.1.42/24",
            autoDetectedGateway = "192.168.1.1",
            autoDetectedSubnet = "192.168.1.0/24",
            storageSummary = "111 GB total · 85 GB free (24% used)",
            externalAdapter = null,
            rootAvailable = false,
            chrootPresent = true,
            gptHealthy = true,
            sshPasswordAuth = "no",
            services = mapOf(
                "apache2" to true,
                "postgresql" to true,
                "ssh" to true,
                "dnsmasq" to true,
                "bluetooth" to false,
                "dbus" to true,
                "nh-panel" to true,
            ),
            listeningPorts = listOf("127.0.0.1:8777", "127.0.0.1:5432"),
            kexRunning = false,
            usbGadgetSummary = "ffs.adb (ConfigFS ready)",
            installedToolsCount = 28,
            installedTools = mapOf(
                "nmap" to true, "aircrack-ng" to true, "wifite" to true, "hcxdumptool" to true,
                "bettercap" to true, "responder" to true, "sqlmap" to true, "hydra" to true,
                "nikto" to true, "gobuster" to true, "ffuf" to true, "msfconsole" to true,
                "macchanger" to true, "tcpdump" to true, "tshark" to true, "kismet" to true,
                "tigervncserver" to true, "mitmproxy" to true, "wpscan" to true, "john" to true,
                "hashcat" to true,
            ),
            provenance = Provenance.MOCKED_FIXTURE,
        )

        const val SAMPLE_COMBINED_REPORT: String = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up" reason="localhost-response"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd" version="2.4.58"/></port>
      <port protocol="tcp" portid="5901"><state state="open"/><service name="vnc" product="TigerVNC"/></port>
    </ports>
  </host>
</nmaprun>"""
    }
}
