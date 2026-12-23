package com.ambry.nhcommander.domain

/**
 * Safe POSIX shell quoting and strict parameter sanitization for defensive host/chroot checks.
 */
object CommandSanitizer {
    private val IFACE_RE = Regex("^[a-zA-Z0-9._-]{1,15}$")
    private val SHELL_META_RE = Regex("""[;&|`$><\\\n\r\t\u0000'"(){}\[\]*?~!]""")
    private val HOSTNAME_RE = Regex(
        """^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"""
    )

    /** Validate that [raw] is a clean IPv4/CIDR, IPv6, or RFC-1123 hostname without shell metacharacters. */
    fun validateTargetSyntax(raw: String): Result<String> {
        val cleaned = raw.trim()
        if (cleaned.isEmpty()) {
            return Result.failure(IllegalArgumentException("Target must not be empty."))
        }
        if (SHELL_META_RE.containsMatchIn(cleaned) || cleaned.contains(' ')) {
            return Result.failure(IllegalArgumentException("Target contains disallowed whitespace or shell metacharacters."))
        }
        if (isValidIpv4Cidr(cleaned) || isValidIpv6Cidr(cleaned)) {
            return Result.success(cleaned)
        }
        if (HOSTNAME_RE.matches(cleaned)) {
            return Result.success(cleaned.lowercase())
        }
        return Result.failure(IllegalArgumentException("Invalid IP, CIDR, or hostname: '$cleaned'."))
    }

    private fun isValidIpv4Cidr(value: String): Boolean {
        val parts = value.split("/")
        if (parts.size > 2) return false
        val octets = parts[0].split(".")
        if (octets.size != 4) return false
        if (!octets.all { o -> o.toIntOrNull()?.let { it in 0..255 } == true }) return false
        if (parts.size == 2) {
            val prefix = parts[1].toIntOrNull() ?: return false
            if (prefix !in 0..32) return false
        }
        return true
    }

    private fun isValidIpv6Cidr(value: String): Boolean {
        val parts = value.split("/")
        if (parts.size > 2 || !parts[0].contains(":")) return false
        if (parts.size == 2) {
            val prefix = parts[1].toIntOrNull() ?: return false
            if (prefix !in 0..128) return false
        }
        return runCatching {
            val addr = java.net.InetAddress.getByName(parts[0])
            addr is java.net.Inet6Address
        }.getOrDefault(false)
    }

    /** Wrap [s] in single quotes for POSIX sh, escaping embedded single quotes. */
    fun shq(s: String): String = "'" + s.replace("'", "'\\''") + "'"

    fun sanitizeInterface(iface: String): String? {
        val trimmed = iface.trim()
        return trimmed.takeIf { IFACE_RE.matches(it) }
    }

    fun sanitizePort(port: Int): Int? = port.takeIf { it in 1..65535 }

    fun buildReadOnlyTlsProbe(target: String, port: Int = 443): String {
        val cleanPort = sanitizePort(port) ?: 443
        val hostOnly = target.substringBefore("/")
        return "timeout 4 openssl s_client -connect ${shq("$hostOnly:$cleanPort")} " +
            "-servername ${shq(hostOnly)} </dev/null 2>&1 | head -n 25 || true"
    }

    fun buildReadOnlyServiceScan(target: String): String {
        return "nmap -sT --top-ports 25 -Pn -T4 --host-timeout 6s ${shq(target)} -oG -"
    }

    fun buildLanDiscovery(subnet: String): String {
        return "nmap -sn -T4 --host-timeout 6s ${shq(subnet)} -oG -; echo '---ARP---'; ip neigh show 2>/dev/null || true"
    }

    fun buildHttpHeadersAudit(target: String): String {
        val hostOnly = target.substringBefore("/")
        return "curl -sI --max-time 4 ${shq("http://$hostOnly")} 2>&1 || " +
            "curl -skI --max-time 4 ${shq("https://$hostOnly")} 2>&1 || echo 'HTTP_UNREACHABLE'"
    }

    fun buildWebHygieneAudit(target: String): String {
        val hostOnly = target.substringBefore("/")
        return "${buildHttpHeadersAudit(target)}; echo '---PATHS---'; " +
            "for p in ${Parsers.WEB_CANARY_PATH} /metrics /actuator /actuator/health /.env /.git/HEAD /swagger /swagger-ui.html /api/health; do " +
            "c=\$(curl -sk -o /dev/null -w '%{http_code}' --max-time 2 ${shq("http://$hostOnly")}\"\$p\" 2>/dev/null || echo 000); " +
            "[ \"\$c\" != \"000\" ] && echo \"PATH_STATUS \$c \$p\"; " +
            "done || true"
    }

    fun buildDnsAudit(): String {
        return "echo '---RESOLV---'; cat /etc/resolv.conf 2>/dev/null || true; " +
            "echo '---LOOKUP---'; getent hosts example.com 2>&1 || dig +time=2 +tries=1 example.com +short 2>&1 || true"
    }

    fun buildRfSelftest(): String {
        return "echo '===RF_DEV==='; iw dev 2>&1 || true; " +
            "echo '===RF_LIST==='; iw list 2>&1 | head -n 50 || true; " +
            "echo '===RF_REG==='; iw reg get 2>&1 || true; " +
            "echo '===RFKILL==='; rfkill list 2>&1 || true"
    }

    // bluetoothctl waits forever when bluetoothd is not running, which would block the whole audit.
    fun buildBleAudit(): String {
        return "if command -v bluetoothctl >/dev/null 2>&1 && pgrep -x bluetoothd >/dev/null 2>&1; then " +
            "echo '===BLE_LIST==='; timeout 5 bluetoothctl devices 2>&1 || true; " +
            "timeout 8 bluetoothctl --timeout 4 scan on >/dev/null 2>&1 || true; " +
            "timeout 5 bluetoothctl devices 2>&1 || true; " +
            "else echo 'NO_BTCTL'; fi"
    }

    fun buildLabRfCheck(iface: String, optIn: Boolean): String {
        val clean = sanitizeInterface(iface) ?: "wlan0"
        return if (!optIn) {
            "echo 'OPT_IN_REQUIRED: Active lab RF verification disabled (toggle Opt-In Lab RF in UI)'"
        } else {
            "iw dev ${shq(clean)} link 2>&1 || true; echo '---SIGNAL---'; iw dev ${shq(clean)} station dump 2>&1 || true"
        }
    }

    // --- Full NetHunter Suite Builders (timeout-bounded, shq-quoted, safe) ---

    private val ALLOWED_SERVICES = setOf("ssh", "apache2", "postgresql", "dnsmasq", "bluetooth", "dbus", "nh-panel", "all")
    private val ALLOWED_SERVICE_ACTIONS = setOf("start", "stop", "restart", "status")
    private val ALLOWED_KEX_ACTIONS = setOf("start", "stop", "status")
    private val NETHUNTER_TOOLS = listOf(
        "nmap", "aircrack-ng", "airodump-ng", "wifite", "hcxdumptool",
        "bettercap", "responder", "sqlmap", "hydra", "nikto", "gobuster",
        "ffuf", "msfconsole", "macchanger", "tcpdump", "tshark", "kismet",
        "bluetoothctl", "hcitool", "tigervncserver", "python3", "curl",
        "openssl", "arpspoof", "mitmproxy", "wpscan", "john", "hashcat",
    )

    fun buildChrootHealth(): String {
        val toolsList = NETHUNTER_TOOLS.joinToString(" ")
        return "echo '===KALI_CHROOT==='; uname -a; df -h / /data 2>/dev/null | head -n 4; " +
            "echo '===NH_TOOLS==='; " +
            "for t in $toolsList; do command -v \"\$t\" >/dev/null 2>&1 && echo \"OK:\$t\" || echo \"MISS:\$t\"; done"
    }

    fun buildServiceControl(service: String, action: String): String? {
        val svc = service.trim().lowercase()
        val act = action.trim().lowercase()
        if (svc !in ALLOWED_SERVICES || act !in ALLOWED_SERVICE_ACTIONS) return null
        if (svc == "all") {
            return when (act) {
                "start" -> "bash /root/start-services.sh 2>&1 || true"
                "stop" -> "bash /root/start-services.sh --stop 2>&1 || true"
                "restart" -> "bash /root/start-services.sh --stop 2>&1 || true; bash /root/start-services.sh 2>&1 || true"
                else -> "bash /root/start-services.sh --status 2>&1 || true"
            }
        }
        if (svc == "nh-panel") {
            return when (act) {
                "start", "restart" -> "pkill -f '/opt/nh-panel/app.py' 2>/dev/null || true; " +
                    "if [ -f /opt/nh-panel/app.py ]; then NH_PANEL_HOST=127.0.0.1 nohup python3 /opt/nh-panel/app.py </dev/null >/tmp/nhpanel.log 2>&1 & fi; " +
                    "sleep 1; pgrep -f '/opt/nh-panel/app.py' >/dev/null 2>&1 && echo 'UP nh-panel' || echo 'DOWN nh-panel'"
                "stop" -> "pkill -f '/opt/nh-panel/app.py' 2>/dev/null || true; echo 'DOWN nh-panel'"
                else -> "pgrep -f '/opt/nh-panel/app.py' >/dev/null 2>&1 && echo 'UP nh-panel' || echo 'DOWN nh-panel'"
            }
        }
        if (svc == "postgresql" && act in setOf("start", "restart")) {
            return "mkdir -p /run/postgresql; chown postgres:postgres /run/postgresql 2>/dev/null || true; " +
                "PV=\$(find /etc/postgresql -maxdepth 1 -mindepth 1 -printf '%f\\n' 2>/dev/null | head -n 1 || true); " +
                "if [ -n \"\$PV\" ]; then pg_ctlcluster \"\$PV\" main $act 2>&1 || true; else service postgresql $act 2>&1 || true; fi"
        }
        return "service ${shq(svc)} ${shq(act)} 2>&1 || true"
    }

    fun buildKexControl(action: String): String? {
        val act = action.trim().lowercase()
        if (act !in ALLOWED_KEX_ACTIONS) return null
        return when (act) {
            "start" -> "if [ ! -s /root/.vnc/passwd ] && [ -f /root/kex-setup.sh ]; then bash /root/kex-setup.sh kalinethunter >/dev/null 2>&1 || true; fi; " +
                "if pgrep -f 'Xtigervnc|Xvnc' >/dev/null 2>&1; then echo 'KEX_ALREADY_RUNNING :1 (127.0.0.1:5901)'; " +
                "else HOME=/root USER=root tigervncserver :1 -localhost yes -geometry 1280x720 -depth 24 2>&1 || vncserver :1 -localhost yes 2>&1 || true; fi; " +
                "ss -tuln 2>/dev/null | grep 5901 || true"
            "stop" -> "HOME=/root USER=root tigervncserver -kill :1 2>&1 || pkill -f 'Xtigervnc|Xvnc' 2>/dev/null || true; echo 'KEX_STOPPED'"
            else -> "echo '===KEX_STATUS==='; (pgrep -af 'Xtigervnc|Xvnc' 2>/dev/null || echo 'KEX_DOWN'); " +
                "ss -tuln 2>/dev/null | grep 590 || true; ls -la /root/.vnc/passwd 2>/dev/null || echo 'NO_VNC_PASSWD'"
        }
    }

    fun buildUsbArsenalStatus(): String {
        return "echo '===USB_CONFIGFS==='; ls -la /config/usb_gadget 2>/dev/null || echo 'NO_CONFIGFS'; " +
            "for g in /config/usb_gadget/*; do [ -d \"\$g\" ] && echo \"GADGET:\$g UDC=\$(cat \"\$g/UDC\" 2>/dev/null) FUNCS=\$(ls \"\$g/configs/b.1\" 2>/dev/null | tr '\\n' ' ')\"; done; " +
            "echo '===HID_NODES==='; ls -la /dev/hidg* 2>/dev/null || echo 'NO_HIDG'; " +
            "echo '===USB_PROP==='; getprop sys.usb.config 2>/dev/null || true; getprop sys.usb.state 2>/dev/null || true"
    }

    fun buildMacInspect(iface: String): String {
        val clean = sanitizeInterface(iface) ?: "wlan0"
        return "if command -v macchanger >/dev/null 2>&1; then macchanger -s ${shq(clean)} 2>&1 || true; " +
            "else ip link show ${shq(clean)} 2>&1 || true; fi"
    }

    fun buildMacChange(iface: String, randomize: Boolean): String {
        val clean = sanitizeInterface(iface) ?: "wlan1"
        val flag = if (randomize) "-r" else "-p"
        return "ip link set ${shq(clean)} down 2>/dev/null || true; " +
            "macchanger $flag ${shq(clean)} 2>&1 || true; " +
            "ip link set ${shq(clean)} up 2>/dev/null || true; " +
            "macchanger -s ${shq(clean)} 2>&1 || true"
    }

    fun buildMonitorModeToggle(iface: String, enable: Boolean): String {
        val clean = sanitizeInterface(iface) ?: "wlan1"
        val mode = if (enable) "monitor" else "managed"
        return "ip link set ${shq(clean)} down 2>&1 || true; " +
            "iw dev ${shq(clean)} set type $mode 2>&1 || true; " +
            "ip link set ${shq(clean)} up 2>&1 || true; " +
            "iw dev ${shq(clean)} info 2>&1 || true"
    }

    fun buildPacketCapture(iface: String, durationSec: Int = 10): String {
        val clean = sanitizeInterface(iface) ?: "wlan0"
        val dur = durationSec.coerceIn(3, 20)
        return "rm -f /tmp/nh_capture.pcap; " +
            "timeout $dur tcpdump -i ${shq(clean)} -c 150 -nn -w /tmp/nh_capture.pcap 2>&1 || true; " +
            "if [ -s /tmp/nh_capture.pcap ] && command -v tshark >/dev/null 2>&1; then " +
            "echo '===PROTO_SUMMARY==='; tshark -r /tmp/nh_capture.pcap -q -z io,phs 2>&1 | head -n 35; " +
            "elif [ -s /tmp/nh_capture.pcap ]; then tcpdump -r /tmp/nh_capture.pcap -nn -c 25 2>&1; " +
            "else echo 'NO_PACKETS_CAPTURED'; fi"
    }

    fun buildWifiSuiteStatus(): String {
        return "echo '===WIFI_IFACES==='; iw dev 2>&1 || true; " +
            "echo '===WIFI_TOOLS==='; " +
            "for t in aircrack-ng airodump-ng wifite hcxdumptool kismet macchanger iw; do " +
            "command -v \"\$t\" >/dev/null 2>&1 && echo \"OK:\$t\" || echo \"MISS:\$t\"; done"
    }

    fun buildMitmMsfSuiteStatus(): String {
        return "echo '===SUITE_TOOLS==='; " +
            "for t in bettercap responder mitmproxy arpspoof msfconsole sqlmap hydra wpscan john hashcat; do " +
            "command -v \"\$t\" >/dev/null 2>&1 && echo \"OK:\$t\" || echo \"MISS:\$t\"; done; " +
            "echo '===POSTGRES_DB==='; pgrep -x postgres >/dev/null 2>&1 && echo 'PG_UP' || echo 'PG_DOWN'"
    }

    fun buildNiktoScan(target: String): String {
        val hostOnly = target.substringBefore("/")
        return "if command -v nikto >/dev/null 2>&1; then " +
            "timeout 20 nikto -h ${shq("http://$hostOnly")} -maxtime 15s -Tuning 123b -nointeractive 2>&1 | head -n 60 || true; " +
            "else echo 'NIKTO_UNAVAILABLE'; fi"
    }

    fun buildDirDiscovery(target: String): String {
        val hostOnly = target.substringBefore("/")
        val baseUrl = "http://$hostOnly"
        return "for p in /admin /login /api /api/health /swagger /swagger-ui.html /.env /.git/HEAD /metrics /actuator /robots.txt /sitemap.xml /backup /config; do " +
            "c=\$(curl -sk -o /dev/null -w '%{http_code}' --max-time 2 ${shq(baseUrl)}\"\$p\" 2>/dev/null || echo 000); " +
            "[ \"\$c\" != \"000\" ] && echo \"DIR_STATUS \$c \$p\"; done; " +
            "command -v ffuf >/dev/null 2>&1 && echo 'OK:ffuf' || true; " +
            "command -v gobuster >/dev/null 2>&1 && echo 'OK:gobuster' || true"
    }

    fun buildNmapDeepRecon(target: String): String {
        return "timeout 25 nmap -sV --version-light --top-ports 50 -Pn -T4 --host-timeout 20s ${shq(target)} -oG - 2>&1 || true"
    }
}
