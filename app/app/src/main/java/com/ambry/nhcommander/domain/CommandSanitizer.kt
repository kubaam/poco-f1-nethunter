package com.ambry.nhcommander.domain

/**
 * Safe POSIX shell quoting and strict parameter sanitization for defensive host/chroot checks.
 */
object CommandSanitizer {
    private val IFACE_RE = Regex("^[a-zA-Z0-9._-]{1,15}$")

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
}
