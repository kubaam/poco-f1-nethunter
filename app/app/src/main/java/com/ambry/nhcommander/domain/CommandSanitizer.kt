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

    fun buildDnsAudit(): String {
        return "echo '---RESOLV---'; cat /etc/resolv.conf 2>/dev/null || true; " +
            "echo '---LOOKUP---'; getent hosts example.com 2>&1 || dig +time=2 +tries=1 example.com +short 2>&1 || true"
    }
}
