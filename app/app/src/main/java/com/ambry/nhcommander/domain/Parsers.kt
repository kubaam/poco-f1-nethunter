package com.ambry.nhcommander.domain

import com.ambry.nhcommander.model.DiscoveredDevice
import com.ambry.nhcommander.model.Finding
import com.ambry.nhcommander.model.Severity
import com.ambry.nhcommander.model.WirelessNetworkSummary
import org.json.JSONObject
import org.w3c.dom.Element
import org.xml.sax.InputSource
import java.io.StringReader
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Deterministic parsers for wireless inventory, LAN discovery, HTTP headers,
 * Nmap XML/gnmap, OWASP ZAP JSON, and SARIF 2.1.0.
 */
object Parsers {

    /** Path no server should have; a 200 here means the server answers 200 to everything. */
    const val WEB_CANARY_PATH = "/nhc-canary-does-not-exist"

    /** Requires a MAC: Wi-Fi 6 APs also print lines such as "BSS Color: 37" inside a block. */
    private val BSS_HEADER = Regex("^BSS ([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")

    private data class PortPolicy(
        val title: String,
        val severity: Severity,
        val riskContext: String,
        val remediation: String,
    )

    private val PORT_POLICIES: Map<Int, PortPolicy> = mapOf(
        21 to PortPolicy(
            "Plaintext FTP service exposed",
            Severity.HIGH,
            "FTP sends usernames, passwords, and files unencrypted over your Wi-Fi.",
            "Turn off FTP on your router/device or switch to encrypted SFTP.",
        ),
        23 to PortPolicy(
            "Plaintext Telnet remote login exposed",
            Severity.CRITICAL,
            "Telnet sends admin passwords in clear text and is a frequent target for router malware.",
            "Disable Telnet immediately in your router admin settings and use SSH or HTTPS.",
        ),
        53 to PortPolicy(
            "Local DNS service listening",
            Severity.INFO,
            "Standard router DNS resolver; ensure it is not open to the public internet (WAN).",
            "Keep DNS bound to your local LAN interface only.",
        ),
        80 to PortPolicy(
            "Unencrypted HTTP web interface",
            Severity.MEDIUM,
            "Admin panels or web pages over plain HTTP can be read on shared Wi-Fi.",
            "Enable HTTPS/TLS or restrict admin access to wired/localhost.",
        ),
        139 to PortPolicy(
            "Legacy NetBIOS file sharing port open",
            Severity.MEDIUM,
            "Older NetBIOS file-sharing ports increase local network exposure.",
            "Disable SMBv1/NetBIOS if you do not share USB drives from the router.",
        ),
        445 to PortPolicy(
            "SMB file sharing exposed on network",
            Severity.MEDIUM,
            "Exposed SMB shares can leak files or invite brute-force if guest access is enabled.",
            "Require strong user passwords and turn off SMBv1/guest sharing.",
        ),
        3389 to PortPolicy(
            "Remote Desktop (RDP) port exposed",
            Severity.MEDIUM,
            "Exposed RDP without Network Level Authentication invites password guessing.",
            "Enable NLA and restrict access to your local subnet or VPN.",
        ),
        5901 to PortPolicy(
            "VNC desktop port listening",
            Severity.MEDIUM,
            "VNC screen-sharing traffic is unencrypted unless tunneled over SSH.",
            "Bind VNC to localhost (-localhost yes) and connect through SSH.",
        ),
    )

    fun parseWirelessInventory(lines: List<String>): List<WirelessNetworkSummary> {
        val out = mutableListOf<WirelessNetworkSummary>()
        var bssid: String? = null
        var ssid = ""
        var channel = "?"
        var signal = "?"
        var hasRsn = false
        var hasWpa = false
        var hasWep = false
        val ciphers = mutableListOf<String>()
        val akms = mutableListOf<String>()
        var pmfStatus = "unknown"
        var wps = false

        fun flush() {
            val b = bssid ?: return
            // iw prints the Privacy capability before RSN/WPA, so WEP is only known once the whole BSS is read.
            if (hasRsn || hasWpa) hasWep = false
            val posture = when {
                hasRsn && akms.contains("SAE") && akms.contains("PSK") -> "WPA2/WPA3 (Transition Mode)"
                hasRsn && akms.contains("SAE") -> "WPA3 (SAE Protected)"
                hasRsn -> "WPA2 (CCMP Protected)"
                hasWpa -> "WPA1 (Outdated)"
                hasWep -> "WEP (Broken)"
                else -> "Open (No Password)"
            }
            out += WirelessNetworkSummary(
                ssid = ssid.ifEmpty { "<hidden network>" },
                bssid = b,
                channel = channel,
                signal = signal,
                securityPosture = posture,
                legacyRisk = hasWpa || hasWep || (!hasRsn && !hasWpa && !hasWep) || ciphers.contains("TKIP") || wps,
                ciphers = ciphers.distinct(),
                akms = akms.distinct(),
                pmfStatus = pmfStatus,
                wpsEnabled = wps,
            )
        }

        for (raw in lines) {
            val l = raw.trim()
            when {
                BSS_HEADER.containsMatchIn(l) -> {
                    flush()
                    bssid = l.removePrefix("BSS ").substringBefore("(").trim()
                    ssid = ""; channel = "?"; signal = "?"; hasRsn = false; hasWpa = false; hasWep = false
                    ciphers.clear(); akms.clear(); pmfStatus = "unknown"; wps = false
                }
                l.startsWith("SSID:") -> ssid = l.removePrefix("SSID:").trim()
                l.startsWith("signal:") -> signal = l.removePrefix("signal:").trim()
                l.startsWith("RSN:") -> hasRsn = true
                l.startsWith("WPA:") -> hasWpa = true
                l.contains("Privacy") -> hasWep = true
                l.startsWith("DS Parameter set: channel") -> channel = l.substringAfter("channel").trim()
                l.startsWith("* primary channel:") -> channel = l.substringAfter("channel:").trim()
                l.contains("Pairwise ciphers:") || l.contains("Group cipher:") -> {
                    for (c in listOf("CCMP", "GCMP", "TKIP", "WEP")) {
                        if (l.contains(c) && c !in ciphers) ciphers += c
                    }
                }
                l.contains("Authentication suites:") -> {
                    for (a in listOf("SAE", "PSK", "802.1X")) {
                        if (l.contains(a) && a !in akms) akms += a
                    }
                }
                l.contains("MFP-required") -> pmfStatus = "required"
                l.contains("MFP-capable") && pmfStatus != "required" -> pmfStatus = "capable"
                l.startsWith("WPS:") -> wps = true
            }
        }
        flush()
        return out.distinctBy { it.bssid }
    }

    fun parseBleInventory(lines: List<String>): List<DiscoveredDevice> {
        val out = mutableListOf<DiscoveredDevice>()
        for (raw in lines) {
            val l = raw.trim()
            if (l.startsWith("Device ")) {
                val parts = l.removePrefix("Device ").split(Regex("\\s+"), limit = 2)
                val mac = parts.firstOrNull().orEmpty()
                val name = parts.getOrNull(1).orEmpty().ifBlank { "BLE Peripheral" }
                if (mac.contains(":")) {
                    out += DiscoveredDevice(ip = mac, mac = mac, label = name, state = "BLE Advertised")
                }
            }
        }
        return out.distinctBy { it.mac }
    }

    fun parseWifiFindings(networks: List<WirelessNetworkSummary>): List<Finding> {
        val findings = mutableListOf<Finding>()
        for (net in networks) {
            if (!net.legacyRisk) continue
            val asset = "wifi:${net.ssid} (${net.bssid})"
            when {
                net.securityPosture.startsWith("Open") -> {
                    findings += Finding(
                        fingerprint = AssessmentPipeline.fingerprint("WIFI-OPEN-NETWORK", net.bssid),
                        ruleId = "WIFI-OPEN-NETWORK",
                        title = "Nearby Wi-Fi '${net.ssid}' is completely unencrypted",
                        severity = Severity.HIGH,
                        category = "Wi-Fi Posture",
                        asset = asset,
                        evidence = "bssid=${net.bssid} channel=${net.channel} signal=${net.signal} (Open)",
                        whatItChecks = "Checks 802.11 beacon/probe RSN element for encryption.",
                        riskContext = "Traffic on open Wi-Fi can be monitored by adjacent radios.",
                        remediation = "Avoid transmitting credentials or connect via trusted VPN.",
                        safeRollback = "Passive scan; no action taken.",
                        sourceTool = "iw-passive",
                        confidence = 0.95,
                        cvssScore = 7.4,
                    )
                }
                net.ciphers.contains("TKIP") -> {
                    findings += Finding(
                        fingerprint = AssessmentPipeline.fingerprint("WIFI-TKIP-CIPHER", net.bssid),
                        ruleId = "WIFI-TKIP-CIPHER",
                        title = "Wi-Fi '${net.ssid}' permits deprecated TKIP cipher",
                        severity = Severity.MEDIUM,
                        category = "Wi-Fi Posture",
                        asset = asset,
                        evidence = "ciphers=${net.ciphers.joinToString()} (TKIP enabled)",
                        whatItChecks = "Inspects RSN pairwise and group cipher suites.",
                        riskContext = "TKIP is vulnerable to cryptographic packet injection and downgrade.",
                        remediation = "Configure router to AES/CCMP-only (disable TKIP).",
                        safeRollback = "Re-enable WPA-Auto in router admin if legacy 802.11g clients fail.",
                        sourceTool = "iw-passive",
                        confidence = 0.92,
                        cvssScore = 5.3,
                    )
                }
                net.wpsEnabled -> {
                    findings += Finding(
                        fingerprint = AssessmentPipeline.fingerprint("WIFI-WPS-ACTIVE", net.bssid),
                        ruleId = "WIFI-WPS-ACTIVE",
                        title = "Wi-Fi Protected Setup (WPS) enabled on '${net.ssid}'",
                        severity = Severity.LOW,
                        category = "Wi-Fi Posture",
                        asset = asset,
                        evidence = "wps=true bssid=${net.bssid}",
                        whatItChecks = "Checks for active Wi-Fi Protected Setup information element.",
                        riskContext = "PIN-based WPS can be brute-forced if rate limiting is absent.",
                        remediation = "Disable WPS PIN in router wireless settings.",
                        safeRollback = "Re-enable WPS button in router admin.",
                        sourceTool = "iw-passive",
                        confidence = 0.90,
                        cvssScore = 3.5,
                    )
                }
                net.securityPosture.contains("Transition") -> {
                    findings += Finding(
                        fingerprint = AssessmentPipeline.fingerprint("WIFI-WPA3-TRANSITION", net.bssid),
                        ruleId = "WIFI-WPA3-TRANSITION",
                        title = "WPA2/WPA3 Transition Mode active on '${net.ssid}'",
                        severity = Severity.LOW,
                        category = "Wi-Fi Posture",
                        asset = asset,
                        evidence = "akms=SAE+PSK pmf=${net.pmfStatus}",
                        whatItChecks = "Checks for concurrent SAE and PSK authentication suites.",
                        riskContext = "Transition mode allows legacy clients to downgrade to WPA2-PSK.",
                        remediation = "Enforce WPA3-Only (SAE) once all client hardware supports it.",
                        safeRollback = "Switch back to WPA2/WPA3 mixed in router settings.",
                        sourceTool = "iw-passive",
                        confidence = 0.88,
                        cvssScore = 3.1,
                    )
                }
                else -> {
                    findings += Finding(
                        fingerprint = AssessmentPipeline.fingerprint("WIFI-LEGACY-CIPHER", net.bssid),
                        ruleId = "WIFI-LEGACY-CIPHER",
                        title = "Nearby Wi-Fi '${net.ssid}' uses legacy encryption (${net.securityPosture})",
                        severity = Severity.MEDIUM,
                        category = "Wi-Fi Posture",
                        asset = asset,
                        evidence = "security=${net.securityPosture} signal=${net.signal}",
                        whatItChecks = "Passively checks nearby Wi-Fi security advertisements.",
                        riskContext = "Outdated ciphers weaken link-layer confidentiality.",
                        remediation = "Upgrade access point firmware and use WPA2-AES or WPA3.",
                        safeRollback = "Passive scan; nothing changed.",
                        sourceTool = "iw-passive",
                        confidence = 0.90,
                        cvssScore = 5.0,
                    )
                }
            }
        }
        return findings
    }

    fun parseDiscoveredDevices(lines: List<String>, gatewayIp: String? = null): List<DiscoveredDevice> {
        val arpMap = mutableMapOf<String, Pair<String, String>>()
        var inArp = false
        for (raw in lines) {
            val l = raw.trim()
            if (l == "---ARP---") {
                inArp = true
                continue
            }
            if (inArp) {
                val parts = l.split(Regex("\\s+"))
                val ip = parts.firstOrNull()?.takeIf { it.count { c -> c == '.' } == 3 } ?: continue
                val llIdx = parts.indexOf("lladdr")
                val mac = if (llIdx >= 0 && llIdx + 1 < parts.size) parts[llIdx + 1] else ""
                val state = parts.lastOrNull().orEmpty().ifBlank { "REACHABLE" }
                arpMap[ip] = mac to state
            }
        }

        val devices = linkedMapOf<String, DiscoveredDevice>()
        for (raw in lines) {
            val l = raw.trim()
            if (!l.startsWith("Host:") || !l.contains("Status: Up")) continue
            val ip = l.substringAfter("Host:").trim().substringBefore(" ")
            val (mac, state) = arpMap[ip] ?: ("" to "Up")
            val label = if (ip == gatewayIp) "Wi-Fi Router (Gateway)" else "Wi-Fi Device"
            devices[ip] = DiscoveredDevice(ip = ip, mac = mac, label = label, state = state)
        }
        // Include reachable ARP neighbors even if ICMP ping was skipped
        arpMap.forEach { (ip, meta) ->
            if (!devices.containsKey(ip) && meta.second in setOf("REACHABLE", "STALE", "DELAY")) {
                val label = if (ip == gatewayIp) "Wi-Fi Router (Gateway)" else "Wi-Fi Device"
                devices[ip] = DiscoveredDevice(ip = ip, mac = meta.first, label = label, state = meta.second)
            }
        }
        return devices.values.sortedWith(compareBy<DiscoveredDevice> { it.ip != gatewayIp }.thenBy { it.ip })
    }

    fun computeChannelCongestion(networks: List<WirelessNetworkSummary>): Map<String, Int> {
        val counts = mutableMapOf<String, Int>()
        for (n in networks) {
            val ch = n.channel.trim()
            if (ch.isNotEmpty() && ch != "?") {
                counts[ch] = (counts[ch] ?: 0) + 1
            }
        }
        return counts.toSortedMap(compareBy { it.toIntOrNull() ?: 999 })
    }

    fun detectBssidDrift(
        current: List<WirelessNetworkSummary>,
        knownBaseline: Map<String, Set<String>>, // ssid -> set of known bssids
    ): List<Finding> {
        val findings = mutableListOf<Finding>()
        for (n in current) {
            val ssid = n.ssid.trim()
            val bssid = n.bssid.trim()
            if (ssid.isEmpty() || ssid == "<hidden network>" || bssid.isEmpty()) continue
            val known = knownBaseline[ssid] ?: continue
            if (bssid !in known) {
                val asset = "wifi:$ssid ($bssid)"
                findings += Finding(
                    fingerprint = AssessmentPipeline.fingerprint("WIFI-BSSID-DRIFT", bssid),
                    ruleId = "WIFI-BSSID-DRIFT",
                    title = "New BSSID $bssid detected for known SSID '$ssid'",
                    severity = Severity.MEDIUM,
                    category = "Wi-Fi Drift / Anomaly",
                    asset = asset,
                    evidence = "bssid=$bssid channel=${n.channel} signal=${n.signal} (known=${known.joinToString()})",
                    whatItChecks = "Compares observed BSSIDs against the established SQLite WAL baseline for this SSID.",
                    riskContext = "A new unverified BSSID advertising a known SSID may indicate a rogue AP or unauthorized extender.",
                    remediation = "Verify physical AP MAC address and confirm if a new access point or mesh node was added.",
                    safeRollback = "Read-only passive comparison; no changes made.",
                    sourceTool = "iw-drift",
                    confidence = 0.85,
                    cvssScore = 5.3,
                )
            }
        }
        return findings
    }

    fun parseWebPathExposure(target: String, lines: List<String>): List<Finding> {
        val findings = mutableListOf<Finding>()
        val hostOnly = target.substringBefore("/")
        if (lines.any { it.trim() == "PATH_STATUS 200 $WEB_CANARY_PATH" }) return findings
        for (raw in lines) {
            val l = raw.trim()
            if (!l.startsWith("PATH_STATUS ")) continue
            val parts = l.split(" ")
            if (parts.size >= 3) {
                val code = parts[1]
                val path = parts[2]
                if (code in setOf("200", "206")) {
                    val isCritical = path.contains(".env") || path.contains(".git")
                    val sev = if (isCritical) Severity.HIGH else Severity.MEDIUM
                    val cvss = if (isCritical) 7.5 else 5.3
                    val asset = "http://$hostOnly$path"
                    findings += Finding(
                        fingerprint = AssessmentPipeline.fingerprint("WEB-EXPOSED-PATH-$path", asset),
                        ruleId = "WEB-EXPOSED-PATH",
                        title = "Exposed sensitive web endpoint $path ($code)",
                        severity = sev,
                        category = "Web & API Posture",
                        asset = asset,
                        evidence = "HTTP $code returned on $path",
                        whatItChecks = "Checks common sensitive debug, metadata, and configuration paths.",
                        riskContext = "Publicly accessible debug endpoints or environment files can leak credentials or architectural secrets.",
                        remediation = "Block external access to $path in your web server / reverse proxy config.",
                        safeRollback = "Restore configuration directive if path is intentionally public.",
                        sourceTool = "curl-hygiene",
                        confidence = 0.95,
                        cvssScore = cvss,
                    )
                }
            }
        }
        return findings
    }

    fun parseHttpSecurityHeaders(target: String, headerLines: List<String>): List<Finding> {
        val statusLine = headerLines.firstOrNull { it.startsWith("HTTP/") } ?: return emptyList()
        val lowerHeaders = headerLines.map { it.lowercase() }
        val findings = mutableListOf<Finding>()
        val asset = "http://$target"

        fun missing(name: String): Boolean = lowerHeaders.none { it.startsWith("${name.lowercase()}:") }

        if (missing("X-Content-Type-Options")) {
            findings += Finding(
                fingerprint = AssessmentPipeline.fingerprint("WEB-MISSING-NOSNIFF", asset),
                ruleId = "WEB-MISSING-NOSNIFF",
                title = "Missing X-Content-Type-Options header on $target",
                severity = Severity.LOW,
                category = "Web Security Headers",
                asset = asset,
                evidence = "$statusLine (X-Content-Type-Options not sent)",
                whatItChecks = "Checks HTTP response headers for MIME-sniffing protection (nosniff).",
                riskContext = "Browsers may misinterpret file types without nosniff protection.",
                remediation = "Configure the web server to send `X-Content-Type-Options: nosniff`.",
                safeRollback = "Remove the header directive from web server config and reload.",
                sourceTool = "curl-headers",
                confidence = 0.90,
                cvssScore = 3.1,
            )
        }
        if (missing("X-Frame-Options") && missing("Content-Security-Policy")) {
            findings += Finding(
                fingerprint = AssessmentPipeline.fingerprint("WEB-MISSING-FRAME-GUARD", asset),
                ruleId = "WEB-MISSING-FRAME-GUARD",
                title = "Missing clickjacking protection headers on $target",
                severity = Severity.MEDIUM,
                category = "Web Security Headers",
                asset = asset,
                evidence = "$statusLine (no X-Frame-Options or CSP frame-ancestors)",
                whatItChecks = "Checks for X-Frame-Options or Content-Security-Policy headers.",
                riskContext = "Admin pages without framing protection can be embedded in malicious iframes.",
                remediation = "Add `X-Frame-Options: SAMEORIGIN` or `Content-Security-Policy: frame-ancestors 'self'`.",
                safeRollback = "Remove the header rule from web server config.",
                sourceTool = "curl-headers",
                confidence = 0.88,
                cvssScore = 5.0,
            )
        }
        if (missing("Strict-Transport-Security") && !target.startsWith("127.") && !target.startsWith("10.") && !target.startsWith("192.168.")) {
            findings += Finding(
                fingerprint = AssessmentPipeline.fingerprint("WEB-MISSING-HSTS", asset),
                ruleId = "WEB-MISSING-HSTS",
                title = "Missing Strict-Transport-Security (HSTS) header on $target",
                severity = Severity.LOW,
                category = "Web Security Headers",
                asset = asset,
                evidence = "$statusLine (HSTS not advertised)",
                whatItChecks = "Verifies HTTP Strict Transport Security enforcement.",
                riskContext = "Browsers may attempt unencrypted HTTP fallback connections.",
                remediation = "Configure `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
                safeRollback = "Reduce max-age or remove header directive.",
                sourceTool = "curl-headers",
                confidence = 0.85,
                cvssScore = 3.5,
            )
        }
        if (lowerHeaders.any { it.startsWith("access-control-allow-origin: *") }) {
            findings += Finding(
                fingerprint = AssessmentPipeline.fingerprint("WEB-CORS-WILDCARD", asset),
                ruleId = "WEB-CORS-WILDCARD",
                title = "Permissive CORS wildcard (Access-Control-Allow-Origin: *) on $target",
                severity = Severity.LOW,
                category = "Web Security Headers",
                asset = asset,
                evidence = "Access-Control-Allow-Origin: *",
                whatItChecks = "Inspects Cross-Origin Resource Sharing policy headers.",
                riskContext = "Wildcard origin permits cross-origin requests from any website.",
                remediation = "Restrict Access-Control-Allow-Origin to specific trusted domains.",
                safeRollback = "Revert CORS configuration.",
                sourceTool = "curl-headers",
                confidence = 0.90,
                cvssScore = 3.7,
            )
        }
        return findings
    }

    fun parseNmapGrepable(text: String): List<Finding> {
        val findings = mutableListOf<Finding>()
        for (raw in text.lines()) {
            val line = raw.trim()
            if (!line.startsWith("Host:") || !line.contains("Ports:")) continue
            val asset = line.substringAfter("Host:").trim().substringBefore(" ")
            val portsSection = line.substringAfter("Ports:")
            for (entry in portsSection.split(",")) {
                val fields = entry.trim().split("/").map { it.trim() }
                if (fields.size >= 5 && fields[1] == "open") {
                    val portId = fields[0].toIntOrNull() ?: continue
                    val svc = fields[4].ifEmpty { "unknown" }
                    val ver = fields.getOrNull(6).orEmpty()
                    findings += buildPortFinding(asset, portId, svc, ver, "nmap-gnmap")
                }
            }
        }
        return findings
    }

    fun parseNmapXml(xmlText: String): List<Finding> {
        if (xmlText.isBlank()) return emptyList()
        val factory = DocumentBuilderFactory.newInstance().apply {
            runCatching { setFeature("http://apache.org/xml/features/disallow-doctype-decl", true) }
            runCatching { setFeature("http://xml.org/sax/features/external-general-entities", false) }
            runCatching { setFeature("http://xml.org/sax/features/external-parameter-entities", false) }
            runCatching { setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true) }
            isExpandEntityReferences = false
        }
        val doc = factory.newDocumentBuilder().parse(InputSource(StringReader(xmlText)))
        val hosts = doc.getElementsByTagName("host")
        val findings = mutableListOf<Finding>()

        for (i in 0 until hosts.length) {
            val hostEl = hosts.item(i) as? Element ?: continue
            val statusEl = hostEl.getElementsByTagName("status").item(0) as? Element
            if (statusEl != null && statusEl.getAttribute("state") != "up") continue
            val addrEl = hostEl.getElementsByTagName("address").item(0) as? Element
            val asset = addrEl?.getAttribute("addr")?.ifBlank { "unknown-host" } ?: "unknown-host"
            val ports = hostEl.getElementsByTagName("port")
            for (p in 0 until ports.length) {
                val portEl = ports.item(p) as? Element ?: continue
                val stateEl = portEl.getElementsByTagName("state").item(0) as? Element ?: continue
                if (stateEl.getAttribute("state") != "open") continue
                val portId = portEl.getAttribute("portid").toIntOrNull() ?: continue
                val svcEl = portEl.getElementsByTagName("service").item(0) as? Element
                val svc = svcEl?.getAttribute("name")?.ifBlank { "unknown" } ?: "unknown"
                val version = listOfNotNull(
                    svcEl?.getAttribute("product")?.takeIf { it.isNotBlank() },
                    svcEl?.getAttribute("version")?.takeIf { it.isNotBlank() },
                ).joinToString(" ")
                findings += buildPortFinding(asset, portId, svc, version, "nmap-xml")
            }
        }
        return findings
    }

    fun parseZapJson(jsonText: String): List<Finding> {
        if (jsonText.isBlank()) return emptyList()
        val root = JSONObject(jsonText)
        val sitesArr = root.optJSONArray("site") ?: return emptyList()
        val findings = mutableListOf<Finding>()
        val tagStrip = Regex("<[^>]+>")

        for (i in 0 until sitesArr.length()) {
            val site = sitesArr.optJSONObject(i) ?: continue
            val asset = site.optString("@name").ifBlank { site.optString("name", "web-target") }
            val alerts = site.optJSONArray("alerts") ?: continue
            for (j in 0 until alerts.length()) {
                val alert = alerts.optJSONObject(j) ?: continue
                val ruleId = "ZAP-${alert.optString("pluginid", "0")}"
                val title = alert.optString("name").ifBlank { alert.optString("alert", "ZAP Alert") }
                val sev = when (alert.optString("riskcode", "1")) {
                    "3" -> Severity.HIGH
                    "2" -> Severity.MEDIUM
                    "1" -> Severity.LOW
                    else -> Severity.INFO
                }
                val desc = tagStrip.replace(alert.optString("desc", ""), "").trim()
                val sol = tagStrip.replace(alert.optString("solution", ""), "").trim()
                val instances = alert.optJSONArray("instances")
                val instCount = instances?.length() ?: 0
                val sampleUri = instances?.optJSONObject(0)?.optString("uri").orEmpty()
                val evidence = if (sampleUri.isNotBlank()) "instances=$instCount sample_uri=$sampleUri" else "instances=$instCount"
                findings += Finding(
                    fingerprint = AssessmentPipeline.fingerprint(ruleId, asset),
                    ruleId = ruleId,
                    title = title,
                    severity = sev,
                    category = "Web & API Posture",
                    asset = asset,
                    evidence = evidence,
                    whatItChecks = desc.ifBlank { "OWASP ZAP defensive configuration check ($ruleId)." },
                    riskContext = "Missing headers or weak HTTP policies weaken client/browser defense.",
                    remediation = sol.ifBlank { "Harden HTTP headers and TLS policies per OWASP ASVS." },
                    safeRollback = "Revert the web server header config block and reload the server.",
                    sourceTool = "owasp-zap",
                    confidence = 0.85,
                )
            }
        }
        return findings
    }

    fun parseSarifJson(jsonText: String): List<Finding> {
        if (jsonText.isBlank()) return emptyList()
        val root = JSONObject(jsonText)
        val runs = root.optJSONArray("runs") ?: return emptyList()
        val findings = mutableListOf<Finding>()

        for (r in 0 until runs.length()) {
            val run = runs.optJSONObject(r) ?: continue
            val driver = run.optJSONObject("tool")?.optJSONObject("driver")
            val toolName = driver?.optString("name")?.ifBlank { "sarif-tool" } ?: "sarif-tool"
            val rulesMap = mutableMapOf<String, JSONObject>()
            val rulesArr = driver?.optJSONArray("rules")
            if (rulesArr != null) {
                for (k in 0 until rulesArr.length()) {
                    val rule = rulesArr.optJSONObject(k) ?: continue
                    val id = rule.optString("id")
                    if (id.isNotBlank()) rulesMap[id] = rule
                }
            }
            val results = run.optJSONArray("results") ?: continue
            for (k in 0 until results.length()) {
                val res = results.optJSONObject(k) ?: continue
                val ruleId = res.optString("ruleId", "SARIF-RULE")
                val meta = rulesMap[ruleId]
                val level = res.optString("level").ifBlank {
                    meta?.optJSONObject("defaultConfiguration")?.optString("level") ?: "warning"
                }
                val sev = when (level.lowercase()) {
                    "error" -> Severity.HIGH
                    "warning" -> Severity.MEDIUM
                    "note" -> Severity.LOW
                    else -> Severity.INFO
                }
                val msg = res.optJSONObject("message")?.optString("text").orEmpty()
                    .ifBlank { meta?.optJSONObject("shortDescription")?.optString("text").orEmpty() }
                    .ifBlank { ruleId }
                val loc = res.optJSONArray("locations")?.optJSONObject(0)?.optJSONObject("physicalLocation")
                val uri = loc?.optJSONObject("artifactLocation")?.optString("uri").orEmpty()
                val line = loc?.optJSONObject("region")?.optInt("startLine", 0) ?: 0
                val asset = when {
                    uri.isNotBlank() && line > 0 -> "$uri:$line"
                    uri.isNotBlank() -> uri
                    else -> "unspecified-artifact"
                }
                findings += Finding(
                    fingerprint = AssessmentPipeline.fingerprint(ruleId, asset),
                    ruleId = ruleId,
                    title = meta?.optString("name")?.ifBlank { msg.take(80) } ?: msg.take(80),
                    severity = sev,
                    category = "Static / Imported SARIF",
                    asset = asset,
                    evidence = msg,
                    whatItChecks = meta?.optJSONObject("fullDescription")?.optString("text").orEmpty().ifBlank { msg },
                    riskContext = "Reported by imported SARIF static or configuration analyzer.",
                    remediation = meta?.optJSONObject("help")?.optString("text").orEmpty()
                        .ifBlank { "Review flagged artifact and apply least-privilege remediation." },
                    safeRollback = "Revert configuration or code diff via git.",
                    sourceTool = toolName,
                    confidence = 0.88,
                )
            }
        }
        return findings
    }

    fun parseImportedAuto(raw: String): Pair<String, List<Finding>> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return "None" to emptyList()
        if (trimmed.startsWith("<")) return "Nmap XML" to parseNmapXml(trimmed)
        if (trimmed.startsWith("{")) {
            val obj = JSONObject(trimmed)
            return if (obj.has("runs")) "SARIF 2.1.0" to parseSarifJson(trimmed)
            else "OWASP ZAP JSON" to parseZapJson(trimmed)
        }
        return "Nmap Grepable" to parseNmapGrepable(trimmed)
    }

    private fun buildPortFinding(asset: String, port: Int, service: String, version: String, source: String): Finding {
        val policy = PORT_POLICIES[port]
        val ruleId = "NET-EXPOSED-PORT-$port"
        val ev = "port=$port service=$service" + if (version.isNotBlank()) " product=$version" else ""
        return Finding(
            fingerprint = AssessmentPipeline.fingerprint(ruleId, asset, port),
            ruleId = ruleId,
            title = policy?.title ?: "Open port $port ($service) on $asset",
            severity = policy?.severity ?: Severity.INFO,
            category = "Network Exposure",
            asset = asset,
            evidence = ev,
            whatItChecks = "Checks open port $port ($service) on $asset against safe network rules.",
            riskContext = policy?.riskContext ?: "Every open service port expands network exposure.",
            remediation = policy?.remediation ?: "Verify $service on port $port is needed and firewalled to trusted devices.",
            safeRollback = "Restore firewall or service config if access is unexpectedly blocked.",
            sourceTool = source,
            confidence = 0.90,
            port = port,
        )
    }
}
