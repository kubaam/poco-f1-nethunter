package com.ambry.nhcommander.domain

import com.ambry.nhcommander.model.Finding
import com.ambry.nhcommander.model.Severity
import com.ambry.nhcommander.model.WirelessNetworkSummary
import org.json.JSONObject
import java.io.StringReader
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element
import org.xml.sax.InputSource

/**
 * Deterministic parsers for device wireless inventory, Nmap XML/gnmap, OWASP ZAP JSON, and SARIF 2.1.0.
 */
object Parsers {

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
            "FTP transmits credentials and payloads without transport encryption.",
            "Disable FTP or migrate to SFTP over key-authenticated SSH.",
        ),
        23 to PortPolicy(
            "Plaintext Telnet service exposed",
            Severity.CRITICAL,
            "Telnet exposes administrative credentials and commands in cleartext.",
            "Stop telnetd immediately and enforce SSH key-only access.",
        ),
        80 to PortPolicy(
            "Unencrypted HTTP service listening",
            Severity.MEDIUM,
            "Plain HTTP lacks transport confidentiality and integrity protection.",
            "Bind local management UIs to 127.0.0.1 or enforce HTTPS/TLS 1.2+.",
        ),
        445 to PortPolicy(
            "SMB service exposed on interface",
            Severity.MEDIUM,
            "Exposed SMB increases lateral risk if legacy dialects or guest shares exist.",
            "Restrict SMB to trusted lab subnets and disable SMBv1.",
        ),
        3389 to PortPolicy(
            "Remote Desktop (RDP) port exposed",
            Severity.MEDIUM,
            "Exposed RDP without NLA/allowlist increases credential exposure.",
            "Require NLA and restrict access via VPN or host firewall.",
        ),
        5901 to PortPolicy(
            "VNC / KeX desktop port listening",
            Severity.MEDIUM,
            "VNC streams are unencrypted unless tunneled over SSH.",
            "Bind VNC to localhost (-localhost yes) and tunnel via SSH.",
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

        fun flush() {
            val b = bssid ?: return
            val posture = when {
                hasRsn -> "WPA2/WPA3 (RSN)"
                hasWpa -> "WPA1 Legacy"
                hasWep -> "WEP Weak"
                else -> "Open / Unencrypted"
            }
            out += WirelessNetworkSummary(
                ssid = ssid.ifEmpty { "<hidden>" },
                bssid = b,
                channel = channel,
                signal = signal,
                securityPosture = posture,
                legacyRisk = hasWpa || hasWep || (!hasRsn && !hasWpa && !hasWep),
            )
        }

        for (raw in lines) {
            val l = raw.trim()
            when {
                l.startsWith("BSS ") -> {
                    flush()
                    bssid = l.removePrefix("BSS ").substringBefore("(").trim()
                    ssid = ""; channel = "?"; signal = "?"; hasRsn = false; hasWpa = false; hasWep = false
                }
                l.startsWith("SSID:") -> ssid = l.removePrefix("SSID:").trim()
                l.startsWith("signal:") -> signal = l.removePrefix("signal:").trim()
                l.startsWith("RSN:") -> hasRsn = true
                l.startsWith("WPA:") -> hasWpa = true
                l.contains("Privacy") && !hasRsn && !hasWpa -> hasWep = true
                l.startsWith("DS Parameter set: channel") -> channel = l.substringAfter("channel").trim()
                l.startsWith("* primary channel:") -> channel = l.substringAfter("channel:").trim()
            }
        }
        flush()
        return out.distinctBy { it.bssid }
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
            runCatching { setFeature(javax.xml.XMLConstants.FEATURE_SECURE_PROCESSING, true) }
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
        if (trimmed.isEmpty()) return "Empty" to emptyList()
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
            title = policy?.title ?: "Open service detected on port $port/$service",
            severity = policy?.severity ?: Severity.INFO,
            category = "Network Exposure",
            asset = asset,
            evidence = ev,
            whatItChecks = "Evaluates open port $port ($service) against defensive exposure policy.",
            riskContext = policy?.riskContext ?: "Every listening service expands host exposure.",
            remediation = policy?.remediation ?: "Verify $service on port $port is required and allowlist-restricted.",
            safeRollback = "Restore firewall or service config backup if access is unexpectedly blocked.",
            sourceTool = source,
            confidence = 0.90,
            port = port,
        )
    }
}
