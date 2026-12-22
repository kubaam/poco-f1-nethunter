package com.ambry.nhcommander

import com.ambry.nhcommander.data.FixtureCommandExecutor
import com.ambry.nhcommander.domain.AssessmentPipeline
import com.ambry.nhcommander.domain.Parsers
import com.ambry.nhcommander.model.Severity
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ParsersAndPipelineTest {

    @Test
    fun parsesNmapXmlAndGrepableAndDeduplicatesAcrossTools() {
        val xmlFindings = Parsers.parseNmapXml(FixtureCommandExecutor.SAMPLE_COMBINED_REPORT)
        assertEquals(3, xmlFindings.size)

        val gnmap = "Host: 127.0.0.1 ()\tPorts: 22/open/tcp//ssh///, 80/open/tcp//http///"
        val gnmapFindings = Parsers.parseNmapGrepable(gnmap)
        assertEquals(2, gnmapFindings.size)

        val (deduped, metrics) = AssessmentPipeline.deduplicate(xmlFindings + gnmapFindings)
        assertEquals(5, metrics.rawCount)
        assertEquals(3, metrics.deduplicatedCount)
        assertEquals(2, metrics.duplicatesMerged)
        assertTrue(deduped.first { it.port == 80 }.sources.containsAll(listOf("nmap-xml", "nmap-gnmap")))
    }

    @Test
    fun parsesZapAndSarifAndExportsValidSarif210() {
        val zapJson = """{"site":[{"@name":"https://lab.local","alerts":[{"pluginid":"10021","name":"Missing Header","riskcode":"2","desc":"<p>Desc</p>","solution":"Fix","instances":[{"uri":"https://lab.local/"}]}]}]}"""
        val zap = Parsers.parseZapJson(zapJson)
        assertEquals(1, zap.size)
        assertEquals(Severity.MEDIUM, zap[0].severity)

        val sarifIn = """{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Trivy","rules":[{"id":"DS002","name":"Root user"}]}},"results":[{"ruleId":"DS002","level":"error","message":{"text":"Runs as root"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"Dockerfile"},"region":{"startLine":4}}}]}]}]}"""
        val sarif = Parsers.parseSarifJson(sarifIn)
        assertEquals(1, sarif.size)
        assertEquals(Severity.HIGH, sarif[0].severity)

        val res = AssessmentPipeline.run(
            readiness = FixtureCommandExecutor.defaultDemoReadiness(),
            importedRawText = FixtureCommandExecutor.SAMPLE_COMBINED_REPORT,
            generatedUtc = "2026-12-22T00:00:00Z",
        )
        assertEquals(5, res.stages.size)
        val sarifDoc = JSONObject(res.sarifExport)
        assertEquals("2.1.0", sarifDoc.getString("version"))
        assertTrue(res.markdownExport.contains("Prioritized Remediation Queue"))
    }

    @Test
    fun passiveWirelessInventoryFlagsLegacyEncryption() {
        val lines = listOf(
            "BSS aa:bb:cc:dd:ee:01(on wlan0)",
            "\tSSID: SecureNet",
            "\tsignal: -50.00 dBm",
            "\tDS Parameter set: channel 36",
            "\tRSN: * Version: 1",
            "BSS aa:bb:cc:dd:ee:02(on wlan0)",
            "\tSSID: OpenLab",
            "\tsignal: -65.00 dBm",
            "\tDS Parameter set: channel 6",
        )
        val nets = Parsers.parseWirelessInventory(lines)
        assertEquals(2, nets.size)
        assertEquals(false, nets[0].legacyRisk)
        assertEquals(true, nets[1].legacyRisk)

        val wifiFindings = Parsers.parseWifiFindings(nets)
        assertEquals(1, wifiFindings.size)
        assertEquals("WIFI-OPEN-NETWORK", wifiFindings[0].ruleId)
    }

    @Test
    fun parsesDiscoveredDevicesHttpHeadersAndComputesSecurityScore() {
        val lanLines = listOf(
            "Host: 10.10.10.1 ()\tStatus: Up",
            "Host: 10.10.10.29 ()\tStatus: Up",
            "---ARP---",
            "10.10.10.1 dev wlan0 lladdr cc:2d:e0:5c:c3:93 REACHABLE",
        )
        val devices = Parsers.parseDiscoveredDevices(lanLines, gatewayIp = "10.10.10.1")
        assertEquals(2, devices.size)
        assertEquals("Wi-Fi Router (Gateway)", devices[0].label)
        assertEquals("cc:2d:e0:5c:c3:93", devices[0].mac)

        val headerFindings = Parsers.parseHttpSecurityHeaders(
            "10.10.10.1",
            listOf("HTTP/1.1 200 OK", "Content-Type: text/html"),
        )
        assertEquals(2, headerFindings.size)
        val score = AssessmentPipeline.computeSecurityScore(headerFindings)
        assertTrue(score in 80..95)
    }

    @Test
    fun rfEngineParsesBandsAndMonitorCapabilitiesCorrectly() {
        val devLines = listOf(
            "phy#0",
            "\tInterface wlan0",
            "\ttype managed",
            "\ttxpower 20.00 dBm",
        )
        val devs = com.ambry.nhcommander.domain.RfEngine.parseIwDev(devLines)
        assertEquals(1, devs.size)
        assertEquals("wlan0", devs[0].interfaceName)

        val listLines = listOf(
            "Wiphy phy0",
            "\tSupported interface modes:",
            "\t\t * managed",
            "\t\t * monitor",
            "\tSupported TX frame types:",
            "\t\t * monitor:",
            "\tBand 1:",
            "\t\t* 2412 MHz [1] (20.0 dBm)",
            "\tBand 2:",
            "\t\t* 5180 MHz [36] (20.0 dBm)",
        )
        val phys = com.ambry.nhcommander.domain.RfEngine.parseIwList(listLines)
        assertEquals(1, phys.size)
        val p = phys["phy0"]!!
        assertTrue(p.monitorSupported)
        assertEquals(listOf("2.4", "5"), p.bands)

        val adapters = com.ambry.nhcommander.domain.RfEngine.buildRfAdapters(
            devLines,
            listLines,
            listOf("country CZ: DFS-ETSI"),
            listOf("0: phy0: Wireless LAN\n\tSoft blocked: no\n\tHard blocked: no"),
            wlanDriver = "icnss",
            bluetoothSummary = "state: ON",
        )
        assertEquals(2, adapters.size)
        assertEquals("CZ", adapters[0].regulatoryDomain)
        assertTrue(adapters[0].monitorSupported)
    }

    @Test
    fun htmlReportEscapesHostileScriptTags() {
        val finding = com.ambry.nhcommander.model.Finding(
            fingerprint = "test-fp",
            ruleId = "TEST-XSS",
            title = "<script>alert(1)</script>",
            severity = Severity.HIGH,
            category = "Test",
            asset = "host:<script>",
            evidence = "evidence",
            whatItChecks = "Checks escaping",
            riskContext = "Risk",
            remediation = "Fix",
            safeRollback = "Undo",
            sourceTool = "test",
        )
        val html = AssessmentPipeline.exportHtml(
            generatedUtc = "2026-12-22T00:00:00Z",
            readiness = FixtureCommandExecutor.defaultDemoReadiness(),
            stages = emptyList(),
            metrics = com.ambry.nhcommander.model.PipelineMetrics(),
            findings = listOf(finding),
            scopeTag = "WARN_UNVERIFIED_SCOPE",
        )
        assertTrue(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"))
        assertTrue(!html.contains("<script>alert(1)</script>"))
        assertTrue(html.contains("WARN_UNVERIFIED_SCOPE"))
    }

    @Test
    fun parsesChannelCongestionAndRogueBssidDrift() {
        val nets = listOf(
            com.ambry.nhcommander.model.WirelessNetworkSummary("HomeNet", "cc:2d:e0:5c:c3:91", "8", "-30 dBm", "WPA2", false),
            com.ambry.nhcommander.model.WirelessNetworkSummary("OtherNet", "cc:2d:e0:5c:c3:92", "8", "-45 dBm", "WPA2", false),
            com.ambry.nhcommander.model.WirelessNetworkSummary("HomeNet", "cc:2d:e0:5c:c3:93", "8", "-27 dBm", "WPA2", false),
            com.ambry.nhcommander.model.WirelessNetworkSummary("FiveG", "cc:2d:e0:5c:c3:94", "36", "-60 dBm", "WPA3", false),
        )
        val congestion = Parsers.computeChannelCongestion(nets)
        assertEquals(3, congestion["8"])
        assertEquals(1, congestion["36"])

        val knownBaseline = mapOf("HomeNet" to setOf("cc:2d:e0:5c:c3:91"))
        val driftFindings = Parsers.detectBssidDrift(nets, knownBaseline)
        assertEquals(1, driftFindings.size)
        assertEquals("WIFI-BSSID-DRIFT", driftFindings[0].ruleId)
        assertTrue(driftFindings[0].evidence.contains("cc:2d:e0:5c:c3:93"))
    }

    @Test
    fun parsesWebPathExposureAndSecurityHeaders() {
        val pathLines = listOf(
            "HTTP/1.1 200 OK",
            "---PATHS---",
            "PATH_STATUS 200 /.env",
            "PATH_STATUS 200 /metrics",
            "PATH_STATUS 404 /swagger",
        )
        val pathFindings = Parsers.parseWebPathExposure("10.10.10.1", pathLines)
        assertEquals(2, pathFindings.size)
        assertTrue(pathFindings.any { it.title.contains("/.env") && it.severity == Severity.HIGH })
        assertTrue(pathFindings.any { it.title.contains("/metrics") && it.severity == Severity.MEDIUM })

        val corsLines = listOf(
            "HTTP/1.1 200 OK",
            "Access-Control-Allow-Origin: *",
            "Content-Type: application/json",
        )
        val corsFindings = Parsers.parseHttpSecurityHeaders("10.10.10.1", corsLines)
        assertTrue(corsFindings.any { it.ruleId == "WEB-CORS-WILDCARD" })
    }

    @Test
    fun privacyCapabilityBeforeRsnIsNotReportedAsWep() {
        val nets = Parsers.parseWirelessInventory(
            listOf(
                "BSS 00:11:22:33:44:55(on wlan0)",
                "\tcapability: ESS Privacy ShortSlotTime (0x0431)",
                "\tSSID: Secure",
                "\tRSN:\t * Version: 1",
                "\t\t * Pairwise ciphers: CCMP",
                "\t\t * Authentication suites: PSK",
                "BSS 00:11:22:33:44:66(on wlan0)",
                "\tcapability: ESS Privacy (0x0011)",
                "\tSSID: OldWep",
            )
        )
        assertEquals(listOf(false, true), nets.map { it.legacyRisk })
        assertEquals("WEP (Broken)", nets[1].securityPosture)
    }

    @Test
    fun webPathRedirectsAndCatchAllPagesAreNotExposures() {
        val redirects = listOf("PATH_STATUS 302 /.env", "PATH_STATUS 301 /metrics")
        assertTrue(Parsers.parseWebPathExposure("10.10.10.1", redirects).isEmpty())

        val catchAll = listOf("PATH_STATUS 200 ${Parsers.WEB_CANARY_PATH}", "PATH_STATUS 200 /.env")
        assertTrue(Parsers.parseWebPathExposure("10.10.10.1", catchAll).isEmpty())

        val normal = listOf("PATH_STATUS 404 ${Parsers.WEB_CANARY_PATH}", "PATH_STATUS 200 /.env")
        assertEquals(1, Parsers.parseWebPathExposure("10.10.10.1", normal).size)
    }

    @Test
    fun bleAuditNeverWaitsForAMissingBluetoothDaemon() {
        val cmd = com.ambry.nhcommander.domain.CommandSanitizer.buildBleAudit()
        assertTrue(cmd.contains("pgrep -x bluetoothd"))
        val calls = Regex("(timeout \\d+ )?bluetoothctl (devices|--timeout)").findAll(cmd).toList()
        assertEquals(3, calls.size)
        assertTrue(calls.all { it.groupValues[1].isNotEmpty() })
    }

    @Test
    fun bssColorLineDoesNotStartANewNetwork() {
        val nets = Parsers.parseWirelessInventory(
            listOf(
                "BSS 00:11:22:33:44:55(on wlan0)",
                "\tcapability: ESS Privacy (0x0511)",
                "\tBSS Color: 37",
                "\tRSN:\t * Version: 1",
                "\t\t * Pairwise ciphers: CCMP",
            )
        )
        assertEquals(listOf("00:11:22:33:44:55"), nets.map { it.bssid })
        assertEquals("WPA2 (CCMP Protected)", nets[0].securityPosture)
    }
}
