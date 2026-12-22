package com.ambry.nhcommander.domain

import com.ambry.nhcommander.model.DeviceReadiness
import com.ambry.nhcommander.model.Finding
import com.ambry.nhcommander.model.PipelineMetrics
import com.ambry.nhcommander.model.PipelineResult
import com.ambry.nhcommander.model.PipelineStageState
import com.ambry.nhcommander.model.Severity
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

/**
 * Pure Kotlin 5-stage defensive pipeline:
 *   inventory -> posture_audit -> normalize -> deduplicate -> export (JSON / Markdown / SARIF 2.1.0).
 */
object AssessmentPipeline {

    fun fingerprint(ruleId: String, asset: String, port: Int? = null): String {
        val canonical = "${ruleId.trim().lowercase()}|${asset.trim().lowercase()}|${port ?: ""}"
        val bytes = MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray(Charsets.UTF_8))
        return bytes.take(8).joinToString("") { "%02x".format(it) }
    }

    fun evaluatePosture(readiness: DeviceReadiness): List<Finding> {
        val out = mutableListOf<Finding>()

        if (readiness.cryptoState in setOf("unsupported", "unencrypted")) {
            out += Finding(
                fingerprint = fingerprint("DEV-CRYPTO-UNENCRYPTED", "device:storage"),
                ruleId = "DEV-CRYPTO-UNENCRYPTED",
                title = "Userdata storage encryption is disabled",
                severity = Severity.HIGH,
                category = "Device Readiness",
                asset = "device:storage",
                evidence = "ro.crypto.state=${readiness.cryptoState}",
                whatItChecks = "Checks Android property ro.crypto.state for File-Based Encryption (FBE).",
                riskContext = "Without FBE, physical device access or recovery exposes chroot and assessment logs.",
                remediation = "Enforce strong lock-screen PIN, export logs off-device, or re-enable FBE for non-lab use.",
                safeRollback = "Restore vendor fstab backup and format /data in recovery to restore FBE.",
                sourceTool = "nh-posture",
                confidence = 0.98,
            )
        }

        if (readiness.selinuxMode.equals("permissive", ignoreCase = true)) {
            out += Finding(
                fingerprint = fingerprint("DEV-SELINUX-PERMISSIVE", "device:kernel"),
                ruleId = "DEV-SELINUX-PERMISSIVE",
                title = "SELinux is running in Permissive mode",
                severity = Severity.MEDIUM,
                category = "Device Readiness",
                asset = "device:kernel",
                evidence = "getenforce=${readiness.selinuxMode}",
                whatItChecks = "Checks whether SELinux mandatory access control is Enforcing.",
                riskContext = "Permissive mode logs policy violations instead of blocking unauthorized domain transitions.",
                remediation = "Set SELinux to Enforcing (`setenforce 1`) when kernel diagnostics are complete.",
                safeRollback = "Run `setenforce 1` to restore enforcing policy without reboot.",
                sourceTool = "nh-posture",
                confidence = 0.95,
            )
        }

        if (!readiness.chrootPresent) {
            out += Finding(
                fingerprint = fingerprint("DEV-CHROOT-MISSING", "device:chroot"),
                ruleId = "DEV-CHROOT-MISSING",
                title = "NetHunter chroot rootfs not detected",
                severity = Severity.INFO,
                category = "Device Readiness",
                asset = "device:chroot",
                evidence = "/data/local/nhsystem/kali-arm64/bin/bash missing or inaccessible",
                whatItChecks = "Verifies whether Kali chroot binaries are accessible on the device.",
                riskContext = "Chroot-assisted commands degrade gracefully to built-in APK parsers and checks.",
                remediation = "Install or mount the Kali chroot if on-device CLI diagnostics are needed.",
                safeRollback = "Read-only check; no changes made.",
                sourceTool = "nh-posture",
                confidence = 0.95,
            )
        }

        if (readiness.gptHealthy == false) {
            out += Finding(
                fingerprint = fingerprint("DEV-GPT-UNHEALTHY", "device:gpt"),
                ruleId = "DEV-GPT-UNHEALTHY",
                title = "GPT partition table health warning detected",
                severity = Severity.HIGH,
                category = "Storage Integrity",
                asset = "device:gpt",
                evidence = "GPT CRC32 mismatch or partition overlap flagged",
                whatItChecks = "Validates LUN0 GPT CRC32 headers and partition alignment.",
                riskContext = "Corrupt GPT metadata risks userdata or boot corruption.",
                remediation = "Run `python gpt/fix_gpt.py audit` and verify SHA-256 backup manifest before repair.",
                safeRollback = "Restore primary_orig.bin using gpt-rollback-manifest.json in recovery.",
                sourceTool = "nh-posture",
                confidence = 0.99,
            )
        }

        if (readiness.sshPasswordAuth.equals("yes", ignoreCase = true) ||
            readiness.sshPasswordAuth.equals("enabled", ignoreCase = true)
        ) {
            out += Finding(
                fingerprint = fingerprint("SVC-SSH-PASSWORDAUTH", "service:sshd", 22),
                ruleId = "SVC-SSH-PASSWORDAUTH",
                title = "SSH server permits password authentication",
                severity = Severity.MEDIUM,
                category = "Service Hardening",
                asset = "service:sshd",
                evidence = "PasswordAuthentication=${readiness.sshPasswordAuth}",
                whatItChecks = "Inspects /etc/ssh/sshd_config for PasswordAuthentication policy.",
                riskContext = "Password-based SSH invites brute-force attempts on shared lab Wi-Fi.",
                remediation = "Enforce `PasswordAuthentication no` and key-only auth in sshd_config.",
                safeRollback = "Restore sshd_config backup and run `service ssh reload`.",
                sourceTool = "nh-posture",
                confidence = 0.95,
                port = 22,
            )
        }

        for (binding in readiness.listeningPorts) {
            if (binding.contains("0.0.0.0:8777") || binding.contains("*:8777") || binding.contains("[::]:8777")) {
                out += Finding(
                    fingerprint = fingerprint("SVC-PANEL-WILDCARD", "localhost", 8777),
                    ruleId = "SVC-PANEL-WILDCARD",
                    title = "Companion panel bound to wildcard address",
                    severity = Severity.HIGH,
                    category = "Service Hardening",
                    asset = "localhost",
                    evidence = "Listener active on $binding",
                    whatItChecks = "Verifies nh-panel binds only to loopback (127.0.0.1).",
                    riskContext = "Wildcard binding exposes local workbench endpoints to adjacent hosts.",
                    remediation = "Restart nh-panel with NH_PANEL_HOST=127.0.0.1 or set NH_PANEL_TOKEN.",
                    safeRollback = "Restart nh-panel with default loopback bind.",
                    sourceTool = "nh-posture",
                    confidence = 0.97,
                    port = 8777,
                )
            }
        }

        if (out.isEmpty()) {
            out += Finding(
                fingerprint = fingerprint("DEV-POSTURE-BASELINE", "device:${readiness.kernel}"),
                ruleId = "DEV-POSTURE-BASELINE",
                title = "Baseline device posture checks passed",
                severity = Severity.INFO,
                category = "Device Readiness",
                asset = "device:${readiness.kernel}",
                evidence = "No posture drift detected.",
                whatItChecks = "Confirms baseline readiness across storage, SELinux, chroot, and services.",
                riskContext = "Informational baseline confirmation.",
                remediation = "Re-run after OS or chroot upgrades.",
                safeRollback = "Read-only check; no changes made.",
                sourceTool = "nh-posture",
                confidence = 1.0,
            )
        }
        return out
    }

    fun deduplicate(findings: List<Finding>): Pair<List<Finding>, PipelineMetrics> {
        val grouped = findings.groupBy { it.fingerprint }
        val merged = grouped.map { (fp, items) ->
            val primary = items.maxWith(compareBy<Finding> { it.severity.rank }.thenBy { it.confidence })
            val allSources = items.flatMap { it.sources }.distinct().sorted()
            val mergedEvidence = items.map { it.evidence }.distinct().joinToString(" | ")
            val boostedConf = (primary.confidence + 0.04 * (allSources.size - 1)).coerceAtMost(0.99)
            primary.copy(
                fingerprint = fp,
                evidence = mergedEvidence,
                sources = allSources,
                confidence = kotlin.math.round(boostedConf * 100.0) / 100.0,
                duplicateCount = items.size,
            )
        }.sortedWith(
            compareByDescending<Finding> { it.priorityScore() }
                .thenByDescending { it.severity.rank }
                .thenBy { it.asset }
                .thenBy { it.ruleId }
        )

        val metrics = PipelineMetrics(
            rawCount = findings.size,
            deduplicatedCount = merged.size,
            duplicatesMerged = (findings.size - merged.size).coerceAtLeast(0),
        )
        return merged to metrics
    }

    fun computeSecurityScore(findings: List<Finding>): Int {
        var penalty = 0
        for (f in findings) {
            penalty += when (f.severity) {
                Severity.CRITICAL -> 25
                Severity.HIGH -> 15
                Severity.MEDIUM -> 8
                Severity.LOW -> 3
                Severity.INFO -> 0
            }
        }
        return (100 - penalty).coerceIn(10, 100)
    }

    fun run(
        readiness: DeviceReadiness,
        importedRawText: String,
        generatedUtc: String,
        extraFindings: List<Finding> = emptyList(),
        startMillis: Long = System.currentTimeMillis(),
        endMillisProvider: () -> Long = { System.currentTimeMillis() },
    ): PipelineResult {
        val stages = mutableListOf<PipelineStageState>()
        stages += PipelineStageState(
            id = "inventory",
            title = "Inventory",
            status = "COMPLETED",
            inputCount = 0,
            outputCount = 1,
            notes = "kernel=${readiness.kernel} (${readiness.provenance.badge})",
        )

        val posture = evaluatePosture(readiness)
        stages += PipelineStageState(
            id = "posture_audit",
            title = "Posture Audit",
            status = "COMPLETED",
            inputCount = 1,
            outputCount = posture.size,
            notes = "Evaluated crypto, SELinux, chroot, GPT, SSH, and listener rules.",
        )

        val (formatLabel, imported) = Parsers.parseImportedAuto(importedRawText)
        val combined = posture + extraFindings + imported
        stages += PipelineStageState(
            id = "normalize",
            title = "Normalize",
            status = "COMPLETED",
            inputCount = combined.size,
            outputCount = combined.size,
            notes = "Normalized ${posture.size} posture + ${extraFindings.size} live + ${imported.size} imported ($formatLabel) findings.",
        )

        val (deduped, baseMetrics) = deduplicate(combined)
        stages += PipelineStageState(
            id = "deduplicate",
            title = "Deduplicate",
            status = "COMPLETED",
            inputCount = baseMetrics.rawCount,
            outputCount = baseMetrics.deduplicatedCount,
            notes = "Merged ${baseMetrics.duplicatesMerged} duplicate(s) via SHA-256 fingerprint.",
        )

        val elapsed = (endMillisProvider() - startMillis).coerceAtLeast(0L)
        val finalMetrics = baseMetrics.copy(elapsedMs = elapsed)
        stages += PipelineStageState(
            id = "export",
            title = "Export",
            status = "COMPLETED",
            inputCount = deduped.size,
            outputCount = deduped.size,
            notes = "Ranked remediation queue ready (JSON, Markdown, SARIF 2.1.0).",
        )

        val jsonOut = exportJson(generatedUtc, readiness, stages, finalMetrics, deduped)
        val mdOut = exportMarkdown(generatedUtc, readiness, stages, finalMetrics, deduped)
        val sarifOut = exportSarif(deduped)
        val htmlOut = exportHtml(generatedUtc, readiness, stages, finalMetrics, deduped)

        return PipelineResult(
            generatedUtc = generatedUtc,
            provenance = readiness.provenance,
            stages = stages,
            findings = deduped,
            metrics = finalMetrics,
            jsonExport = jsonOut,
            markdownExport = mdOut,
            sarifExport = sarifOut,
            htmlExport = htmlOut,
        )
    }

    fun exportHtml(
        generatedUtc: String,
        readiness: DeviceReadiness,
        stages: List<PipelineStageState>,
        metrics: PipelineMetrics,
        findings: List<Finding>,
        scopeTag: String = "WARN_UNVERIFIED_SCOPE",
    ): String {
        fun esc(s: String): String = s
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&#39;")

        val bannerColor = if (scopeTag == "VERIFIED_SCOPE_NOTE") "#166534" else "#92400e"
        val bannerBg = if (scopeTag == "VERIFIED_SCOPE_NOTE") "#dcfce7" else "#fef3c7"
        val bannerBorder = if (scopeTag == "VERIFIED_SCOPE_NOTE") "#22c55e" else "#f59e0b"

        val sb = StringBuilder()
        sb.appendLine("<!doctype html><html lang='en'><head><meta charset='utf-8'/><title>NH Commander Report</title>")
        sb.appendLine("<style>")
        sb.appendLine("body{font-family:-apple-system,sans-serif;margin:24px;color:#0f172a;background:#fff;}")
        sb.appendLine(".banner{padding:12px;border-radius:8px;margin-bottom:16px;font-weight:600;background:$bannerBg;color:$bannerColor;border:1px solid $bannerBorder;}")
        sb.appendLine(".card{border:1px solid #cbd5e1;border-radius:8px;padding:12px;margin-bottom:12px;}")
        sb.appendLine(".badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;}")
        sb.appendLine(".badge-crit,.badge-high{background:#fee2e2;color:#991b1b;} .badge-med{background:#fef3c7;color:#92400e;} .badge-low,.badge-info{background:#dcfce7;color:#166534;}")
        sb.appendLine("@media print{body{margin:10mm;}}")
        sb.appendLine("</style></head><body>")
        sb.appendLine("<h1>NH Commander Defensive Assessment Report</h1>")
        sb.appendLine("<div class='banner'>${esc(scopeTag)} · Device: ${esc(readiness.kernel)} (${esc(readiness.provenance.badge)}) · UTC: ${esc(generatedUtc)}</div>")
        sb.appendLine("<p><strong>Summary:</strong> ${metrics.rawCount} raw checks &rarr; ${metrics.deduplicatedCount} unique findings (${metrics.duplicatesMerged} duplicates merged in ${metrics.elapsedMs}ms).</p>")
        if (stages.isNotEmpty()) {
            sb.appendLine("<h2>Assessment Pipeline Stages</h2>")
            sb.appendLine("<table style='width:100%;border-collapse:collapse;margin-bottom:16px;font-size:12px;'>")
            sb.appendLine("<thead><tr style='background:#f1f5f9;text-align:left;'><th style='padding:6px;'>Stage</th><th style='padding:6px;'>Status</th><th style='padding:6px;'>Input</th><th style='padding:6px;'>Output</th><th style='padding:6px;'>Notes</th></tr></thead><tbody>")
            for (st in stages) {
                sb.appendLine("<tr style='border-bottom:1px solid #e2e8f0;'><td style='padding:6px;'><code>${esc(st.id)}</code></td><td style='padding:6px;'>${esc(st.status)}</td><td style='padding:6px;'>${st.inputCount}</td><td style='padding:6px;'>${st.outputCount}</td><td style='padding:6px;'>${esc(st.notes)}</td></tr>")
            }
            sb.appendLine("</tbody></table>")
        }
        sb.appendLine("<h2>Findings &amp; Plain-English Fixes</h2>")
        for ((idx, f) in findings.withIndex()) {
            val badgeClass = when (f.severity) {
                Severity.CRITICAL, Severity.HIGH -> "badge-crit"
                Severity.MEDIUM -> "badge-med"
                else -> "badge-low"
            }
            sb.appendLine("<article class='card'>")
            sb.appendLine("<div><span class='badge $badgeClass'>${esc(f.severity.label)} · CVSS ${f.cvssScore}</span> <strong>#${idx + 1} ${esc(f.title)}</strong></div>")
            sb.appendLine("<p><strong>Asset:</strong> <code>${esc(f.asset)}</code></p>")
            sb.appendLine("<p><strong>What it checks:</strong> ${esc(f.whatItChecks)}</p>")
            sb.appendLine("<p><strong>Risk context:</strong> ${esc(f.riskContext)}</p>")
            sb.appendLine("<p><strong>How to fix:</strong> <span style='color:#166534;font-weight:600;'>${esc(f.remediation)}</span></p>")
            sb.appendLine("<p><small>Safe rollback: ${esc(f.safeRollback)} | Evidence: <code>${esc(f.evidence)}</code></small></p>")
            sb.appendLine("</article>")
        }
        sb.appendLine("</body></html>")
        return sb.toString()
    }

    fun exportJson(
        generatedUtc: String,
        readiness: DeviceReadiness,
        stages: List<PipelineStageState>,
        metrics: PipelineMetrics,
        findings: List<Finding>,
    ): String {
        val root = JSONObject()
        root.put("generated_utc", generatedUtc)
        root.put("provenance", readiness.provenance.name)
        root.put(
            "inventory",
            JSONObject()
                .put("kernel", readiness.kernel)
                .put("crypto_state", readiness.cryptoState)
                .put("selinux_mode", readiness.selinuxMode)
                .put("wlan_ip", readiness.wlanIp)
                .put("chroot_present", readiness.chrootPresent)
        )
        root.put(
            "metrics",
            JSONObject()
                .put("raw_count", metrics.rawCount)
                .put("deduplicated_count", metrics.deduplicatedCount)
                .put("duplicates_merged", metrics.duplicatesMerged)
                .put("elapsed_ms", metrics.elapsedMs)
        )
        val stagesArr = JSONArray()
        for (s in stages) {
            stagesArr.put(
                JSONObject()
                    .put("stage", s.id)
                    .put("status", s.status)
                    .put("input_count", s.inputCount)
                    .put("output_count", s.outputCount)
                    .put("notes", s.notes)
            )
        }
        root.put("stages", stagesArr)
        val findingsArr = JSONArray()
        for (f in findings) {
            findingsArr.put(
                JSONObject()
                    .put("fingerprint", f.fingerprint)
                    .put("rule_id", f.ruleId)
                    .put("title", f.title)
                    .put("severity", f.severity.label)
                    .put("priority_score", f.priorityScore())
                    .put("category", f.category)
                    .put("asset", f.asset)
                    .put("evidence", f.evidence)
                    .put("what_it_checks", f.whatItChecks)
                    .put("risk_context", f.riskContext)
                    .put("remediation", f.remediation)
                    .put("safe_rollback", f.safeRollback)
                    .put("sources", JSONArray(f.sources))
                    .put("duplicate_count", f.duplicateCount)
            )
        }
        root.put("findings", findingsArr)
        return root.toString(2) + "\n"
    }

    fun exportMarkdown(
        generatedUtc: String,
        readiness: DeviceReadiness,
        stages: List<PipelineStageState>,
        metrics: PipelineMetrics,
        findings: List<Finding>,
    ): String {
        val sb = StringBuilder()
        sb.appendLine("# NH Commander Defensive Assessment Report")
        sb.appendLine()
        sb.appendLine("- **Generated (UTC):** $generatedUtc")
        sb.appendLine("- **Provenance:** `${readiness.provenance.badge}`")
        sb.appendLine("- **Kernel / Crypto:** `${readiness.kernel}` / `${readiness.cryptoState}`")
        sb.appendLine("- **Findings:** ${metrics.rawCount} raw -> ${metrics.deduplicatedCount} deduplicated (merged ${metrics.duplicatesMerged})")
        sb.appendLine()
        sb.appendLine("## Pipeline Stages")
        sb.appendLine("| Stage | Status | In | Out | Notes |")
        sb.appendLine("|---|---|---:|---:|---|")
        for (s in stages) {
            sb.appendLine("| `${s.id}` | ${s.status} | ${s.inputCount} | ${s.outputCount} | ${s.notes} |")
        }
        sb.appendLine()
        sb.appendLine("## Prioritized Remediation Queue")
        findings.forEachIndexed { idx, f ->
            sb.appendLine()
            sb.appendLine("### ${idx + 1}. [${f.severity.label}] ${f.title} (`${f.ruleId}`)")
            sb.appendLine("- **Asset:** `${f.asset}` | **Priority:** ${f.priorityScore()} | **Sources:** `${f.sources.joinToString(", ")}` (merged ${f.duplicateCount}x)")
            sb.appendLine("- **What it checks:** ${f.whatItChecks}")
            sb.appendLine("- **Evidence:** `${f.evidence}`")
            sb.appendLine("- **Risk context:** ${f.riskContext}")
            sb.appendLine("- **Remediation:** ${f.remediation}")
            sb.appendLine("- **Safe rollback:** ${f.safeRollback}")
        }
        return sb.toString()
    }

    fun exportSarif(findings: List<Finding>): String {
        val rulesSeen = linkedMapOf<String, JSONObject>()
        val results = JSONArray()

        for (f in findings) {
            val level = when (f.severity) {
                Severity.CRITICAL, Severity.HIGH -> "error"
                Severity.MEDIUM -> "warning"
                Severity.LOW, Severity.INFO -> "note"
            }
            if (!rulesSeen.containsKey(f.ruleId)) {
                rulesSeen[f.ruleId] = JSONObject()
                    .put("id", f.ruleId)
                    .put("name", f.title)
                    .put("shortDescription", JSONObject().put("text", f.title))
                    .put("fullDescription", JSONObject().put("text", f.whatItChecks))
                    .put("help", JSONObject().put("text", "${f.remediation} Rollback: ${f.safeRollback}"))
                    .put("defaultConfiguration", JSONObject().put("level", level))
            }
            results.put(
                JSONObject()
                    .put("ruleId", f.ruleId)
                    .put("level", level)
                    .put("message", JSONObject().put("text", "${f.title}: ${f.evidence}. Remediation: ${f.remediation}"))
                    .put("fingerprints", JSONObject().put("nhcommander/v1", f.fingerprint))
                    .put(
                        "locations",
                        JSONArray().put(
                            JSONObject().put(
                                "physicalLocation",
                                JSONObject().put("artifactLocation", JSONObject().put("uri", f.asset))
                            )
                        )
                    )
                    .put(
                        "properties",
                        JSONObject()
                            .put("severity", f.severity.label)
                            .put("priorityScore", f.priorityScore())
                            .put("sources", JSONArray(f.sources))
                            .put("duplicateCount", f.duplicateCount)
                    )
            )
        }

        val driver = JSONObject()
            .put("name", "NH Commander")
            .put("version", "2.0.0")
            .put("informationUri", "https://github.com/kubaam/poco-f1-nethunter")
            .put("rules", JSONArray(rulesSeen.values.toList()))

        val sarif = JSONObject()
            .put("\$schema", "https://json.schemastore.org/sarif-2.1.0.json")
            .put("version", "2.1.0")
            .put(
                "runs",
                JSONArray().put(
                    JSONObject()
                        .put("tool", JSONObject().put("driver", driver))
                        .put("results", results)
                )
            )
        return sarif.toString(2) + "\n"
    }
}
