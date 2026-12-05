package com.coinbreaker.app.report

import com.coinbreaker.app.model.Finding
import com.coinbreaker.app.model.RedTeamReport
import com.coinbreaker.app.model.ScanResult
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Builds a full standalone HTML security report. No secret values are ever
 *  included — findings already carry redacted evidence only. */
object ReportBuilder {

    private fun esc(s: String): String = s
        .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        .replace("\"", "&quot;")

    fun buildHtml(
        scan: ScanResult?,
        redTeam: RedTeamReport?,
        auditLines: List<String>
    ): String {
        val date = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date())
        val findings: List<Finding> = scan?.findings ?: emptyList()
        val sb = StringBuilder()
        sb.append(
            """
            <!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
            <title>COINBREAKER Security Report</title>
            <style>
            body{background:#0a0e14;color:#e6edf3;font-family:Arial,sans-serif;margin:0;padding:24px}
            h1{color:#00e5a0}h2{color:#00d1ff;border-bottom:1px solid #223;margin-top:32px;padding-bottom:6px}
            .card{background:#11161f;border:1px solid #223;border-radius:10px;padding:16px;margin:12px 0}
            .sev{display:inline-block;padding:2px 10px;border-radius:20px;font-weight:bold;font-size:13px}
            .CRITICAL{background:#ff5252;color:#fff}.HIGH{background:#ff9800;color:#000}
            .MEDIUM{background:#ffb020;color:#000}.LOW{background:#4fc3f7;color:#000}.INFO{background:#78909c;color:#fff}
            table{width:100%;border-collapse:collapse}td,th{border:1px solid #223;padding:8px;text-align:left;vertical-align:top}
            code{background:#1a2230;padding:2px 6px;border-radius:4px}pre{background:#1a2230;padding:12px;border-radius:8px;overflow-x:auto;white-space:pre-wrap}
            .muted{color:#8b949e}
            </style></head><body>
            <h1>🛡 COINBREAKER — Security Assessment Report</h1>
            <p class="muted">Generated: $date &nbsp;|&nbsp; Authorized testing only — findings cover targets the owner attested.</p>
            <h2>Executive Summary</h2>
            <div class="card">
            """.trimIndent()
        )
        if (scan == null) {
            sb.append("<p>No scan has been run yet.</p></div>")
        } else {
            sb.append("<p>Target: <b>${esc(scan.targetLabel)}</b>")
            scan.packageName?.let { sb.append(" &nbsp;|&nbsp; Package: <code>${esc(it)}</code>") }
            scan.versionName?.let { sb.append(" &nbsp;|&nbsp; Version: <code>${esc(it)}</code>") }
            sb.append("</p>")
            sb.append("<p>Security score: <b>${scan.score}/100</b> &nbsp;|&nbsp; Total findings: <b>${findings.size}</b>")
            sb.append(" &nbsp;|&nbsp; Critical: <b>${scan.critical}</b> High: <b>${scan.high}</b> Medium: <b>${scan.medium}</b> Low: <b>${scan.low}</b>")
            sb.append(" &nbsp;|&nbsp; Confirmed: <b>${scan.confirmed}</b></p></div>")
        }
        sb.append("<h2>Methodology</h2><div class=\"card\"><p>Engine A: on-device APK static analysis — binary AndroidManifest parsing, DEX/resource string scanning for secrets, weak crypto, WebView and storage checks, and a bundled offline CVE list. Engine B: non-destructive live probing (GET only plus a TRACE method check) of scope-confirmed targets. Every finding carries evidence; theoretical weaknesses are labelled as such and are not presented as confirmed exploits.</p></div>")
        if (redTeam != null) {
            sb.append("<h2>Attack Surface (AI Red Team)</h2><div class=\"card\"><p>${esc(redTeam.summary)}</p><ul>")
            for (ep in redTeam.entryPoints) sb.append("<li>${esc(ep)}</li>")
            sb.append("</ul></div>")
        }
        sb.append("<h2>Confirmed &amp; Theoretical Vulnerabilities</h2>")
        if (findings.isEmpty()) {
            sb.append("<p>No findings.</p>")
        } else {
            for (f in findings) {
                sb.append("<div class=\"card\">")
                sb.append("<span class=\"sev ${f.severity}\">${f.severity}</span> <b>${esc(f.title)}</b>")
                sb.append(" &nbsp; CVSS ${f.cvss} &nbsp; ${esc(f.owasp)} &nbsp; <span class=\"muted\">${f.status}</span>")
                sb.append("<p><b>Target:</b> <code>${esc(f.target)}</code></p>")
                sb.append("<p><b>Evidence:</b> ${esc(f.evidence)}</p>")
                sb.append("<p><b>Explanation:</b> ${esc(f.explanation)}</p>")
                sb.append("<p><b>Reproduction:</b> ${esc(f.repro)}</p>")
                sb.append("<p><b>Impact:</b> ${esc(f.impact)}</p>")
                sb.append("<p><b>Remediation:</b> ${esc(f.remediation)}</p>")
                if (f.vulnCode.isNotEmpty()) sb.append("<p><b>Vulnerable:</b></p><pre>${esc(f.vulnCode)}</pre>")
                if (f.fixedCode.isNotEmpty()) sb.append("<p><b>Fixed:</b></p><pre>${esc(f.fixedCode)}</pre>")
                sb.append("</div>")
            }
        }
        sb.append("<h2>Audit Log</h2><div class=\"card\"><ul>")
        if (auditLines.isEmpty()) sb.append("<li>No audit events.</li>")
        for (line in auditLines) sb.append("<li>${esc(line)}</li>")
        sb.append("</ul></div>")
        sb.append("<h2>Final Assessment</h2><div class=\"card\"><p>")
        if (scan == null) {
            sb.append("No assessment — no scan has been run.")
        } else if (scan.critical > 0) {
            sb.append("Critical risk: ${scan.critical} critical finding(s) must be fixed before release.")
        } else if (scan.high > 0) {
            sb.append("High risk: fix the ${scan.high} high finding(s), then retest.")
        } else {
            sb.append("No critical or high findings. Address the remaining items and retest after fixes.")
        }
        sb.append("</p><p class=\"muted\">COINBREAKER 1.0.0 — authorized testing only.</p></div></body></html>")
        return sb.toString()
    }
}
