package com.coinbreaker.app.redteam

import com.coinbreaker.app.model.Finding
import com.coinbreaker.app.model.RedTeamReport
import com.coinbreaker.app.model.Severity
import com.coinbreaker.app.model.TestCase

/**
 * AI Red Team agent (on-device, rules-based). It works ONLY over real
 * findings produced by Engine A / Engine B — it never invents
 * vulnerabilities. It maps the attack surface, lists entry points and
 * generates a concrete test-case list, and tracks retests.
 */
object RedTeamAgent {

    fun analyze(findings: List<Finding>): RedTeamReport {
        if (findings.isEmpty()) {
            return RedTeamReport(
                summary = "No findings to analyze. Run an APK analysis or a live probe first — the Red Team agent only works over real findings.",
                entryPoints = emptyList(),
                testCases = emptyList()
            )
        }
        val critical = findings.count { it.severity == Severity.CRITICAL }
        val high = findings.count { it.severity == Severity.HIGH }
        val summary = buildString {
            append("Attack surface mapped from ${findings.size} real findings")
            append(" ($critical critical, $high high). ")
            val confirmed = findings.count { it.status.name == "CONFIRMED" }
            append("$confirmed confirmed, ${findings.size - confirmed} theoretical. ")
            append("Highest-risk areas: ")
            append(
                findings.groupBy { it.owasp }.entries
                    .sortedByDescending { it.value.size }
                    .take(3).joinToString(", ") { "${it.key} (${it.value.size})" }
            )
            append(".")
        }

        val entryPoints = linkedSetOf<String>()
        for (f in findings) {
            when (f.type) {
                "EXPORTED_COMPONENT" -> entryPoints.add("Exported component: ${f.target} — ${f.evidence}")
                "HARDCODED_SECRET" -> entryPoints.add("Embedded credential in ${f.target}")
                "HTTP_ENDPOINT", "INSECURE_TRANSPORT", "CLEARTEXT" -> entryPoints.add("Cleartext channel: ${f.target}")
                "WEBVIEW_BRIDGE", "WEBVIEW_JS" -> entryPoints.add("WebView surface in ${f.target}")
                "CORS_REFLECTION" -> entryPoints.add("Cross-origin API surface: ${f.target}")
                "VULN_LIBRARY" -> entryPoints.add("Known-vulnerable library in ${f.target}")
                "DEBUGGABLE" -> entryPoints.add("Debuggable runtime (ADB access)")
                "SQL_ERROR_LEAK", "REFLECTED_INPUT" -> entryPoints.add("Injectable parameter on ${f.target}")
                else -> entryPoints.add("${f.type} on ${f.target}")
            }
        }

        val testCases = mutableListOf<TestCase>()
        var i = 0
        for (f in findings) {
            i++
            val (title, steps) = when (f.type) {
                "HARDCODED_SECRET" -> "Verify the exposed credential is revoked" to
                    "1. Note the pattern and location from the evidence.\n2. Check with the credential owner whether it is still active.\n3. Rotate it and re-run the APK scan to confirm it is gone."
                "EXPORTED_COMPONENT" -> "Attempt to invoke the exported component" to
                    "1. Build an explicit intent for the component.\n2. Launch it from a second app (adb shell am start).\n3. Record whether it opens and what data it accepts."
                "CLEARTEXT", "INSECURE_TRANSPORT", "HTTP_ENDPOINT" -> "Intercept traffic on the same network" to
                    "1. Route the app through a controlled proxy.\n2. Confirm whether credentials or tokens travel in cleartext.\n3. Re-test after forcing HTTPS."
                "DEBUGGABLE" -> "Attach a debugger / read app data via ADB" to
                    "1. Connect the device with adb.\n2. Run adb backup / run-as and confirm data access.\n3. Re-test after debuggable=false."
                "SQL_ERROR_LEAK" -> "Confirm SQL injection with a time-based probe" to
                    "1. Send a benign request and record the baseline time.\n2. Send a SLEEP-based payload.\n3. A consistent delay confirms injection."
                "REFLECTED_INPUT" -> "Confirm reflected XSS in context" to
                    "1. Send a harmless HTML marker in the parameter.\n2. Check whether it is reflected inside an HTML/JS context.\n3. Confirm with a CSP-safe alert-free payload."
                "VULN_LIBRARY" -> "Confirm the library version in the built app" to
                    "1. Check the dependency list for the flagged version.\n2. Upgrade to the fixed version.\n3. Re-scan to confirm the finding is gone."
                else -> "Re-verify: ${f.title}" to "1. Reproduce using the steps in the finding.\n2. Apply the recommended fix.\n3. Re-run the scan and confirm the finding is gone."
            }
            testCases.add(TestCase("TC-$i", title, steps, f.id))
        }

        return RedTeamReport(summary, entryPoints.toList(), testCases)
    }
}
