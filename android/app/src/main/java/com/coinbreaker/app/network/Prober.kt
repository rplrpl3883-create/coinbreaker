package com.coinbreaker.app.network

import com.coinbreaker.app.model.Finding
import com.coinbreaker.app.model.Severity
import com.coinbreaker.app.model.Verification
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import java.util.concurrent.TimeUnit

/**
 * Engine B — real, non-destructive live probing over HTTP(S).
 * Only GET requests are used (plus a single TRACE method check); nothing is
 * written, deleted or modified on the target. Callers must confirm the
 * target is inside an authorized scope before calling.
 */
class Prober(
    private val client: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(8, TimeUnit.SECONDS)
        .readTimeout(8, TimeUnit.SECONDS)
        .followRedirects(false)
        .build()
) {

    /** Host of a URL, or null if the URL is invalid. */
    fun hostOf(url: String): String? = url.toHttpUrlOrNull()?.host

    /** True when [host] is covered by one of the authorized [scopes]. */
    fun isInScope(host: String, scopes: Set<String>): Boolean {
        val h = host.lowercase()
        return scopes.any { s ->
            val scope = s.lowercase().trim().removePrefix("https://").removePrefix("http://")
                .substringBefore("/").substringBefore(":")
            scope.isNotEmpty() && (h == scope || h.endsWith(".$scope"))
        }
    }

    /** Base security probe suite against [url]. Runs on IO. */
    suspend fun probeBase(url: String): List<Finding> = withContext(Dispatchers.IO) {
        val findings = mutableListOf<Finding>()
        var n = 0
        fun id() = "P-${++n}"

        val isHttps = url.startsWith("https://", ignoreCase = true)
        if (!isHttps) {
            findings.add(
                f(
                    id(), "INSECURE_TRANSPORT", "Insecure transport (plain HTTP)",
                    "نقل غير آمن (HTTP عادي)", Severity.HIGH, 7.4, "API3", url,
                    "Target URL uses http://, not https://",
                    "Traffic to this endpoint is readable and modifiable on the network.",
                    "نقل البيانات عبر HTTP غير مشفّر.",
                    "Open the target URL in a browser and confirm it redirects to HTTPS.",
                    "Credentials and tokens sent to this endpoint are exposed.",
                    "Serve the endpoint over HTTPS and redirect HTTP to HTTPS.",
                    Verification.CONFIRMED,
                    "http://api.example.com/",
                    "https://api.example.com/"
                )
            )
        }

        val request = Request.Builder().url(url).get().build()
        val response = try {
            client.newCall(request).execute()
        } catch (e: Exception) {
            findings.add(
                f(
                    id(), "PROBE_FAILED", "Probe failed: target unreachable",
                    "تعذّر الوصول للهدف", Severity.INFO, 0.0, "—", url,
                    "Network error: ${e.javaClass.simpleName}: ${e.message}",
                    "The target did not answer the probe. Check the URL and network.",
                    "الهدف لم يرد على الفحص.",
                    "Retry the probe with a reachable URL.",
                    "No assessment possible while the target is unreachable.",
                    "Fix the target address or network access, then re-run.",
                    Verification.THEORETICAL
                )
            )
            return@withContext findings
        }

        response.use { resp ->
            val body = try { resp.body?.string() ?: "" } catch (e: Exception) { "" }

            fun missingHeader(name: String, title: String, titleAr: String, sev: Severity, cvss: Double, owasp: String, expl: String, explAr: String, impact: String, fix: String) {
                if (resp.header(name) == null) {
                    findings.add(
                        f(
                            id(), "MISSING_HEADER", title, titleAr, sev, cvss, owasp, url,
                            "Response header \"$name\" is absent (HTTP ${resp.code})",
                            expl, explAr,
                            "Send a GET request and inspect the response headers.",
                            impact, fix, Verification.CONFIRMED,
                            "HTTP/1.1 200 OK\n(no $name header)",
                            "HTTP/1.1 200 OK\n$name: <value>"
                        )
                    )
                }
            }
            missingHeader(
                "Strict-Transport-Security", "Missing Strict-Transport-Security",
                "غياب Strict-Transport-Security", Severity.MEDIUM, 5.3, "API3",
                "No HSTS header: browsers may be downgraded to HTTP.",
                "لا يوجد ترويسة HSTS.",
                "Downgrade attacks to plain HTTP.",
                "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"
            )
            missingHeader(
                "Content-Security-Policy", "Missing Content-Security-Policy",
                "غياب Content-Security-Policy", Severity.LOW, 3.0, "API3",
                "No CSP header: the site does not restrict where scripts may load from.",
                "لا يوجد ترويسة CSP.",
                "Easier XSS exploitation.",
                "Add a restrictive Content-Security-Policy header."
            )
            missingHeader(
                "X-Frame-Options", "Missing X-Frame-Options",
                "غياب X-Frame-Options", Severity.LOW, 3.0, "API3",
                "No X-Frame-Options header: the page can be framed by other sites.",
                "لا يوجد ترويسة X-Frame-Options.",
                "Clickjacking risk.",
                "Add: X-Frame-Options: DENY (or SAMEORIGIN)."
            )
            missingHeader(
                "X-Content-Type-Options", "Missing X-Content-Type-Options",
                "غياب X-Content-Type-Options", Severity.LOW, 3.0, "API3",
                "No X-Content-Type-Options header: browsers may MIME-sniff responses.",
                "لا يوجد ترويسة X-Content-Type-Options.",
                "MIME-sniffing attacks.",
                "Add: X-Content-Type-Options: nosniff"
            )

            // Cookies
            for (cookie in resp.headers("Set-Cookie")) {
                val lower = cookie.lowercase()
                val name = cookie.substringBefore(";").substringBefore("=")
                if (isHttps && !lower.contains("secure")) {
                    findings.add(
                        f(
                            id(), "COOKIE_NO_SECURE", "Cookie without Secure flag: $name",
                            "كوكي بدون علامة Secure: $name", Severity.MEDIUM, 5.3, "API3", url,
                            "Set-Cookie \"$name\" has no Secure attribute (evidence: attribute list only)",
                            "The cookie may be sent over plain HTTP.",
                            "الكوكي قد يُرسل عبر HTTP غير مشفّر.",
                            "Inspect Set-Cookie headers.",
                            "Session cookie theft over HTTP.",
                            "Set the Secure attribute on all cookies.",
                            Verification.CONFIRMED,
                            "Set-Cookie: $name=…; Path=/",
                            "Set-Cookie: $name=…; Path=/; Secure; HttpOnly; SameSite=Lax"
                        )
                    )
                }
                if (!lower.contains("httponly")) {
                    findings.add(
                        f(
                            id(), "COOKIE_NO_HTTPONLY", "Cookie without HttpOnly flag: $name",
                            "كوكي بدون علامة HttpOnly: $name", Severity.LOW, 3.0, "API3", url,
                            "Set-Cookie \"$name\" has no HttpOnly attribute",
                            "JavaScript can read this cookie, widening XSS impact.",
                            "جافاسكريبت يمكنها قراءة الكوكي.",
                            "Inspect Set-Cookie headers.",
                            "Session theft via XSS.",
                            "Set the HttpOnly attribute on session cookies.",
                            Verification.CONFIRMED
                        )
                    )
                }
                if (!lower.contains("samesite")) {
                    findings.add(
                        f(
                            id(), "COOKIE_NO_SAMESITE", "Cookie without SameSite flag: $name",
                            "كوكي بدون علامة SameSite: $name", Severity.LOW, 3.0, "API3", url,
                            "Set-Cookie \"$name\" has no SameSite attribute",
                            "The cookie is sent on cross-site requests by default.",
                            "الكوكي يُرسل في الطلبات عبر المواقع.",
                            "Inspect Set-Cookie headers.",
                            "CSRF risk.",
                            "Set SameSite=Lax (or Strict) on cookies.",
                            Verification.CONFIRMED
                        )
                    )
                }
            }

            // CORS reflection
            val corsReq = Request.Builder().url(url).header("Origin", "https://evil.coinbreaker.test").get().build()
            try {
                client.newCall(corsReq).execute().use { corsResp ->
                    val acao = corsResp.header("Access-Control-Allow-Origin")
                    if (acao == "https://evil.coinbreaker.test" || acao == "*") {
                        findings.add(
                            f(
                                id(), "CORS_REFLECTION", "CORS origin reflection",
                                "انعكاس مصدر CORS", Severity.HIGH, 7.5, "API3", url,
                                "Access-Control-Allow-Origin echoed the attacker origin: \"$acao\"",
                                "The API trusts arbitrary origins, so a malicious site can read its responses.",
                                "الـ API يثق بمصادر عشوائية.",
                                "Send a request with Origin https://evil.coinbreaker.test and read the header.",
                                "Cross-origin data theft from authenticated users.",
                                "Allow-list only trusted origins; never reflect Origin.",
                                Verification.CONFIRMED,
                                "Access-Control-Allow-Origin: https://evil.coinbreaker.test",
                                "Access-Control-Allow-Origin: https://app.example.com"
                            )
                        )
                    }
                }
            } catch (e: Exception) { /* CORS probe is best-effort */ }

            // TRACE method
            val traceReq = Request.Builder().url(url).method("TRACE", null).build()
            try {
                client.newCall(traceReq).execute().use { traceResp ->
                    if (traceResp.code < 400) {
                        findings.add(
                            f(
                                id(), "TRACE_ENABLED", "HTTP TRACE method enabled",
                                "طريقة HTTP TRACE مفعّلة", Severity.MEDIUM, 5.3, "API3", url,
                                "TRACE request returned HTTP ${traceResp.code}",
                                "TRACE echoes request headers and can assist cross-site tracing.",
                                "طريقة TRACE تعيد ترويسات الطلب.",
                                "Send an HTTP TRACE request to the target.",
                                "Assists header-theft attacks.",
                                "Disable the TRACE method on the server.",
                                Verification.CONFIRMED,
                                "TRACE / HTTP/1.1 → 200 OK",
                                "TRACE / HTTP/1.1 → 405 Method Not Allowed"
                            )
                        )
                    }
                }
            } catch (e: Exception) { /* best-effort */ }

            // Rate-limit burst: 10 rapid GETs
            var blocked = 0
            var ok = 0
            repeat(10) {
                try {
                    client.newCall(Request.Builder().url(url).get().build()).execute().use { r ->
                        if (r.code == 429) blocked++ else if (r.code in 200..399) ok++
                    }
                } catch (e: Exception) { /* count as neither */ }
            }
            if (blocked == 0 && ok >= 5) {
                findings.add(
                    f(
                        id(), "NO_RATE_LIMIT", "No rate limiting observed (10-request burst)",
                        "لا يوجد حد للمعدل (10 طلبات متتالية)", Severity.LOW, 3.0, "API3", url,
                        "10 rapid GET requests: $ok succeeded, 0 returned 429",
                        "No throttling was observed on a small burst; the endpoint may allow abusive volumes.",
                        "لم يُلاحظ أي تقييد للمعدل.",
                        "Send 10 rapid GET requests and count 429 responses.",
                        "Brute-force and scraping are not slowed down.",
                        "Add per-IP rate limiting (e.g. 100 requests/minute) and return 429 when exceeded.",
                        Verification.THEORETICAL,
                        "// no rate limiting configured",
                        "RateLimiter.permitsPerMinute(100)"
                    )
                )
            }
        }
        findings
    }

    /** Per-endpoint probe with a named parameter: SQL-error + reflection. */
    suspend fun probeEndpoint(baseUrl: String, param: String): List<Finding> = withContext(Dispatchers.IO) {
        val findings = mutableListOf<Finding>()
        var n = 100
        fun id() = "P-${++n}"
        val base = baseUrl.toHttpUrlOrNull()
        if (base == null) {
            findings.add(
                f(
                    id(), "PROBE_FAILED", "Invalid endpoint URL", "رابط غير صالح",
                    Severity.INFO, 0.0, "—", baseUrl,
                    "Could not parse the endpoint URL.",
                    "The endpoint URL is not valid.", "الرابط غير صالح.",
                    "Enter a valid http(s) URL.",
                    "No probe possible.", "Fix the URL and retry.",
                    Verification.THEORETICAL
                )
            )
            return@withContext findings
        }
        // SQL-error probe
        val sqlPayload = "' OR '1'='1"
        val sqlUrl = base.newBuilder().addQueryParameter(param, sqlPayload).build()
        try {
            client.newCall(Request.Builder().url(sqlUrl).get().build()).execute().use { resp ->
                val body = try { resp.body?.string() ?: "" } catch (e: Exception) { "" }
                val lower = body.lowercase()
                val markers = listOf("sql syntax", "mysql", "ora-", "sqlite", "postgresql", "unterminated", "odbc", "jdbc")
                val hit = markers.firstOrNull { lower.contains(it) }
                if (hit != null) {
                    findings.add(
                        f(
                            id(), "SQL_ERROR_LEAK", "SQL error message leaked",
                            "تسريب رسالة خطأ SQL", Severity.HIGH, 7.5, "API3", baseUrl,
                            "Response to SQL probe contains database error marker \"$hit\" (HTTP ${resp.code})",
                            "The endpoint leaks database error text, confirming user input reaches a SQL query unsanitized.",
                            "الهدف يسرّب رسائل خطأ قاعدة البيانات.",
                            "Request $baseUrl?$param=' OR '1'='1 and read the response.",
                            "Confirms an injection point; full SQL injection may be possible.",
                            "Use parameterized queries everywhere and return generic error pages.",
                            Verification.CONFIRMED,
                            "query = \"SELECT * FROM users WHERE id = '\" + id + \"'\"",
                            "query = \"SELECT * FROM users WHERE id = ?\" // bound parameter"
                        )
                    )
                }
            }
        } catch (e: Exception) { /* best-effort */ }
        // Reflection probe
        val marker = "CoinbreakerProbeX9z7"
        val reflUrl = base.newBuilder().addQueryParameter(param, marker).build()
        try {
            client.newCall(Request.Builder().url(reflUrl).get().build()).execute().use { resp ->
                val body = try { resp.body?.string() ?: "" } catch (e: Exception) { "" }
                if (body.contains(marker)) {
                    findings.add(
                        f(
                            id(), "REFLECTED_INPUT", "User input reflected in response",
                            "إدخال المستخدم ينعكس في الرد", Severity.MEDIUM, 6.1, "API3", baseUrl,
                            "Probe marker \"$marker\" was reflected verbatim in the response body",
                            "Input is echoed without encoding — a candidate reflected-XSS sink. Exploitation depends on context (HTML/JS).",
                            "الإدخال ينعكس بدون ترميز — مرشح XSS.",
                            "Request $baseUrl?$param=$marker and search the response.",
                            "Reflected XSS if the value lands in an HTML/JS context.",
                            "Encode all reflected output for its context and add Content-Security-Policy.",
                            Verification.CONFIRMED,
                            "out.println(\"<p>\" + input + \"</p>\")",
                            "out.println(\"<p>\" + htmlEncode(input) + \"</p>\")"
                        )
                    )
                }
            }
        } catch (e: Exception) { /* best-effort */ }
        findings
    }

    @Suppress("LongParameterList")
    private fun f(
        id: String, type: String, title: String, titleAr: String,
        severity: Severity, cvss: Double, owasp: String, target: String,
        evidence: String, explanation: String, explanationAr: String,
        repro: String, impact: String, remediation: String,
        status: Verification, vulnCode: String = "", fixedCode: String = ""
    ) = Finding(
        id, type, title, titleAr, severity, cvss, owasp, target, evidence,
        explanation, explanationAr, repro, impact, remediation, status, vulnCode, fixedCode
    )
}
