package com.coinbreaker.app.remediation

/**
 * Remediation snippets by finding type. Findings already carry their own
 * vulnerable/fixed code; this is the fallback library the UI uses when a
 * finding has none.
 */
object Remediation {

    data class Snippet(val vulnerable: String, val fixed: String)

    private val snippets = mapOf(
        "HARDCODED_SECRET" to Snippet(
            "val apiKey = \"AIza…\" // hardcoded in the app",
            "val apiKey = BuildConfig.API_KEY // injected at build time from CI secrets"
        ),
        "DEBUGGABLE" to Snippet(
            "android:debuggable=\"true\"",
            "android:debuggable=\"false\""
        ),
        "ALLOW_BACKUP" to Snippet(
            "android:allowBackup=\"true\"",
            "android:allowBackup=\"false\""
        ),
        "CLEARTEXT" to Snippet(
            "android:usesCleartextTraffic=\"true\"",
            "android:usesCleartextTraffic=\"false\""
        ),
        "EXPORTED_COMPONENT" to Snippet(
            "<activity android:exported=\"true\" … />",
            "<activity android:exported=\"false\" … />"
        ),
        "WEAK_CRYPTO_ECB" to Snippet(
            "Cipher.getInstance(\"AES/ECB/PKCS5Padding\")",
            "Cipher.getInstance(\"AES/GCM/NoPadding\")"
        ),
        "WEBVIEW_JS" to Snippet(
            "webView.settings.javaScriptEnabled = true",
            "webView.settings.javaScriptEnabled = false"
        ),
        "WEBVIEW_BRIDGE" to Snippet(
            "webView.addJavascriptInterface(Bridge(), \"bridge\")",
            "// remove the bridge; use postMessage with origin checks"
        ),
        "WORLD_READABLE" to Snippet(
            "openFileOutput(name, MODE_WORLD_READABLE)",
            "openFileOutput(name, MODE_PRIVATE)"
        ),
        "HTTP_ENDPOINT" to Snippet(
            "\"http://api.example.com/data\"",
            "\"https://api.example.com/data\""
        ),
        "MISSING_HEADER" to Snippet(
            "// no security headers sent",
            "Strict-Transport-Security: max-age=31536000; includeSubDomains"
        ),
        "CORS_REFLECTION" to Snippet(
            "Access-Control-Allow-Origin: <reflected Origin>",
            "Access-Control-Allow-Origin: https://app.example.com"
        ),
        "SQL_ERROR_LEAK" to Snippet(
            "\"SELECT * FROM users WHERE id = '\" + id + \"'\"",
            "\"SELECT * FROM users WHERE id = ?\" // bound parameter"
        ),
        "REFLECTED_INPUT" to Snippet(
            "out.println(\"<p>\" + input + \"</p>\")",
            "out.println(\"<p>\" + htmlEncode(input) + \"</p>\")"
        ),
        "NO_RATE_LIMIT" to Snippet(
            "// no rate limiting configured",
            "RateLimiter.permitsPerMinute(100)"
        )
    )

    fun forType(type: String): Snippet? = snippets[type]
}
