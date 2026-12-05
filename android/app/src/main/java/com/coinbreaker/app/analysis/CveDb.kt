package com.coinbreaker.app.analysis

/**
 * Bundled known-vulnerable library list (offline). This is NOT a live OSV
 * lookup — the UI states that plainly. Extend the list to add libraries.
 */
object CveDb {

    data class CveEntry(
        val library: String,
        val version: String,
        val cve: String,
        val severity: String,
        val summary: String
    )

    val entries = listOf(
        CveEntry(
            "OkHttp", "3.12.0", "CVE-2021-0341",
            "HIGH",
            "OkHttp before 3.12.1 / 4.9.1: certificate verification bypass via a crafted TLS handshake in some configurations."
        ),
        CveEntry(
            "OkHttp", "4.9.0", "CVE-2021-0341",
            "HIGH",
            "OkHttp before 4.9.1: certificate verification bypass via a crafted TLS handshake in some configurations."
        ),
        CveEntry(
            "Retrofit", "2.9.0", "CVE-2020-25649",
            "MEDIUM",
            "Jackson-databind (often bundled with Retrofit converters) deserialization issues in older versions."
        ),
        CveEntry(
            "Gson", "2.8.6", "CVE-2022-25647",
            "HIGH",
            "Gson before 2.9.0: deserialization of untrusted data can be abused."
        ),
        CveEntry(
            "Glide", "4.11.0", "CVE-2020-36518",
            "MEDIUM",
            "Glide before 4.12.0: improper input validation in image decoding paths."
        )
    )

    /** Match a library fingerprint string such as "okhttp/3.12.0". */
    fun lookup(fingerprint: String): CveEntry? {
        val lower = fingerprint.lowercase()
        return entries.firstOrNull { e ->
            lower.contains(e.library.lowercase()) && lower.contains(e.version)
        }
    }

    /** Library fingerprints we look for inside DEX strings. */
    val fingerprints = listOf(
        "okhttp/3.12.0", "okhttp/3.12.1", "okhttp/4.9.0", "okhttp/4.9.1",
        "okhttp/4.10.0", "okhttp/4.11.0", "okhttp/4.12.0",
        "retrofit/2.9.0", "gson/2.8.6", "glide/4.11.0"
    )
}
