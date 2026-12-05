package com.coinbreaker.app.analysis

/**
 * Secret-pattern scanner. It NEVER returns a matched secret value — only
 * the pattern name, the byte offset in the scanned text and the match
 * length, so the UI can show evidence without ever leaking the secret.
 */
object SecretScanner {

    data class SecretHit(
        val patternName: String,
        val offset: Int,
        val length: Int
    )

    private data class Pattern(val name: String, val regex: Regex)

    private val patterns = listOf(
        Pattern("GOOGLE_API_KEY", Regex("AIza[0-9A-Za-z\\-_]{35}")),
        Pattern("AWS_ACCESS_KEY", Regex("(A3T|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[0-9A-Z]{16}")),
        Pattern(
            "AWS_SECRET_KEY",
            Regex("(?i)(aws_secret_access_key|secret_key)\\s*[\"'=:\\s]{0,5}[0-9a-zA-Z/+]{40}")
        ),
        Pattern(
            "GENERIC_TOKEN",
            Regex("(?i)(api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd)\\s*[\"'=:\\s]{0,5}(\"[^\"]{8,}\"|'[^']{8,}'|[A-Za-z0-9_\\-./+=]{16,})")
        ),
        Pattern("PRIVATE_KEY", Regex("-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
        Pattern("JWT_TOKEN", Regex("eyJ[A-Za-z0-9_\\-]+\\.eyJ[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+"))
    )

    /** Scan [text] and return hits (pattern name + offset + length only). */
    fun scanText(text: String): List<SecretHit> {
        val hits = mutableListOf<SecretHit>()
        for (p in patterns) {
            for (m in p.regex.findAll(text)) {
                hits.add(SecretHit(p.name, m.range.first, m.value.length))
            }
        }
        return hits.sortedBy { it.offset }
    }

    /** Evidence string for a hit — contains no secret material. */
    fun evidenceFor(hit: SecretHit, source: String): String =
        "Pattern ${hit.patternName} — ${hit.length} chars at offset ${hit.offset} in $source (value redacted)"

    /** Redaction label shown in place of any secret value. */
    fun redacted(length: Int): String = "[REDACTED · $length chars]"
}
