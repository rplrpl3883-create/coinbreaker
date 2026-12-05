package com.coinbreaker.app.analysis

import java.util.Base64

/**
 * Local JWT decoder. The token is decoded in memory only and is NEVER
 * stored or logged. Header/payload fields are extracted with small regexes
 * (JWT headers and payloads are flat JSON objects) so this stays pure JVM
 * code with no Android-framework dependency.
 */
object Jwt {

    data class JwtInfo(
        val algorithm: String?,
        val type: String?,
        val keyId: String?,
        val issuer: String?,
        val subject: String?,
        val expiresAt: Long?,
        val isExpired: Boolean,
        val algNone: Boolean,
        val headerJson: String,
        val payloadJson: String,
        val error: String? = null
    )

    fun decode(token: String): JwtInfo {
        val parts = token.trim().split(".")
        if (parts.size != 3) {
            return JwtInfo(
                null, null, null, null, null, null, false, false, "", "",
                "Not a JWT: expected 3 base64url parts, got ${parts.size}"
            )
        }
        return try {
            val headerJson = String(base64UrlDecode(parts[0]), Charsets.UTF_8)
            val payloadJson = String(base64UrlDecode(parts[1]), Charsets.UTF_8)
            if (!headerJson.trim().startsWith("{") || !payloadJson.trim().startsWith("{")) {
                throw IllegalArgumentException("JWT parts are not JSON objects")
            }
            val alg = stringField(headerJson, "alg")
            val exp = longField(payloadJson, "exp")
            val expired = exp != null && exp * 1000L < System.currentTimeMillis()
            JwtInfo(
                algorithm = alg,
                type = stringField(headerJson, "typ"),
                keyId = stringField(headerJson, "kid"),
                issuer = stringField(payloadJson, "iss"),
                subject = stringField(payloadJson, "sub"),
                expiresAt = exp,
                isExpired = expired,
                algNone = alg == "none",
                headerJson = headerJson,
                payloadJson = payloadJson
            )
        } catch (e: Exception) {
            JwtInfo(
                null, null, null, null, null, null, false, false, "", "",
                "Could not decode JWT: ${e.message}"
            )
        }
    }

    private fun stringField(json: String, name: String): String? {
        val m = Regex("\"" + Regex.escape(name) + "\"\\s*:\\s*\"([^\"]*)\"").find(json)
        return m?.groupValues?.getOrNull(1)
    }

    private fun longField(json: String, name: String): Long? {
        val m = Regex("\"" + Regex.escape(name) + "\"\\s*:\\s*(\\d+)").find(json)
        return m?.groupValues?.getOrNull(1)?.toLongOrNull()
    }

    /** Base64url decode without padding; returns empty bytes on bad input. */
    fun base64UrlDecode(input: String): ByteArray {
        var s = input.trim()
        val pad = (4 - s.length % 4) % 4
        s += "=".repeat(pad)
        return try {
            Base64.getUrlDecoder().decode(s)
        } catch (e: IllegalArgumentException) {
            ByteArray(0)
        }
    }
}
