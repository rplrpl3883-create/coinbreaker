package com.coinbreaker.app

import com.coinbreaker.app.analysis.Jwt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class JwtTest {

    private fun b64url(json: String): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(json.toByteArray(Charsets.UTF_8))

    private fun token(headerJson: String, payloadJson: String, signature: String = "sig"): String =
        "${b64url(headerJson)}.${b64url(payloadJson)}.$signature"

    @Test
    fun `alg none is flagged`() {
        val t = token(
            """{"alg":"none","typ":"JWT"}""",
            """{"sub":"123","name":"Test"}""",
            ""
        )
        val info = Jwt.decode(t)
        assertNull(info.error)
        assertEquals("none", info.algorithm)
        assertTrue(info.algNone)
        assertEquals("123", info.subject)
    }

    @Test
    fun `hs256 token is not flagged as none`() {
        val t = token(
            """{"alg":"HS256","typ":"JWT"}""",
            """{"sub":"user-1","iss":"coinbreaker","exp":9999999999}"""
        )
        val info = Jwt.decode(t)
        assertNull(info.error)
        assertEquals("HS256", info.algorithm)
        assertFalse(info.algNone)
        assertEquals("coinbreaker", info.issuer)
        assertEquals("user-1", info.subject)
        assertEquals(9999999999L, info.expiresAt)
        assertFalse(info.isExpired)
    }

    @Test
    fun `expired token is reported expired`() {
        val t = token(
            """{"alg":"HS256","typ":"JWT"}""",
            """{"sub":"u","exp":1000000000}"""
        )
        val info = Jwt.decode(t)
        assertTrue(info.isExpired)
    }

    @Test
    fun `malformed token reports an error`() {
        val info = Jwt.decode("not-a-jwt")
        assertNotNull(info.error)
        assertFalse(info.algNone)
    }

    @Test
    fun `token with two parts reports an error`() {
        val info = Jwt.decode("aaa.bbb")
        assertNotNull(info.error)
    }
}
