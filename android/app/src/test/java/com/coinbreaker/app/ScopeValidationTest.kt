package com.coinbreaker.app

import com.coinbreaker.app.validation.ScopeValidation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScopeValidationTest {

    @Test
    fun `valid assessment passes`() {
        val r = ScopeValidation.validateAssessment("Shop API", "https://shop.example.com", "shop.example.com", true)
        assertTrue(r.ok)
    }

    @Test
    fun `missing attestation is refused`() {
        val r = ScopeValidation.validateAssessment("Shop API", "shop.example.com", "shop.example.com", false)
        assertFalse(r.ok)
        assertEquals("attestRequired", r.errorKey)
    }

    @Test
    fun `blank scope is refused`() {
        val r = ScopeValidation.validateAssessment("Shop API", "shop.example.com", "   ", true)
        assertFalse(r.ok)
        assertEquals("scopeRequired", r.errorKey)
    }

    @Test
    fun `blank name is refused`() {
        val r = ScopeValidation.validateAssessment("  ", "shop.example.com", "shop.example.com", true)
        assertFalse(r.ok)
        assertEquals("assessmentNameRequired", r.errorKey)
    }

    @Test
    fun `blank target ref is refused`() {
        val r = ScopeValidation.validateAssessment("Shop", " ", "shop.example.com", true)
        assertFalse(r.ok)
        assertEquals("targetRefRequired", r.errorKey)
    }

    @Test
    fun `invalid host is refused`() {
        val r = ScopeValidation.validateAssessment("Shop", "shop.example.com", "not a host!!", true)
        assertFalse(r.ok)
        assertEquals("scopeInvalid", r.errorKey)
    }

    @Test
    fun `hosts are parsed from comma separated text with schemes stripped`() {
        val hosts = ScopeValidation.parseHosts("https://a.example.com, b.example.com:8443\nc.example.com")
        assertEquals(listOf("a.example.com", "b.example.com", "c.example.com"), hosts)
    }

    @Test
    fun `isInScope matches host and subdomains only`() {
        val scopes = setOf("example.com")
        assertTrue(ScopeValidation.isInScope("example.com", scopes))
        assertTrue(ScopeValidation.isInScope("api.example.com", scopes))
        assertFalse(ScopeValidation.isInScope("evil-example.com", scopes))
        assertFalse(ScopeValidation.isInScope("example.com.evil.com", scopes))
        assertFalse(ScopeValidation.isInScope("other.com", scopes))
    }

    @Test
    fun `ipv4 hosts are valid and out of range octets are not`() {
        assertTrue(ScopeValidation.isValidHost("10.0.2.2"))
        assertFalse(ScopeValidation.isValidHost("999.0.2.2"))
        assertTrue(ScopeValidation.isValidHost("localhost"))
    }
}
