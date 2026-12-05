package com.coinbreaker.app

import com.coinbreaker.app.analysis.Cvss
import com.coinbreaker.app.model.Finding
import com.coinbreaker.app.model.Severity
import com.coinbreaker.app.model.Verification
import org.junit.Assert.assertEquals
import org.junit.Test

class CvssTest {

    private fun finding(severity: Severity) = Finding(
        id = "T-1", type = "TEST", title = "t", titleAr = "t",
        severity = severity, cvss = 5.0, owasp = "M1", target = "x",
        evidence = "e", explanation = "e", explanationAr = "e",
        repro = "r", impact = "i", remediation = "fix",
        status = Verification.CONFIRMED
    )

    @Test
    fun `severity bands match cvss ranges`() {
        assertEquals(Severity.CRITICAL, Cvss.band(9.8))
        assertEquals(Severity.CRITICAL, Cvss.band(9.0))
        assertEquals(Severity.HIGH, Cvss.band(8.9))
        assertEquals(Severity.HIGH, Cvss.band(7.0))
        assertEquals(Severity.MEDIUM, Cvss.band(6.9))
        assertEquals(Severity.MEDIUM, Cvss.band(4.0))
        assertEquals(Severity.LOW, Cvss.band(3.9))
        assertEquals(Severity.LOW, Cvss.band(0.1))
        assertEquals(Severity.INFO, Cvss.band(0.0))
    }

    @Test
    fun `empty findings score 100`() {
        assertEquals(100, Cvss.overallScore(emptyList()))
    }

    @Test
    fun `one critical finding scores 75`() {
        assertEquals(75, Cvss.overallScore(listOf(finding(Severity.CRITICAL))))
    }

    @Test
    fun `score never goes below zero`() {
        val many = List(10) { finding(Severity.CRITICAL) }
        assertEquals(0, Cvss.overallScore(many))
    }

    @Test
    fun `mixed findings subtract weighted penalties`() {
        val list = listOf(
            finding(Severity.HIGH), finding(Severity.MEDIUM), finding(Severity.LOW)
        )
        assertEquals(100 - 15 - 7 - 3, Cvss.overallScore(list))
    }

    @Test
    fun `score labels are ordered`() {
        assertEquals("Excellent", Cvss.scoreLabel(95))
        assertEquals("Good", Cvss.scoreLabel(80))
        assertEquals("Fair", Cvss.scoreLabel(60))
        assertEquals("Poor", Cvss.scoreLabel(30))
        assertEquals("Critical risk", Cvss.scoreLabel(10))
    }
}
