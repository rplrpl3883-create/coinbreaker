package com.coinbreaker.app

import com.coinbreaker.app.analysis.SecretScanner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SecretScannerTest {

    @Test
    fun `google api key is detected and never leaked in evidence`() {
        val key = "AIza" + "A".repeat(35)
        val text = "const val KEY = \"$key\";"
        val hits = SecretScanner.scanText(text)
        assertEquals(1, hits.size)
        assertEquals("GOOGLE_API_KEY", hits[0].patternName)
        assertEquals(text.indexOf(key), hits[0].offset)
        assertEquals(39, hits[0].length)
        val evidence = SecretScanner.evidenceFor(hits[0], "classes.dex")
        assertFalse("evidence must not contain the secret value", evidence.contains(key))
        assertTrue(evidence.contains("GOOGLE_API_KEY"))
    }

    @Test
    fun `aws access key is detected`() {
        val text = "aws_key = \"AKIAIOSFODNN7EXAMPLE\""
        val hits = SecretScanner.scanText(text)
        assertTrue(hits.any { it.patternName == "AWS_ACCESS_KEY" })
    }

    @Test
    fun `private key header is detected`() {
        val text = "-----BEGIN RSA PRIVATE KEY-----\nMIIE..."
        val hits = SecretScanner.scanText(text)
        assertTrue(hits.any { it.patternName == "PRIVATE_KEY" })
    }

    @Test
    fun `clean text produces no hits`() {
        val text = "public class Main { void hello() { System.out.println(\"hi\"); } }"
        assertTrue(SecretScanner.scanText(text).isEmpty())
    }

    @Test
    fun `redaction label never contains the value`() {
        val label = SecretScanner.redacted(39)
        assertTrue(label.contains("REDACTED"))
        assertFalse(label.contains("AIza"))
    }

    @Test
    fun `jwt token pattern is detected`() {
        val text = "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"
        val hits = SecretScanner.scanText(text)
        assertTrue(hits.any { it.patternName == "JWT_TOKEN" })
    }
}
