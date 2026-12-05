package com.coinbreaker.app.analysis

import com.coinbreaker.app.model.Finding
import com.coinbreaker.app.model.Severity

/** CVSS-style scoring: base scores per finding type, severity bands, and an
 *  overall 0–100 security score derived from the finding set. */
object Cvss {

    /** Severity band for a CVSS base score (CVSS v3.1 ranges). */
    fun band(score: Double): Severity = when {
        score >= 9.0 -> Severity.CRITICAL
        score >= 7.0 -> Severity.HIGH
        score >= 4.0 -> Severity.MEDIUM
        score > 0.0 -> Severity.LOW
        else -> Severity.INFO
    }

    /** Overall security score (0–100) from a finding list. */
    fun overallScore(findings: List<Finding>): Int {
        var score = 100
        for (f in findings) {
            score -= when (f.severity) {
                Severity.CRITICAL -> 25
                Severity.HIGH -> 15
                Severity.MEDIUM -> 7
                Severity.LOW -> 3
                Severity.INFO -> 0
            }
        }
        return score.coerceIn(0, 100)
    }

    /** Human label for a score. */
    fun scoreLabel(score: Int): String = when {
        score >= 90 -> "Excellent"
        score >= 75 -> "Good"
        score >= 50 -> "Fair"
        score >= 25 -> "Poor"
        else -> "Critical risk"
    }
}
