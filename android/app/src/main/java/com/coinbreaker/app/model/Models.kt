package com.coinbreaker.app.model

/** Severity levels, ordered worst-first. */
enum class Severity { CRITICAL, HIGH, MEDIUM, LOW, INFO }

/** A finding is CONFIRMED only when the tool observed real evidence of it.
 *  THEORETICAL means the weakness exists in code/config but exploitation
 *  was not demonstrated. */
enum class Verification { CONFIRMED, THEORETICAL }

/**
 * One vulnerability finding. `evidence` must NEVER contain a secret value —
 * only a pattern name, a location and a match length.
 *
 * `confidence` is 0.0–1.0: how sure the tool is that the finding is real.
 * CONFIRMED findings (observed exploitation / ledger evidence) score >= 0.9;
 * THEORETICAL findings (weakness present in code/config, not demonstrated)
 * score <= 0.6; INFO-level notes score lower still.
 */
data class Finding(
    val id: String,
    val type: String,
    val title: String,
    val titleAr: String,
    val severity: Severity,
    val cvss: Double,
    val owasp: String,
    val target: String,
    val evidence: String,
    val explanation: String,
    val explanationAr: String,
    val repro: String,
    val impact: String,
    val remediation: String,
    val status: Verification,
    val vulnCode: String = "",
    val fixedCode: String = "",
    val confidence: Double = 0.5
) {
    /** Display bucket: Confirmed / Potential / Informational. */
    val confidenceBucket: String
        get() = when {
            status == Verification.CONFIRMED -> "CONFIRMED"
            severity == Severity.INFO -> "INFORMATIONAL"
            else -> "POTENTIAL"
        }
}

data class ScanResult(
    val targetLabel: String,
    val packageName: String?,
    val versionName: String?,
    val score: Int,
    val findings: List<Finding>,
    val timestamp: Long = System.currentTimeMillis()
) {
    val critical: Int get() = findings.count { it.severity == Severity.CRITICAL }
    val high: Int get() = findings.count { it.severity == Severity.HIGH }
    val medium: Int get() = findings.count { it.severity == Severity.MEDIUM }
    val low: Int get() = findings.count { it.severity == Severity.LOW }
    val confirmed: Int get() = findings.count { it.status == Verification.CONFIRMED }
}

data class Project(
    val name: String,
    val scope: String,
    val attested: Boolean,
    val createdAt: Long = System.currentTimeMillis()
)

data class ProbeResult(
    val target: String,
    val findings: List<Finding>,
    val rawSummary: String,
    val timestamp: Long = System.currentTimeMillis()
)

data class TestCase(
    val id: String,
    val title: String,
    val steps: String,
    val relatedFindingId: String,
    var status: String = "PENDING", // PENDING | PASSED | FAILED
    var retested: Boolean = false
)

data class RedTeamReport(
    val summary: String,
    val entryPoints: List<String>,
    val testCases: List<TestCase>
)

/** An assessment as shown in the UI (backed by Room AssessmentEntity). */
data class Assessment(
    val localId: Long,
    val backendId: String?,
    val scopeId: String?,
    val name: String,
    val targetType: String,
    val targetRef: String,
    val scopeHosts: String,
    val status: String,
    val createdAt: Long
) {
    /** True when this assessment exists on the backend and backend calls can use it. */
    val isBackendLinked: Boolean get() = backendId != null
    val scopeHostList: List<String> get() = scopeHosts.split(",").map { it.trim() }.filter { it.isNotEmpty() }
}

/**
 * One test identity for coin testing. The token itself is NOT stored here —
 * it lives encrypted in SecureStore under "token_<userId>" and is only ever
 * sent as an Authorization header to an in-scope staging/localhost backend.
 * `environment` is "staging" or "localhost" only; "production" is refused
 * by the ViewModel with an explicit message.
 */
data class TestAccount(
    val name: String,
    val userId: String,
    val environment: String,
    val createdAt: Long = System.currentTimeMillis()
)

/** One API endpoint with its evidence source — never invented. */
data class DiscoveredEndpoint(
    val method: String,
    val path: String,
    val operation: String,
    val source: String,
    val summary: String = ""
) {
    companion object {
        const val SOURCE_APK_STRINGS = "APK_STRINGS"
        const val SOURCE_OPENAPI_UPLOAD = "OPENAPI_UPLOAD"
        const val SOURCE_BACKEND_RECON = "BACKEND_RECON"
    }
}

/** Guess the coin operation group for an endpoint path (pure, unit-tested). */
fun operationForPath(path: String): String {
    val p = path.lowercase()
    return when {
        "balance" in p || "wallet" in p -> "wallet"
        "purchase" in p || "buy" in p || "coin" in p -> "coin_purchase"
        "gift" in p -> "gift"
        "reward" in p -> "rewards"
        "bonus" in p -> "bonus"
        "transaction" in p || "history" in p || "ledger" in p -> "transactions"
        "refresh" in p -> "token_refresh"
        "login" in p || "auth" in p || "token" in p || "register" in p -> "auth"
        else -> "other"
    }
}
