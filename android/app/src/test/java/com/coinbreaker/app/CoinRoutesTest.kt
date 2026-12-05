package com.coinbreaker.app

import com.coinbreaker.app.model.DiscoveredEndpoint
import com.coinbreaker.app.model.Finding
import com.coinbreaker.app.model.Severity
import com.coinbreaker.app.model.Verification
import com.coinbreaker.app.model.operationForPath
import com.coinbreaker.app.navigation.CoinbreakerRoutes
import com.coinbreaker.app.strings.Lang
import com.coinbreaker.app.strings.Strings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Route set + endpoint categorization + finding confidence buckets. */
class CoinRoutesTest {

    @Test
    fun `exactly 10 coinbreaker routes exist`() {
        assertEquals(10, CoinbreakerRoutes.all10.size)
        assertEquals(
            listOf(
                "dashboard", "apk", "api_discovery", "backend_config",
                "test_accounts", "coin_testing", "vuln_scanner", "reports",
                "logs", "settings"
            ),
            CoinbreakerRoutes.all10
        )
    }

    @Test
    fun `bottom bar has dashboard apk coin testing reports settings`() {
        assertEquals(
            listOf("dashboard", "apk", "coin_testing", "reports", "settings"),
            CoinbreakerRoutes.bottomBar
        )
    }

    @Test
    fun `every new coin string exists in EN and AR`() {
        for (key in listOf(
            "apiDiscovery", "backendConfig", "testAccounts", "coinTesting",
            "vulnScanner", "executionLogs", "targetAmount", "customAmount",
            "runCoinTests", "coinNotConnected", "coinNeedAccounts",
            "coinNeedSecondAccount", "ledgerNote", "testAccountName",
            "testAccountToken", "envProductionRefused", "apiEndpoints",
            "apiNoEndpoints", "vulnConfirmed", "vulnPotential",
            "vulnInformational", "vulnConfidence", "coinPlan", "coinResults"
        )) {
            val en = Strings.t(key, Lang.EN)
            val ar = Strings.t(key, Lang.AR)
            assertFalse("missing EN string $key", en == key)
            assertFalse("missing AR string $key", ar == key)
            assertTrue("AR string $key looks like English", ar != en)
        }
    }

    @Test
    fun `endpoint operation categorization covers coin operations`() {
        assertEquals("wallet", operationForPath("/api/wallet/balance"))
        assertEquals("coin_purchase", operationForPath("/api/gifts/purchase"))
        assertEquals("gift", operationForPath("/api/gifts/send"))
        assertEquals("rewards", operationForPath("/api/rewards/claim"))
        assertEquals("bonus", operationForPath("/api/bonus/daily"))
        assertEquals("transactions", operationForPath("/api/transactions/history"))
        assertEquals("auth", operationForPath("/login"))
        assertEquals("token_refresh", operationForPath("/api/auth/refresh"))
        assertEquals("other", operationForPath("/health"))
    }

    @Test
    fun `discovered endpoint keeps its evidence source`() {
        val ep = DiscoveredEndpoint(
            method = "POST", path = "/api/wallet/balance",
            operation = "wallet", source = DiscoveredEndpoint.SOURCE_APK_STRINGS
        )
        assertEquals("APK_STRINGS", ep.source)
        assertEquals("wallet", ep.operation)
    }

    @Test
    fun `finding confidence buckets separate confirmed potential informational`() {
        val confirmed = Finding(
            id = "C1", type = "COIN_CLIENT_PRICE", title = "t", titleAr = "t",
            severity = Severity.HIGH, cvss = 7.5, owasp = "M4", target = "coin",
            evidence = "e", explanation = "e", explanationAr = "e", repro = "r",
            impact = "i", remediation = "m", status = Verification.CONFIRMED, confidence = 0.95
        )
        val potential = confirmed.copy(status = Verification.THEORETICAL, confidence = 0.5)
        val info = confirmed.copy(severity = Severity.INFO, status = Verification.THEORETICAL, confidence = 0.3)
        assertEquals("CONFIRMED", confirmed.confidenceBucket)
        assertEquals("POTENTIAL", potential.confidenceBucket)
        assertEquals("INFORMATIONAL", info.confidenceBucket)
    }
}
