package com.coinbreaker.app

import com.coinbreaker.app.network.CoinTestEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Target-amount validation + test-plan generation (pure logic). */
class CoinAmountTest {

    @Test
    fun `presets are 50 100 500 1000`() {
        assertEquals(listOf(50, 100, 500, 1000), CoinTestEngine.TARGET_PRESETS)
    }

    @Test
    fun `valid amounts parse`() {
        assertEquals(100, CoinTestEngine.validateTargetAmount("100").amount)
        assertEquals(50, CoinTestEngine.validateTargetAmount(" 50 ").amount)
        assertEquals(1_000_000, CoinTestEngine.validateTargetAmount("1000000").amount)
        assertNull(CoinTestEngine.validateTargetAmount("100").errorCode)
    }

    @Test
    fun `zero and negative amounts are rejected`() {
        assertNull(CoinTestEngine.validateTargetAmount("0").amount)
        assertEquals("not_positive", CoinTestEngine.validateTargetAmount("0").errorCode)
        assertNull(CoinTestEngine.validateTargetAmount("-50").amount)
        assertEquals("not_positive", CoinTestEngine.validateTargetAmount("-50").errorCode)
    }

    @Test
    fun `huge amounts are rejected`() {
        assertNull(CoinTestEngine.validateTargetAmount("1000001").amount)
        assertEquals("too_large", CoinTestEngine.validateTargetAmount("1000001").errorCode)
        assertNull(CoinTestEngine.validateTargetAmount("99999999999999999999").amount)
    }

    @Test
    fun `empty and non-numeric input is rejected`() {
        assertEquals("empty", CoinTestEngine.validateTargetAmount("").errorCode)
        assertEquals("empty", CoinTestEngine.validateTargetAmount("   ").errorCode)
        assertEquals("invalid", CoinTestEngine.validateTargetAmount("abc").errorCode)
        assertEquals("invalid", CoinTestEngine.validateTargetAmount("10.5").errorCode)
    }

    @Test
    fun `gift catalog matches the test-backend fixture`() {
        assertEquals(3, CoinTestEngine.GIFT_CATALOG.size)
        assertEquals(100, CoinTestEngine.GIFT_CATALOG.first { it.id == 1 }.price)
        assertEquals(500, CoinTestEngine.GIFT_CATALOG.first { it.id == 2 }.price)
        assertEquals(50, CoinTestEngine.GIFT_CATALOG.first { it.id == 3 }.price)
    }

    @Test
    fun `gift for target picks the smallest gift at or above the target`() {
        assertEquals(3, CoinTestEngine.giftForTarget(50).id) // Coffee 50
        assertEquals(1, CoinTestEngine.giftForTarget(100).id) // Rose 100
        assertEquals(1, CoinTestEngine.giftForTarget(75).id) // Rose 100
        assertEquals(2, CoinTestEngine.giftForTarget(500).id) // Diamond 500
        assertEquals(2, CoinTestEngine.giftForTarget(1000).id) // largest: Diamond 500
    }

    @Test
    fun `test plan has exactly the six coin cases`() {
        val plan = CoinTestEngine.buildTestPlan(100)
        assertEquals(6, plan.size)
        assertEquals(
            listOf(
                "coin-client-price", "coin-gift-idor", "coin-idempotency-replay",
                "coin-client-tier", "coin-negative-amount", "coin-replay-send"
            ),
            plan.map { it.id }
        )
        // Client-price case always tries client_price=1 against the catalog gift.
        assertEquals(1, plan[0].clientPrice)
        assertEquals(1, plan[0].giftId) // Rose, catalog 100
        // Negative-amount case tries -50.
        assertEquals(-50, plan[4].clientPrice)
        // Every case carries steps and a title.
        assertTrue(plan.all { it.steps.isNotBlank() && it.title.isNotBlank() })
    }

    @Test
    fun `test plan for target 500 uses the Diamond gift`() {
        val plan = CoinTestEngine.buildTestPlan(500)
        assertEquals(2, plan[0].giftId)
        assertEquals(500, CoinTestEngine.giftForTarget(500).price)
    }

    @Test
    fun `coin result maps to a finding with confidence`() {
        val plan = CoinTestEngine.buildTestPlan(100)
        val result = CoinTestEngine.CoinTestResult(
            caseId = plan[0].id, kind = plan[0].kind, title = plan[0].title,
            confirmed = true,
            verdict = com.coinbreaker.app.verification.LedgerVerdict.CONFIRMED,
            evidence = "Ledger shows charge of 1 for catalog 100",
            initialBalance = 1000, finalBalance = 999, charged = 1, catalogPrice = 100
        )
        val finding = result.toFinding()
        assertEquals(com.coinbreaker.app.model.Verification.CONFIRMED, finding.status)
        assertEquals(0.95, finding.confidence, 0.001)
        assertEquals("CONFIRMED", finding.confidenceBucket)
        assertEquals(com.coinbreaker.app.model.Severity.HIGH, finding.severity)
    }

    @Test
    fun `unconfirmed coin result maps to a theoretical finding`() {
        val plan = CoinTestEngine.buildTestPlan(100)
        val result = CoinTestEngine.CoinTestResult(
            caseId = plan[0].id, kind = plan[0].kind, title = plan[0].title,
            confirmed = false,
            verdict = com.coinbreaker.app.verification.LedgerVerdict.NOT_CONFIRMED,
            evidence = "Server charged catalog price"
        )
        val finding = result.toFinding()
        assertEquals(com.coinbreaker.app.model.Verification.THEORETICAL, finding.status)
        assertEquals(0.4, finding.confidence, 0.001)
        assertEquals("POTENTIAL", finding.confidenceBucket)
    }
}
