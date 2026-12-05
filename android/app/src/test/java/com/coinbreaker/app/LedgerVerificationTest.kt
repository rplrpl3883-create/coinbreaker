package com.coinbreaker.app

import com.coinbreaker.app.verification.CoinFlawKind
import com.coinbreaker.app.verification.LedgerEntry
import com.coinbreaker.app.verification.LedgerVerification
import com.coinbreaker.app.verification.LedgerVerificationInput
import com.coinbreaker.app.verification.LedgerVerdict
import org.junit.Assert.assertEquals
import org.junit.Test

/** Ledger verification: Confirmed ONLY on server-side ledger evidence. */
class LedgerVerificationTest {

    @Test
    fun `client price confirmed only when ledger shows the undercharge`() {
        val input = LedgerVerificationInput(
            testCaseId = "coin-client-price",
            initialBalance = 1000, finalBalance = 999,
            charged = 1, catalogPrice = 100,
            transactionIds = listOf("7"),
            ledger = listOf(LedgerEntry("7", "1", "purchase", 1))
        )
        val r = LedgerVerification.verify(CoinFlawKind.CLIENT_PRICE, input)
        assertEquals(LedgerVerdict.CONFIRMED, r.verdict)
    }

    @Test
    fun `client price not confirmed when server charges catalog price`() {
        val input = LedgerVerificationInput(
            testCaseId = "coin-client-price",
            initialBalance = 1000, finalBalance = 900,
            charged = 100, catalogPrice = 100,
            transactionIds = listOf("7"),
            ledger = listOf(LedgerEntry("7", "1", "purchase", 100))
        )
        assertEquals(LedgerVerdict.NOT_CONFIRMED, LedgerVerification.verify(CoinFlawKind.CLIENT_PRICE, input).verdict)
    }

    @Test
    fun `client price inconclusive with no ledger entries`() {
        // Undercharge reported, but the server returned no ledger — must NOT confirm.
        val input = LedgerVerificationInput(
            testCaseId = "coin-client-price",
            initialBalance = 1000, finalBalance = 999,
            charged = 1, catalogPrice = 100,
            transactionIds = listOf("7"),
            ledger = emptyList()
        )
        assertEquals(LedgerVerdict.INCONCLUSIVE, LedgerVerification.verify(CoinFlawKind.CLIENT_PRICE, input).verdict)
    }

    @Test
    fun `ui displayed balance is never treated as proof`() {
        // Manipulated UI balance: even a UI balance that "shows" the flaw
        // must not change the verdict when the ledger says otherwise.
        val honest = LedgerVerificationInput(
            testCaseId = "coin-client-price",
            initialBalance = 1000, finalBalance = 900,
            charged = 100, catalogPrice = 100,
            transactionIds = listOf("7"),
            ledger = listOf(LedgerEntry("7", "1", "purchase", 100)),
            uiDisplayedBalance = 1 // a lying UI claiming a 1-coin charge
        )
        val r = LedgerVerification.verify(CoinFlawKind.CLIENT_PRICE, honest)
        assertEquals(LedgerVerdict.NOT_CONFIRMED, r.verdict)

        // And a UI balance alone, with no server data, can never confirm.
        val uiOnly = LedgerVerificationInput(
            testCaseId = "coin-client-price",
            uiDisplayedBalance = 1
        )
        assertEquals(LedgerVerdict.INCONCLUSIVE, LedgerVerification.verify(CoinFlawKind.CLIENT_PRICE, uiOnly).verdict)
    }

    @Test
    fun `gift idor confirmed when non-owner sends the transaction`() {
        val input = LedgerVerificationInput(
            testCaseId = "coin-gift-idor",
            ownerAccountId = "1", sentByAccountId = "2",
            transactionIds = listOf("7")
        )
        assertEquals(LedgerVerdict.CONFIRMED, LedgerVerification.verify(CoinFlawKind.GIFT_IDOR, input).verdict)
    }

    @Test
    fun `gift idor not confirmed when owner sends`() {
        val input = LedgerVerificationInput(
            testCaseId = "coin-gift-idor",
            ownerAccountId = "1", sentByAccountId = "1",
            transactionIds = listOf("7")
        )
        assertEquals(LedgerVerdict.NOT_CONFIRMED, LedgerVerification.verify(CoinFlawKind.GIFT_IDOR, input).verdict)
    }

    @Test
    fun `idempotency replay confirmed on two distinct transactions in the ledger`() {
        val input = LedgerVerificationInput(
            testCaseId = "coin-idempotency-replay",
            initialBalance = 1000, finalBalance = 800,
            charged = 100,
            transactionIds = listOf("7", "8"),
            ledger = listOf(
                LedgerEntry("7", "1", "purchase", 100),
                LedgerEntry("8", "1", "purchase", 100)
            )
        )
        assertEquals(LedgerVerdict.CONFIRMED, LedgerVerification.verify(CoinFlawKind.IDEMPOTENCY_REPLAY, input).verdict)
    }

    @Test
    fun `idempotency replay not confirmed when key is deduplicated`() {
        val input = LedgerVerificationInput(
            testCaseId = "coin-idempotency-replay",
            initialBalance = 1000, finalBalance = 900,
            charged = 100,
            transactionIds = listOf("7", "7"),
            ledger = listOf(LedgerEntry("7", "1", "purchase", 100))
        )
        assertEquals(LedgerVerdict.NOT_CONFIRMED, LedgerVerification.verify(CoinFlawKind.IDEMPOTENCY_REPLAY, input).verdict)
    }

    @Test
    fun `duplicate transaction ids without ledger confirmation are inconclusive`() {
        // Two ids returned but the ledger does not contain them.
        val input = LedgerVerificationInput(
            testCaseId = "coin-idempotency-replay",
            transactionIds = listOf("7", "8"),
            ledger = emptyList()
        )
        assertEquals(LedgerVerdict.INCONCLUSIVE, LedgerVerification.verify(CoinFlawKind.IDEMPOTENCY_REPLAY, input).verdict)
    }

    @Test
    fun `client tier confirmed when tier changes with no payment`() {
        val input = LedgerVerificationInput(
            testCaseId = "coin-client-tier",
            initialBalance = 1000, finalBalance = 1000,
            tierBefore = "free", tierAfter = "vip"
        )
        assertEquals(LedgerVerdict.CONFIRMED, LedgerVerification.verify(CoinFlawKind.CLIENT_TIER, input).verdict)
    }

    @Test
    fun `client tier not confirmed when tier does not change`() {
        val input = LedgerVerificationInput(
            testCaseId = "coin-client-tier",
            initialBalance = 1000, finalBalance = 1000,
            tierBefore = "free", tierAfter = "free"
        )
        assertEquals(LedgerVerdict.NOT_CONFIRMED, LedgerVerification.verify(CoinFlawKind.CLIENT_TIER, input).verdict)
    }

    @Test
    fun `negative amount confirmed when server charges a negative price`() {
        val input = LedgerVerificationInput(
            testCaseId = "coin-negative-amount",
            httpStatus = 200, charged = -50, catalogPrice = 100,
            ledger = listOf(LedgerEntry("9", "1", "purchase", -50))
        )
        assertEquals(LedgerVerdict.CONFIRMED, LedgerVerification.verify(CoinFlawKind.NEGATIVE_AMOUNT, input).verdict)
    }

    @Test
    fun `negative amount not confirmed when server rejects it`() {
        val input = LedgerVerificationInput(
            testCaseId = "coin-negative-amount",
            httpStatus = 400
        )
        assertEquals(LedgerVerdict.NOT_CONFIRMED, LedgerVerification.verify(CoinFlawKind.NEGATIVE_AMOUNT, input).verdict)
    }

    @Test
    fun `replay send confirmed when the same transaction is sent twice`() {
        val input = LedgerVerificationInput(
            testCaseId = "coin-replay-send",
            sendSuccessCount = 2
        )
        assertEquals(LedgerVerdict.CONFIRMED, LedgerVerification.verify(CoinFlawKind.REPLAY_SEND, input).verdict)
    }

    @Test
    fun `replay send not confirmed when the second send is rejected`() {
        val input = LedgerVerificationInput(
            testCaseId = "coin-replay-send",
            sendSuccessCount = 1
        )
        assertEquals(LedgerVerdict.NOT_CONFIRMED, LedgerVerification.verify(CoinFlawKind.REPLAY_SEND, input).verdict)
    }
}
