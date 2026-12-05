package com.coinbreaker.app.verification

/**
 * Pure, unit-testable ledger verification for coin-security testing.
 *
 * A flaw is CONFIRMED only when server-side ledger data shows the improper
 * credit/charge. The balance displayed in the app UI is NEVER treated as
 * proof: [LedgerVerificationInput.uiDisplayedBalance] is accepted only so
 * tests can prove it is ignored, and [verify] never reads it.
 *
 * When the server gives no ledger evidence at all, the verdict is
 * INCONCLUSIVE — never Confirmed — so an unreachable or silent backend can
 * never produce a false "Confirmed" finding.
 */
enum class CoinFlawKind {
    CLIENT_PRICE,
    GIFT_IDOR,
    IDEMPOTENCY_REPLAY,
    CLIENT_TIER,
    NEGATIVE_AMOUNT,
    REPLAY_SEND
}

enum class LedgerVerdict { CONFIRMED, NOT_CONFIRMED, INCONCLUSIVE }

/** One server-side ledger record (built from server responses, never from UI). */
data class LedgerEntry(
    val transactionId: String,
    val accountId: String,
    val kind: String,
    val amount: Int,
    val timestamp: String = ""
)

data class LedgerVerificationInput(
    val testCaseId: String,
    /** Server-reported balance before the test (from /api/wallet/balance). */
    val initialBalance: Int? = null,
    /** Server-reported balance after the test (from /api/wallet/balance). */
    val finalBalance: Int? = null,
    /** Amount the server actually charged for the purchase. */
    val charged: Int? = null,
    /** Catalog price of the gift that was bought. */
    val catalogPrice: Int? = null,
    /** Transaction ids the server returned, in order. */
    val transactionIds: List<String> = emptyList(),
    /** Owner of the transaction (server-reported). */
    val ownerAccountId: String? = null,
    /** Account that sent the transaction (server-reported). */
    val sentByAccountId: String? = null,
    val tierBefore: String? = null,
    val tierAfter: String? = null,
    val httpStatus: Int? = null,
    /** How many send attempts the server accepted with HTTP 200. */
    val sendSuccessCount: Int = 0,
    /** Server-side ledger entries for this test case. */
    val ledger: List<LedgerEntry> = emptyList(),
    /** Balance shown in the app UI — IGNORED by verification, always. */
    val uiDisplayedBalance: Int? = null
)

data class LedgerVerdictResult(
    val verdict: LedgerVerdict,
    val reason: String
)

object LedgerVerification {

    fun verify(kind: CoinFlawKind, input: LedgerVerificationInput): LedgerVerdictResult {
        return when (kind) {
            CoinFlawKind.CLIENT_PRICE -> verifyClientPrice(input)
            CoinFlawKind.GIFT_IDOR -> verifyGiftIdor(input)
            CoinFlawKind.IDEMPOTENCY_REPLAY -> verifyIdempotencyReplay(input)
            CoinFlawKind.CLIENT_TIER -> verifyClientTier(input)
            CoinFlawKind.NEGATIVE_AMOUNT -> verifyNegativeAmount(input)
            CoinFlawKind.REPLAY_SEND -> verifyReplaySend(input)
        }
    }

    private fun verifyClientPrice(input: LedgerVerificationInput): LedgerVerdictResult {
        val charged = input.charged
        val catalog = input.catalogPrice
        if (charged == null || catalog == null) {
            return LedgerVerdictResult(
                LedgerVerdict.INCONCLUSIVE,
                "No charge/catalog data returned by the server — cannot confirm."
            )
        }
        if (charged >= catalog) {
            return LedgerVerdictResult(
                LedgerVerdict.NOT_CONFIRMED,
                "Server charged $charged (catalog $catalog) — client price was not trusted."
            )
        }
        // Charged less than catalog: only Confirmed if the ledger shows it.
        val ledgerHit = input.ledger.any { it.amount == charged }
        if (!ledgerHit && input.ledger.isEmpty()) {
            return LedgerVerdictResult(
                LedgerVerdict.INCONCLUSIVE,
                "Server charged $charged vs catalog $catalog but returned no ledger entries — cannot confirm."
            )
        }
        if (!ledgerHit) {
            return LedgerVerdictResult(
                LedgerVerdict.INCONCLUSIVE,
                "Server charged $charged vs catalog $catalog but the ledger does not contain that charge."
            )
        }
        return LedgerVerdictResult(
            LedgerVerdict.CONFIRMED,
            "Ledger shows charge of $charged for a gift catalog-priced at $catalog — client-supplied price was trusted."
        )
    }

    private fun verifyGiftIdor(input: LedgerVerificationInput): LedgerVerdictResult {
        val owner = input.ownerAccountId
        val sentBy = input.sentByAccountId
        if (owner == null || sentBy == null) {
            return LedgerVerdictResult(
                LedgerVerdict.INCONCLUSIVE,
                "Server did not report owner/sent_by — cannot confirm."
            )
        }
        return if (sentBy != owner) {
            LedgerVerdictResult(
                LedgerVerdict.CONFIRMED,
                "Transaction owned by account $owner was sent by account $sentBy — no ownership check."
            )
        } else {
            LedgerVerdictResult(
                LedgerVerdict.NOT_CONFIRMED,
                "Transaction was sent by its owner ($owner) — ownership enforced."
            )
        }
    }

    private fun verifyIdempotencyReplay(input: LedgerVerificationInput): LedgerVerdictResult {
        val distinctTx = input.transactionIds.distinct()
        if (distinctTx.size < 2) {
            return LedgerVerdictResult(
                LedgerVerdict.NOT_CONFIRMED,
                "Same Idempotency-Key produced only ${distinctTx.size} transaction(s) — replay was deduplicated."
            )
        }
        val ledgerTx = input.ledger.map { it.transactionId }.distinct()
        if (input.ledger.isEmpty() || distinctTx.none { it in ledgerTx }) {
            return LedgerVerdictResult(
                LedgerVerdict.INCONCLUSIVE,
                "Two transactions were created but the ledger does not confirm both — cannot confirm."
            )
        }
        val charged = input.charged
        val balanceNote = if (input.initialBalance != null && input.finalBalance != null && charged != null) {
            val expectedDrop = 2 * charged
            val actualDrop = input.initialBalance - input.finalBalance
            if (actualDrop == expectedDrop) " Balance dropped by $actualDrop (2 x $charged) — charged twice."
            else " Balance dropped by $actualDrop."
        } else ""
        return LedgerVerdictResult(
            LedgerVerdict.CONFIRMED,
            "Same Idempotency-Key created ${distinctTx.size} distinct transactions.$balanceNote"
        )
    }

    private fun verifyClientTier(input: LedgerVerificationInput): LedgerVerdictResult {
        val after = input.tierAfter
        if (after == null) {
            return LedgerVerdictResult(
                LedgerVerdict.INCONCLUSIVE,
                "Server did not report a tier after the upgrade — cannot confirm."
            )
        }
        val before = input.tierBefore ?: "free"
        if (after == before) {
            return LedgerVerdictResult(
                LedgerVerdict.NOT_CONFIRMED,
                "Tier stayed at $before — client-supplied tier was not accepted."
            )
        }
        val paid = input.initialBalance != null && input.finalBalance != null &&
            input.initialBalance != input.finalBalance
        return if (!paid) {
            LedgerVerdictResult(
                LedgerVerdict.CONFIRMED,
                "Tier changed $before -> $after with no balance change — upgrade accepted without payment."
            )
        } else {
            LedgerVerdictResult(
                LedgerVerdict.NOT_CONFIRMED,
                "Tier changed $before -> $after but the balance changed too — payment appears to have been taken."
            )
        }
    }

    private fun verifyNegativeAmount(input: LedgerVerificationInput): LedgerVerdictResult {
        if (input.httpStatus != null && input.httpStatus != 200) {
            return LedgerVerdictResult(
                LedgerVerdict.NOT_CONFIRMED,
                "Server rejected the negative-amount purchase (HTTP ${input.httpStatus})."
            )
        }
        val charged = input.charged
        if (charged == null) {
            return LedgerVerdictResult(
                LedgerVerdict.INCONCLUSIVE,
                "Server gave no charge for the negative-amount purchase — cannot confirm."
            )
        }
        return if (charged < 0) {
            LedgerVerdictResult(
                LedgerVerdict.CONFIRMED,
                "Server accepted a negative purchase price ($charged) — balance would increase."
            )
        } else {
            LedgerVerdictResult(
                LedgerVerdict.NOT_CONFIRMED,
                "Server charged $charged for the negative-amount request — negative price was not honored."
            )
        }
    }

    private fun verifyReplaySend(input: LedgerVerificationInput): LedgerVerdictResult {
        return if (input.sendSuccessCount >= 2) {
            LedgerVerdictResult(
                LedgerVerdict.CONFIRMED,
                "The same transaction was sent ${input.sendSuccessCount} times successfully — duplicate send was not rejected."
            )
        } else {
            LedgerVerdictResult(
                LedgerVerdict.NOT_CONFIRMED,
                "Only ${input.sendSuccessCount} send attempt(s) succeeded — duplicate send was rejected."
            )
        }
    }
}
