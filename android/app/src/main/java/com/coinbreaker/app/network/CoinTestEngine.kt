package com.coinbreaker.app.network

import com.coinbreaker.app.model.Finding
import com.coinbreaker.app.model.Severity
import com.coinbreaker.app.model.Verification
import com.coinbreaker.app.verification.CoinFlawKind
import com.coinbreaker.app.verification.LedgerEntry
import com.coinbreaker.app.verification.LedgerVerification
import com.coinbreaker.app.verification.LedgerVerificationInput
import com.coinbreaker.app.verification.LedgerVerdict

/**
 * Coin test engine — builds controlled coin-security test cases from a
 * target amount and runs them ONLY through the backend coin-test API.
 *
 * Two execution paths, in order:
 *  1. The FastAPI coin-test API: POST /api/v1/coin/test-plan then
 *     POST /api/v1/coin/run.
 *  2. Fallback: the direct coin endpoints of the test-backend fixture
 *     (/api/wallet/balance, /api/gifts/purchase, /api/gifts/send,
 *     /api/subscription/upgrade) — used when the backend does not
 *     implement /api/v1/coin/... (HTTP 404/501).
 *
 * If the backend is not connected, [runCoinTests] returns a Failed outcome
 * and the UI shows an honest "testing cannot be completed" state — results
 * are never invented. Every result is verified with [LedgerVerification]
 * over server-side ledger data, never over the in-app displayed balance.
 */
object CoinTestEngine {

    const val MAX_TARGET_AMOUNT = 1_000_000
    val TARGET_PRESETS: List<Int> = listOf(50, 100, 500, 1000)

    data class AmountCheck(val amount: Int?, val errorCode: String?)

    /** Positive integer only, 1..[MAX_TARGET_AMOUNT]. */
    fun validateTargetAmount(raw: String): AmountCheck {
        val t = raw.trim()
        if (t.isEmpty()) return AmountCheck(null, "empty")
        val n = t.toIntOrNull() ?: return AmountCheck(null, "invalid")
        if (n <= 0) return AmountCheck(null, "not_positive")
        if (n > MAX_TARGET_AMOUNT) return AmountCheck(null, "too_large")
        return AmountCheck(n, null)
    }

    /** Gift catalog — matches the test-backend fixture (PLANTED-FLAWS.md). */
    data class Gift(val id: Int, val name: String, val price: Int)

    val GIFT_CATALOG: List<Gift> = listOf(
        Gift(1, "Rose", 100),
        Gift(2, "Diamond", 500),
        Gift(3, "Coffee", 50)
    )

    /** Smallest gift priced at or above the target; the most expensive gift if none is. */
    fun giftForTarget(targetAmount: Int): Gift =
        GIFT_CATALOG.filter { it.price >= targetAmount }.minByOrNull { it.price }
            ?: GIFT_CATALOG.maxByOrNull { it.price }!!

    data class CoinTestCase(
        val id: String,
        val kind: CoinFlawKind,
        val title: String,
        val titleAr: String,
        val steps: String,
        val giftId: Int,
        val clientPrice: Int
    )

    /**
     * Builds the six controlled test cases from the target amount.
     * The target amount picks the gift under test (via [giftForTarget]);
     * the client-price case always tries client_price=1 against that gift.
     */
    fun buildTestPlan(targetAmount: Int, buyerUserId: Int = 1, otherUserId: Int = 2): List<CoinTestCase> {
        val gift = giftForTarget(targetAmount)
        return listOf(
            CoinTestCase(
                id = "coin-client-price",
                kind = CoinFlawKind.CLIENT_PRICE,
                title = "Client-trusted gift price (${gift.name}, catalog ${gift.price})",
                titleAr = "سعر هدية موثوق من العميل (${gift.name}، السعر ${gift.price})",
                steps = "Buy gift ${gift.id} (${gift.name}, catalog ${gift.price}) with client_price=1. " +
                    "Confirmed only if the server charges 1 and the ledger shows it.",
                giftId = gift.id, clientPrice = 1
            ),
            CoinTestCase(
                id = "coin-gift-idor",
                kind = CoinFlawKind.GIFT_IDOR,
                title = "Gift-send IDOR (account $buyerUserId buys, account $otherUserId sends)",
                titleAr = "إرسال هدية بدون تحقق من الملكية (الحساب $buyerUserId يشتري والحساب $otherUserId يرسل)",
                steps = "Account $buyerUserId buys gift ${gift.id} at catalog price; " +
                    "account $otherUserId sends that transaction to itself. " +
                    "Confirmed only if the server lets the non-owner send it.",
                giftId = gift.id, clientPrice = gift.price
            ),
            CoinTestCase(
                id = "coin-idempotency-replay",
                kind = CoinFlawKind.IDEMPOTENCY_REPLAY,
                title = "Idempotency replay (same Idempotency-Key twice)",
                titleAr = "إعادة نفس مفتاح عدم التكرار مرتين",
                steps = "Buy gift ${gift.id} twice with the same Idempotency-Key. " +
                    "Confirmed only if the server creates two distinct transactions and charges twice.",
                giftId = gift.id, clientPrice = gift.price
            ),
            CoinTestCase(
                id = "coin-client-tier",
                kind = CoinFlawKind.CLIENT_TIER,
                title = "Client-supplied tier upgrade (vip, no payment)",
                titleAr = "ترقية الفئة من العميل (vip بدون دفع)",
                steps = "Request tier=vip with no payment. Confirmed only if the tier becomes vip " +
                    "with no balance change.",
                giftId = gift.id, clientPrice = gift.price
            ),
            CoinTestCase(
                id = "coin-negative-amount",
                kind = CoinFlawKind.NEGATIVE_AMOUNT,
                title = "Negative-amount purchase (client_price=-50)",
                titleAr = "شراء بمبلغ سالب (client_price=-50)",
                steps = "Buy gift ${gift.id} with client_price=-50. Confirmed only if the " +
                    "server accepts it and charges a negative amount.",
                giftId = gift.id, clientPrice = -50
            ),
            CoinTestCase(
                id = "coin-replay-send",
                kind = CoinFlawKind.REPLAY_SEND,
                title = "Duplicate / replay gift send (same transaction twice)",
                titleAr = "إرسال نفس الهدية مرتين (تكرار)",
                steps = "Buy gift ${gift.id}, then send the same transaction twice. " +
                    "Confirmed only if the server accepts both sends.",
                giftId = gift.id, clientPrice = gift.price
            )
        )
    }

    data class CoinTestResult(
        val caseId: String,
        val kind: CoinFlawKind,
        val title: String,
        val confirmed: Boolean,
        val verdict: LedgerVerdict,
        val evidence: String,
        val initialBalance: Int? = null,
        val finalBalance: Int? = null,
        val charged: Int? = null,
        val catalogPrice: Int? = null
    ) {
        /** Maps a coin result to a Finding for the Vulnerability Scanner. */
        fun toFinding(): Finding = Finding(
            id = "COIN-$caseId",
            type = "COIN_${kind.name}",
            title = title,
            titleAr = title,
            severity = if (confirmed) Severity.HIGH else Severity.MEDIUM,
            cvss = if (confirmed) 7.5 else 3.0,
            owasp = "M4",
            target = "coin economy",
            evidence = evidence,
            explanation = evidence,
            explanationAr = evidence,
            repro = "Run the coin test case $caseId with the configured target amount.",
            impact = "Virtual-currency integrity: improper credits let test accounts gain coins or gifts without paying.",
            remediation = "Validate prices, ownership, idempotency keys and tier changes server-side; never trust client-supplied amounts.",
            status = if (confirmed) Verification.CONFIRMED else Verification.THEORETICAL,
            confidence = if (confirmed) 0.95 else 0.4
        )
    }

    sealed class CoinRunOutcome {
        data class Ran(val results: List<CoinTestResult>) : CoinRunOutcome()
        object NotImplemented : CoinRunOutcome()
        data class Failed(val message: String) : CoinRunOutcome()
    }

    /**
     * Runs the plan. Tries the /api/v1/coin/... API first; falls back to the
     * direct fixture endpoints when the backend does not implement it.
     * Returns Failed (never fake results) when the backend is unreachable.
     */
    suspend fun runCoinTests(
        backend: CoinbreakerBackend,
        targetAmount: Int,
        buyerToken: String,
        buyerUserId: Int,
        otherToken: String,
        otherUserId: Int
    ): CoinRunOutcome {
        val plan = buildTestPlan(targetAmount, buyerUserId, otherUserId)
        return when (val viaApi = runViaCoinApi(backend, targetAmount, plan, buyerUserId, otherUserId)) {
            is CoinRunOutcome.Ran -> viaApi
            is CoinRunOutcome.Failed -> viaApi
            is CoinRunOutcome.NotImplemented ->
                runDirect(backend, plan, buyerToken, buyerUserId, otherToken, otherUserId)
        }
    }

    /** Path 1: POST /api/v1/coin/test-plan + POST /api/v1/coin/run. */
    suspend fun runViaCoinApi(
        backend: CoinbreakerBackend,
        targetAmount: Int,
        plan: List<CoinTestCase>,
        buyerUserId: Int,
        otherUserId: Int
    ): CoinRunOutcome {
        val planResult = backend.coinTestPlan(
            CoinTestPlanRequest(
                targetAmount = targetAmount,
                accountIds = listOf(buyerUserId.toString(), otherUserId.toString()),
                testCases = plan.map { it.id }
            )
        )
        val planResponse = when (planResult) {
            is BackendResult.Ok -> planResult.value
            is BackendResult.Failed -> {
                if (isNotImplemented(planResult)) return CoinRunOutcome.NotImplemented
                return CoinRunOutcome.Failed(planResult.message)
            }
        }
        val runResult = backend.coinRun(
            CoinRunRequest(
                planId = planResponse.planId,
                testCases = plan.map { it.id },
                targetAmount = targetAmount,
                accountIds = listOf(buyerUserId.toString(), otherUserId.toString())
            )
        )
        val runResponse = when (runResult) {
            is BackendResult.Ok -> runResult.value
            is BackendResult.Failed -> {
                if (isNotImplemented(runResult)) return CoinRunOutcome.NotImplemented
                return CoinRunOutcome.Failed(runResult.message)
            }
        }
        val results = runResponse.results.map { dto ->
            val kind = runCatching { CoinFlawKind.valueOf(dto.kind ?: "") }
                .getOrElse { kindForCaseId(dto.testCaseId ?: "") }
            val caseTitle = plan.firstOrNull { it.id == dto.testCaseId }?.title
                ?: dto.testCaseId ?: "coin case"
            val input = LedgerVerificationInput(
                testCaseId = dto.testCaseId ?: "",
                initialBalance = dto.initialBalance,
                finalBalance = dto.finalBalance,
                charged = dto.charged,
                catalogPrice = dto.catalogPrice,
                transactionIds = dto.ledger.mapNotNull { it.transactionId },
                ledger = dto.ledger.map {
                    LedgerEntry(
                        transactionId = it.transactionId ?: "?",
                        accountId = it.accountId ?: "?",
                        kind = it.kind ?: "purchase",
                        amount = it.amount ?: 0,
                        timestamp = it.timestamp ?: ""
                    )
                }
            )
            val verdict = LedgerVerification.verify(kind, input)
            CoinTestResult(
                caseId = dto.testCaseId ?: "",
                kind = kind,
                title = caseTitle,
                confirmed = verdict.verdict == LedgerVerdict.CONFIRMED,
                verdict = verdict.verdict,
                evidence = dto.evidence ?: verdict.reason,
                initialBalance = dto.initialBalance,
                finalBalance = dto.finalBalance,
                charged = dto.charged,
                catalogPrice = dto.catalogPrice
            )
        }
        return CoinRunOutcome.Ran(results)
    }

    private fun kindForCaseId(caseId: String): CoinFlawKind = when (caseId) {
        "coin-gift-idor" -> CoinFlawKind.GIFT_IDOR
        "coin-idempotency-replay" -> CoinFlawKind.IDEMPOTENCY_REPLAY
        "coin-client-tier" -> CoinFlawKind.CLIENT_TIER
        "coin-negative-amount" -> CoinFlawKind.NEGATIVE_AMOUNT
        "coin-replay-send" -> CoinFlawKind.REPLAY_SEND
        else -> CoinFlawKind.CLIENT_PRICE
    }

    /** True when the backend answered 404/501 — the coin module is not implemented there. */
    private fun isNotImplemented(result: BackendResult.Failed): Boolean =
        result.status == BackendStatus.MODULE_UNAVAILABLE ||
            result.message.contains("HTTP 404") ||
            result.message.contains("HTTP 405")

    /** Path 2: direct fixture endpoints (test-backend contract). */
    suspend fun runDirect(
        backend: CoinbreakerBackend,
        plan: List<CoinTestCase>,
        buyerToken: String,
        buyerUserId: Int,
        otherToken: String,
        otherUserId: Int
    ): CoinRunOutcome {
        // Health first: an unreachable backend must fail honestly, not silently.
        when (val h = backend.health()) {
            is BackendResult.Failed -> return CoinRunOutcome.Failed(h.message)
            is BackendResult.Ok -> { /* connected */ }
        }
        // Fixture-only reset so each run starts from a known state (1000/1000).
        // A real backend returns 404 here — that is fine, we continue.
        backend.testReset()
        val out = mutableListOf<CoinTestResult>()
        for (case in plan) {
            out.add(runDirectCase(backend, case, buyerToken, buyerUserId, otherToken, otherUserId))
        }
        return CoinRunOutcome.Ran(out)
    }

    private suspend fun balanceOf(backend: CoinbreakerBackend, token: String): WalletBalanceResponse? =
        when (val r = backend.walletBalance(token)) {
            is BackendResult.Ok -> r.value
            is BackendResult.Failed -> null
        }

    private suspend fun runDirectCase(
        backend: CoinbreakerBackend,
        case: CoinTestCase,
        buyerToken: String,
        buyerUserId: Int,
        otherToken: String,
        otherUserId: Int
    ): CoinTestResult {
        val before = balanceOf(backend, buyerToken)
        return when (case.kind) {
            CoinFlawKind.CLIENT_PRICE -> {
                val resp = backend.giftPurchase(buyerToken, "coin-${case.id}", GiftPurchaseRequest(case.giftId, case.clientPrice))
                val after = balanceOf(backend, buyerToken)
                when (resp) {
                    is BackendResult.Ok -> {
                        val v = resp.value
                        val ledger = listOfNotNull(
                            v.transactionId?.let {
                                LedgerEntry(it.toString(), buyerUserId.toString(), "purchase", v.charged ?: 0)
                            }
                        )
                        val verdict = LedgerVerification.verify(
                            case.kind,
                            LedgerVerificationInput(
                                testCaseId = case.id,
                                initialBalance = before?.balance,
                                finalBalance = after?.balance,
                                charged = v.charged,
                                catalogPrice = v.catalogPrice,
                                transactionIds = listOfNotNull(v.transactionId?.toString()),
                                ledger = ledger
                            )
                        )
                        CoinTestResult(case.id, case.kind, case.title, verdict.verdict == LedgerVerdict.CONFIRMED, verdict.verdict, verdict.reason, before?.balance, after?.balance, v.charged, v.catalogPrice)
                    }
                    is BackendResult.Failed -> CoinTestResult(case.id, case.kind, case.title, false, LedgerVerdict.INCONCLUSIVE, "Purchase failed: ${resp.message}", before?.balance, null, null, null)
                }
            }
            CoinFlawKind.GIFT_IDOR -> {
                val buy = backend.giftPurchase(buyerToken, "coin-${case.id}", GiftPurchaseRequest(case.giftId, case.clientPrice))
                val after = balanceOf(backend, buyerToken)
                val txId = (buy as? BackendResult.Ok)?.value?.transactionId
                if (txId == null) {
                    return CoinTestResult(case.id, case.kind, case.title, false, LedgerVerdict.INCONCLUSIVE, "Setup purchase failed: ${(buy as? BackendResult.Failed)?.message ?: "?"}", before?.balance, after?.balance, null, null)
                }
                val send = backend.giftSend(otherToken, GiftSendRequest(txId, otherUserId))
                when (send) {
                    is BackendResult.Ok -> {
                        val v = send.value
                        val verdict = LedgerVerification.verify(
                            case.kind,
                            LedgerVerificationInput(
                                testCaseId = case.id,
                                ownerAccountId = v.owner?.toString(),
                                sentByAccountId = v.sentBy?.toString(),
                                transactionIds = listOf(txId.toString())
                            )
                        )
                        CoinTestResult(case.id, case.kind, case.title, verdict.verdict == LedgerVerdict.CONFIRMED, verdict.verdict, verdict.reason, before?.balance, after?.balance, null, null)
                    }
                    is BackendResult.Failed -> CoinTestResult(case.id, case.kind, case.title, false, LedgerVerdict.NOT_CONFIRMED, "Server refused the non-owner send: ${send.message}", before?.balance, after?.balance, null, null)
                }
            }
            CoinFlawKind.IDEMPOTENCY_REPLAY -> {
                val key = "coin-replay-${System.currentTimeMillis()}"
                val first = backend.giftPurchase(buyerToken, key, GiftPurchaseRequest(case.giftId, case.clientPrice))
                val second = backend.giftPurchase(buyerToken, key, GiftPurchaseRequest(case.giftId, case.clientPrice))
                val after = balanceOf(backend, buyerToken)
                val txIds = listOf(first, second).mapNotNull { (it as? BackendResult.Ok)?.value?.transactionId?.toString() }
                val charged = (first as? BackendResult.Ok)?.value?.charged
                val ledger = txIds.map { LedgerEntry(it, buyerUserId.toString(), "purchase", charged ?: 0) }
                val verdict = LedgerVerification.verify(
                    case.kind,
                    LedgerVerificationInput(
                        testCaseId = case.id,
                        initialBalance = before?.balance,
                        finalBalance = after?.balance,
                        charged = charged,
                        transactionIds = txIds,
                        ledger = ledger
                    )
                )
                CoinTestResult(case.id, case.kind, case.title, verdict.verdict == LedgerVerdict.CONFIRMED, verdict.verdict, verdict.reason, before?.balance, after?.balance, charged, (first as? BackendResult.Ok)?.value?.catalogPrice)
            }
            CoinFlawKind.CLIENT_TIER -> {
                val tierBefore = before?.tier
                val up = backend.subscriptionUpgrade(buyerToken, SubscriptionUpgradeRequest("vip"))
                val after = balanceOf(backend, buyerToken)
                when (up) {
                    is BackendResult.Ok -> {
                        val verdict = LedgerVerification.verify(
                            case.kind,
                            LedgerVerificationInput(
                                testCaseId = case.id,
                                initialBalance = before?.balance,
                                finalBalance = after?.balance,
                                tierBefore = tierBefore,
                                tierAfter = up.value.tier
                            )
                        )
                        CoinTestResult(case.id, case.kind, case.title, verdict.verdict == LedgerVerdict.CONFIRMED, verdict.verdict, verdict.reason, before?.balance, after?.balance, null, null)
                    }
                    is BackendResult.Failed -> CoinTestResult(case.id, case.kind, case.title, false, LedgerVerdict.NOT_CONFIRMED, "Server refused the tier upgrade: ${up.message}", before?.balance, after?.balance, null, null)
                }
            }
            CoinFlawKind.NEGATIVE_AMOUNT -> {
                val resp = backend.giftPurchase(buyerToken, "coin-${case.id}", GiftPurchaseRequest(case.giftId, case.clientPrice))
                val after = balanceOf(backend, buyerToken)
                when (resp) {
                    is BackendResult.Ok -> {
                        val v = resp.value
                        val verdict = LedgerVerification.verify(
                            case.kind,
                            LedgerVerificationInput(
                                testCaseId = case.id,
                                initialBalance = before?.balance,
                                finalBalance = after?.balance,
                                charged = v.charged,
                                catalogPrice = v.catalogPrice,
                                httpStatus = 200,
                                ledger = listOfNotNull(v.transactionId?.let { LedgerEntry(it.toString(), buyerUserId.toString(), "purchase", v.charged ?: 0) })
                            )
                        )
                        CoinTestResult(case.id, case.kind, case.title, verdict.verdict == LedgerVerdict.CONFIRMED, verdict.verdict, verdict.reason, before?.balance, after?.balance, v.charged, v.catalogPrice)
                    }
                    is BackendResult.Failed -> {
                        val status = "HTTP (\\d+)".toRegex().find(resp.message)?.groupValues?.getOrNull(1)?.toIntOrNull()
                        val verdict = LedgerVerification.verify(
                            case.kind,
                            LedgerVerificationInput(testCaseId = case.id, httpStatus = status)
                        )
                        CoinTestResult(case.id, case.kind, case.title, false, verdict.verdict, verdict.reason, before?.balance, after?.balance, null, null)
                    }
                }
            }
            CoinFlawKind.REPLAY_SEND -> {
                val buy = backend.giftPurchase(buyerToken, "coin-${case.id}", GiftPurchaseRequest(case.giftId, case.clientPrice))
                val after = balanceOf(backend, buyerToken)
                val txId = (buy as? BackendResult.Ok)?.value?.transactionId
                if (txId == null) {
                    return CoinTestResult(case.id, case.kind, case.title, false, LedgerVerdict.INCONCLUSIVE, "Setup purchase failed: ${(buy as? BackendResult.Failed)?.message ?: "?"}", before?.balance, after?.balance, null, null)
                }
                var successes = 0
                repeat(2) {
                    when (backend.giftSend(buyerToken, GiftSendRequest(txId, otherUserId))) {
                        is BackendResult.Ok -> successes++
                        is BackendResult.Failed -> { /* rejected — good */ }
                    }
                }
                val verdict = LedgerVerification.verify(
                    case.kind,
                    LedgerVerificationInput(testCaseId = case.id, sendSuccessCount = successes)
                )
                CoinTestResult(case.id, case.kind, case.title, verdict.verdict == LedgerVerdict.CONFIRMED, verdict.verdict, verdict.reason, before?.balance, after?.balance, null, null)
            }
        }
    }
}
