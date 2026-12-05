package com.coinbreaker.app

import com.coinbreaker.app.network.CoinbreakerApi
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Contract DTO parsing — JSON fixtures shaped exactly like the backend contract. */
class ApiContractTest {

    @Test
    fun `scope response parses scope_id`() {
        val dto = CoinbreakerApi.parseScopeResponse(
            """{"scope_id":"sc-123","name":"Shop","allowed_hosts":["shop.example.com"]}"""
        )
        assertEquals("sc-123", dto.scopeId)
        assertEquals(listOf("shop.example.com"), dto.allowedHosts)
    }

    @Test
    fun `assessment response parses id and status`() {
        val dto = CoinbreakerApi.parseAssessmentResponse(
            """{"id":"as-9","scope_id":"sc-123","target_type":"apk","target_ref":"com.example.shop","status":"ACTIVE"}"""
        )
        assertEquals("as-9", dto.id)
        assertEquals("ACTIVE", dto.status)
        assertEquals("apk", dto.targetType)
    }

    @Test
    fun `assessment detail parses nested findings`() {
        // Live backend shape: rule_id / name / file / location / explanation.
        val dto = CoinbreakerApi.parseAssessmentDetail(
            """{"id":"as-9","status":"RUNNING","findings":[{"rule_id":"SECRET_GOOGLE_API_KEY","name":"Hardcoded Google API key","severity":"HIGH","cvss":7.5,"owasp":"M9","file":"classes.dex","location":"offset 12","evidence":"Pattern GOOGLE_API_KEY — 39 chars at offset 12 (value redacted)","status":"Theoretical"}]}"""
        )
        assertEquals("as-9", dto.id)
        assertEquals(1, dto.findings.size)
        assertEquals("HIGH", dto.findings[0].severity)
        assertEquals(7.5, dto.findings[0].cvss!!, 0.001)
        assertEquals("SECRET_GOOGLE_API_KEY", dto.findings[0].ruleId)
        assertEquals("Hardcoded Google API key", dto.findings[0].name)
        assertEquals("classes.dex", dto.findings[0].file)
        assertTrue(dto.findings[0].evidence!!.contains("redacted"))
    }

    @Test
    fun `findings list parses and tolerates missing optional fields`() {
        val list = CoinbreakerApi.parseFindings(
            """[{"rule_id":"F-2","name":"Exported activity","severity":"CRITICAL"},{"rule_id":"F-3","name":"Cleartext","severity":"LOW","cvss":2.1}]"""
        )
        assertEquals(2, list.size)
        assertEquals("CRITICAL", list[0].severity)
        assertEquals("F-2", list[0].ruleId)
        assertNull(list[0].cvss)
        assertEquals(2.1, list[1].cvss!!, 0.001)
    }

    @Test
    fun `health response parses`() {
        val dto = CoinbreakerApi.parseHealth("""{"status":"ok","version":"0.1.0"}""")
        assertEquals("ok", dto.status)
        assertEquals("0.1.0", dto.version)
    }

    @Test
    fun `ai plan parses steps as objects`() {
        val dto = CoinbreakerApi.parseAiPlan(
            """{"assessment_id":"as-9","steps":[{"module":"api","priority":"HIGH","reason":"Finding SECRET_GOOGLE_API_KEY (HIGH, CVSS 7.5): Hardcoded Google API key","finding_rule":"SECRET_GOOGLE_API_KEY"}],"chains":[{"chain":"weak JWT validation + broken authorization","risk":"Forged tokens give admin access."}],"retest":"Re-run the same modules after fixes."}"""
        )
        assertEquals(1, dto.steps.size)
        assertEquals("api", dto.steps[0].module)
        assertEquals("HIGH", dto.steps[0].priority)
        assertTrue(dto.steps[0].reason!!.contains("SECRET_GOOGLE_API_KEY"))
        assertEquals(1, dto.chains.size)
        assertEquals("Re-run the same modules after fixes.", dto.retest)
    }

    @Test
    fun `audit list parses live shape`() {
        val list = CoinbreakerApi.parseAudit(
            """[{"id":1,"actor":"api","action":"scope.create","target":"sc-1","detail":"name=Shop hosts=[shop.example.com]","at":"2026-12-04T02:01:04"}]"""
        )
        assertEquals(1, list.size)
        assertEquals("scope.create", list[0].action)
        assertEquals("sc-1", list[0].target)
        assertEquals("2026-12-04T02:01:04", list[0].at)
    }

    @Test
    fun `recon response parses endpoint objects`() {
        val dto = CoinbreakerApi.parseRecon(
            """{"endpoints":[{"method":"GET","path":"/health","summary":"Health check"},{"method":"POST","path":"/api/v1/auth/scope","summary":"Create scope"}],"info":"openapi","count":2}"""
        )
        assertEquals(2, dto.endpoints.size)
        assertEquals("GET", dto.endpoints[0].method)
        assertEquals("/health", dto.endpoints[0].path)
        assertEquals(2, dto.count)
    }

    @Test
    fun `run-tests response parses result list`() {
        val dto = CoinbreakerApi.parseRunTests(
            """{"assessment_id":"as-9","status":"completed","results":[{"module":"api","name":"Missing auth on /admin","status":"Confirmed","reproducible":true,"reasoning":"GET returned 200 without a token"}]}"""
        )
        assertEquals("completed", dto.status)
        assertEquals(1, dto.results.size)
        assertEquals("api", dto.results[0].module)
        assertEquals("Confirmed", dto.results[0].status)
        assertEquals(true, dto.results[0].reproducible)
    }

    @Test
    fun `coin test-plan response parses cases`() {
        val dto = CoinbreakerApi.parseCoinTestPlan(
            """{"plan_id":"plan-1","target_amount":100,"test_cases":[{"id":"coin-client-price","kind":"CLIENT_PRICE","title":"Client-trusted gift price","params":{"gift_id":"1","client_price":"1"}}]}"""
        )
        assertEquals("plan-1", dto.planId)
        assertEquals(100, dto.targetAmount)
        assertEquals(1, dto.testCases.size)
        assertEquals("coin-client-price", dto.testCases[0].id)
        assertEquals("CLIENT_PRICE", dto.testCases[0].kind)
    }

    @Test
    fun `coin run response parses results with ledger`() {
        val dto = CoinbreakerApi.parseCoinRun(
            """{"plan_id":"plan-1","status":"completed","results":[{"test_case_id":"coin-client-price","kind":"CLIENT_PRICE","status":"Confirmed","confirmed":true,"evidence":"Ledger shows charge of 1 for a gift catalog-priced at 100","initial_balance":1000,"final_balance":999,"charged":1,"catalog_price":100,"ledger":[{"transaction_id":"7","account_id":"1","kind":"purchase","amount":1}]}]}"""
        )
        assertEquals("completed", dto.status)
        assertEquals(1, dto.results.size)
        val r = dto.results[0]
        assertEquals("coin-client-price", r.testCaseId)
        assertEquals(true, r.confirmed)
        assertEquals(1, r.charged)
        assertEquals(100, r.catalogPrice)
        assertEquals(1000, r.initialBalance)
        assertEquals(999, r.finalBalance)
        assertEquals(1, r.ledger.size)
        assertEquals("7", r.ledger[0].transactionId)
        assertEquals(1, r.ledger[0].amount)
    }

    @Test
    fun `wallet balance response parses`() {
        val dto = CoinbreakerApi.parseWalletBalance(
            """{"user_id":1,"balance":999,"tier":"free"}"""
        )
        assertEquals(1, dto.userId)
        assertEquals(999, dto.balance)
        assertEquals("free", dto.tier)
    }

    @Test
    fun `gift purchase response parses charged vs catalog`() {
        val dto = CoinbreakerApi.parseGiftPurchase(
            """{"transaction_id":7,"gift_id":1,"charged":1,"catalog_price":100,"balance":999}"""
        )
        assertEquals(7, dto.transactionId)
        assertEquals(1, dto.charged)
        assertEquals(100, dto.catalogPrice)
        assertEquals(999, dto.balance)
    }

    @Test
    fun `gift send response parses owner vs sent_by`() {
        val dto = CoinbreakerApi.parseGiftSend(
            """{"transaction_id":7,"owner":1,"sent_by":2,"to_user_id":2}"""
        )
        assertEquals(1, dto.owner)
        assertEquals(2, dto.sentBy)
        assertEquals(2, dto.toUserId)
    }

    @Test
    fun `subscription upgrade response parses tier with unchanged balance`() {
        val dto = CoinbreakerApi.parseSubscriptionUpgrade(
            """{"user_id":1,"tier":"vip","balance":1000}"""
        )
        assertEquals("vip", dto.tier)
        assertEquals(1000, dto.balance)
    }
}
