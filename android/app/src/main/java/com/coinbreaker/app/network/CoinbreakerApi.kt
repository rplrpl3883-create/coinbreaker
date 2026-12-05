package com.coinbreaker.app.network

import com.google.gson.Gson
import com.google.gson.annotations.SerializedName
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.ResponseBody
import retrofit2.HttpException
import retrofit2.Response
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.Multipart
import retrofit2.http.POST
import retrofit2.http.Part
import retrofit2.http.Path
import retrofit2.http.Query
import java.io.IOException
import java.util.concurrent.TimeUnit

/** Default base URL: the COINBREAKER backend on the host machine, as seen from an emulator. */
const val DEFAULT_BACKEND_URL = "http://10.0.2.2:8000"

/** Backend reachability state shown honestly in the UI — never faked. */
enum class BackendStatus { UNKNOWN, CONNECTED, NOT_CONNECTED, MODULE_UNAVAILABLE }

sealed class BackendResult<out T> {
    data class Ok<T>(val value: T) : BackendResult<T>()
    data class Failed(val status: BackendStatus, val message: String) : BackendResult<Nothing>()
}

// ---- DTOs — field names follow the LIVE backend (verified 2026-12-04
// against the FastAPI backend in ~/workspace/coinbreaker/backend/app/main.py).
// Where the contract brief differed, the live backend wins; the deviations
// are listed in android/BUILD.md. ----

data class ScopeRequest(
    @SerializedName("name") val name: String,
    @SerializedName("owner_attestation") val ownerAttestation: Boolean,
    @SerializedName("allowed_hosts") val allowedHosts: List<String>,
    @SerializedName("allowed_ips") val allowedIps: List<String> = emptyList()
)

data class ScopeResponse(
    @SerializedName("scope_id") val scopeId: String,
    @SerializedName("name") val name: String? = null,
    @SerializedName("allowed_hosts") val allowedHosts: List<String> = emptyList(),
    @SerializedName("allowed_ips") val allowedIps: List<String> = emptyList()
)

data class AssessmentRequest(
    @SerializedName("scope_id") val scopeId: String,
    // Live backend: target_type is "apk" or "api" only ("web" → HTTP 400).
    @SerializedName("target_type") val targetType: String,
    @SerializedName("target_ref") val targetRef: String
)

data class AssessmentResponse(
    @SerializedName(value = "id", alternate = ["assessment_id"]) val id: String,
    @SerializedName("scope_id") val scopeId: String? = null,
    @SerializedName("target_type") val targetType: String? = null,
    @SerializedName("target_ref") val targetRef: String? = null,
    @SerializedName("status") val status: String? = null,
    @SerializedName("created_at") val createdAt: String? = null
)

/** Live GET /findings shape: rule_id / name / file / location / explanation. */
data class FindingDto(
    @SerializedName(value = "rule_id", alternate = ["id"]) val ruleId: String? = null,
    @SerializedName(value = "name", alternate = ["title"]) val name: String? = null,
    @SerializedName("type") val type: String? = null,
    @SerializedName("severity") val severity: String? = null,
    @SerializedName("cvss") val cvss: Double? = null,
    @SerializedName("owasp") val owasp: String? = null,
    @SerializedName(value = "file", alternate = ["target"]) val file: String? = null,
    @SerializedName("location") val location: String? = null,
    @SerializedName("evidence") val evidence: String? = null,
    @SerializedName("explanation") val explanation: String? = null,
    @SerializedName("status") val status: String? = null
)

data class AssessmentDetail(
    @SerializedName(value = "id", alternate = ["assessment_id"]) val id: String,
    @SerializedName("scope_id") val scopeId: String? = null,
    @SerializedName("target_type") val targetType: String? = null,
    @SerializedName("target_ref") val targetRef: String? = null,
    @SerializedName("status") val status: String? = null,
    @SerializedName("progress") val progress: Int? = null,
    @SerializedName("findings") val findings: List<FindingDto> = emptyList()
)

data class RunTestResultDto(
    @SerializedName("module") val module: String? = null,
    @SerializedName("name") val name: String? = null,
    @SerializedName("status") val status: String? = null,
    @SerializedName("reproducible") val reproducible: Boolean? = null,
    @SerializedName("reasoning") val reasoning: String? = null
)

data class RunTestsRequest(
    @SerializedName("modules") val modules: List<String>
)

data class RunTestsResponse(
    @SerializedName("assessment_id") val assessmentId: String? = null,
    @SerializedName("status") val status: String? = null,
    @SerializedName("started") val started: Boolean? = null,
    @SerializedName("message") val message: String? = null,
    @SerializedName("results") val results: List<RunTestResultDto> = emptyList()
)

data class HealthResponse(
    @SerializedName("status") val status: String? = null,
    @SerializedName("version") val version: String? = null,
    @SerializedName("service") val service: String? = null
)

/** Live GET /api/v1/audit shape: at / actor / action / target / detail. */
data class AuditEntryDto(
    @SerializedName(value = "at", alternate = ["timestamp"]) val at: String? = null,
    @SerializedName("actor") val actor: String? = null,
    @SerializedName("action") val action: String? = null,
    @SerializedName("target") val target: String? = null,
    @SerializedName("detail") val detail: String? = null,
    @SerializedName("assessment_id") val assessmentId: String? = null
)

/** Live POST /recon/openapi takes a multipart spec FILE and returns
 *  endpoint objects (method/path/summary), not strings. */
data class ReconEndpointDto(
    @SerializedName("method") val method: String? = null,
    @SerializedName("path") val path: String? = null,
    @SerializedName("summary") val summary: String? = null
)

data class ReconResponse(
    @SerializedName("status") val status: String? = null,
    @SerializedName("endpoints") val endpoints: List<ReconEndpointDto> = emptyList(),
    @SerializedName("info") val info: String? = null,
    @SerializedName("count") val count: Int? = null,
    @SerializedName("message") val message: String? = null
)

data class AiPlanStepDto(
    @SerializedName("module") val module: String? = null,
    @SerializedName("priority") val priority: String? = null,
    @SerializedName("reason") val reason: String? = null,
    @SerializedName("finding_rule") val findingRule: String? = null,
    @SerializedName("finding_id") val findingId: String? = null
)

data class AiChainDto(
    @SerializedName("chain") val chain: String? = null,
    @SerializedName("risk") val risk: String? = null
)

data class AiPlanResponse(
    @SerializedName("assessment_id") val assessmentId: String? = null,
    @SerializedName("plan") val plan: String? = null,
    @SerializedName("summary") val summary: String? = null,
    @SerializedName("steps") val steps: List<AiPlanStepDto> = emptyList(),
    @SerializedName("chains") val chains: List<AiChainDto> = emptyList(),
    @SerializedName("retest") val retest: String? = null
)

data class AiPlanRequest(
    @SerializedName("assessment_id") val assessmentId: String
)

// ---- COINBREAKER coin-test DTOs ----

/** POST /api/v1/coin/test-plan — ask the backend to build a controlled plan. */
data class CoinTestPlanRequest(
    @SerializedName("target_amount") val targetAmount: Int,
    @SerializedName("account_ids") val accountIds: List<String> = emptyList(),
    @SerializedName("test_cases") val testCases: List<String> = emptyList()
)

data class CoinTestPlanCaseDto(
    @SerializedName("id") val id: String,
    @SerializedName("kind") val kind: String? = null,
    @SerializedName("title") val title: String? = null,
    @SerializedName("steps") val steps: String? = null,
    @SerializedName("params") val params: Map<String, String> = emptyMap()
)

data class CoinTestPlanResponse(
    @SerializedName("plan_id") val planId: String? = null,
    @SerializedName("target_amount") val targetAmount: Int? = null,
    @SerializedName("test_cases") val testCases: List<CoinTestPlanCaseDto> = emptyList()
)

/** POST /api/v1/coin/run — run a plan (or named cases) on the backend. */
data class CoinRunRequest(
    @SerializedName("plan_id") val planId: String? = null,
    @SerializedName("test_cases") val testCases: List<String> = emptyList(),
    @SerializedName("target_amount") val targetAmount: Int? = null,
    @SerializedName("account_ids") val accountIds: List<String> = emptyList()
)

data class CoinLedgerEntryDto(
    @SerializedName("transaction_id") val transactionId: String? = null,
    @SerializedName("account_id") val accountId: String? = null,
    @SerializedName("kind") val kind: String? = null,
    @SerializedName("amount") val amount: Int? = null,
    @SerializedName("timestamp") val timestamp: String? = null
)

data class CoinRunResultDto(
    @SerializedName("test_case_id") val testCaseId: String? = null,
    @SerializedName("kind") val kind: String? = null,
    @SerializedName("status") val status: String? = null,
    @SerializedName("confirmed") val confirmed: Boolean? = null,
    @SerializedName("evidence") val evidence: String? = null,
    @SerializedName("initial_balance") val initialBalance: Int? = null,
    @SerializedName("final_balance") val finalBalance: Int? = null,
    @SerializedName("charged") val charged: Int? = null,
    @SerializedName("catalog_price") val catalogPrice: Int? = null,
    @SerializedName("ledger") val ledger: List<CoinLedgerEntryDto> = emptyList()
)

data class CoinRunResponse(
    @SerializedName("plan_id") val planId: String? = null,
    @SerializedName("status") val status: String? = null,
    @SerializedName("results") val results: List<CoinRunResultDto> = emptyList()
)

// ---- Direct coin endpoints (test-backend fixture contract) ----

data class WalletBalanceResponse(
    @SerializedName("user_id") val userId: Int? = null,
    @SerializedName("balance") val balance: Int? = null,
    @SerializedName("tier") val tier: String? = null
)

data class GiftPurchaseRequest(
    @SerializedName("gift_id") val giftId: Int,
    @SerializedName("client_price") val clientPrice: Int
)

data class GiftPurchaseResponse(
    @SerializedName("transaction_id") val transactionId: Int? = null,
    @SerializedName("gift_id") val giftId: Int? = null,
    @SerializedName("charged") val charged: Int? = null,
    @SerializedName("catalog_price") val catalogPrice: Int? = null,
    @SerializedName("balance") val balance: Int? = null
)

data class GiftSendRequest(
    @SerializedName("transaction_id") val transactionId: Int,
    @SerializedName("to_user_id") val toUserId: Int
)

data class GiftSendResponse(
    @SerializedName("transaction_id") val transactionId: Int? = null,
    @SerializedName("owner") val owner: Int? = null,
    @SerializedName("sent_by") val sentBy: Int? = null,
    @SerializedName("to_user_id") val toUserId: Int? = null
)

data class SubscriptionUpgradeRequest(
    @SerializedName("tier") val tier: String
)

data class SubscriptionUpgradeResponse(
    @SerializedName("user_id") val userId: Int? = null,
    @SerializedName("tier") val tier: String? = null,
    @SerializedName("balance") val balance: Int? = null
)

data class TestResetResponse(
    @SerializedName("reset") val reset: Boolean? = null,
    @SerializedName("balances") val balances: Map<String, Int> = emptyMap()
)

/** Retrofit service — one method per endpoint in the COINBREAKER backend contract. */
interface CoinbreakerService {
    @GET("health")
    suspend fun health(): HealthResponse

    @POST("api/v1/auth/scope")
    suspend fun createScope(@Body req: ScopeRequest): ScopeResponse

    @POST("api/v1/assessments")
    suspend fun createAssessment(@Body req: AssessmentRequest): AssessmentResponse

    @Multipart
    @POST("api/v1/assessments/{id}/apk")
    suspend fun uploadApk(
        @Path("id") id: String,
        @Part file: MultipartBody.Part
    ): Response<ResponseBody>

    @GET("api/v1/assessments/{id}")
    suspend fun getAssessment(@Path("id") id: String): AssessmentDetail

    @GET("api/v1/assessments/{id}/findings")
    suspend fun getFindings(@Path("id") id: String): List<FindingDto>

    @POST("api/v1/assessments/{id}/run-tests")
    suspend fun runTests(@Path("id") id: String, @Body req: RunTestsRequest): RunTestsResponse

    @POST("api/v1/assessments/{id}/stop")
    suspend fun stopAssessment(@Path("id") id: String): Response<ResponseBody>

    @GET("api/v1/assessments/{id}/report")
    suspend fun getReport(
        @Path("id") id: String,
        @Query("format") format: String
    ): Response<ResponseBody>

    @GET("api/v1/audit")
    suspend fun getAudit(): List<AuditEntryDto>

    @Multipart
    @POST("api/v1/recon/openapi")
    suspend fun reconOpenApi(
        @Query("assessment_id") assessmentId: String?,
        @Part file: MultipartBody.Part
    ): ReconResponse

    @POST("api/v1/ai/plan")
    suspend fun aiPlan(@Body req: AiPlanRequest): AiPlanResponse

    // ---- COINBREAKER coin-test API (FastAPI backend contract) ----
    @POST("api/v1/coin/test-plan")
    suspend fun coinTestPlan(@Body req: CoinTestPlanRequest): CoinTestPlanResponse

    @POST("api/v1/coin/run")
    suspend fun coinRun(@Body req: CoinRunRequest): CoinRunResponse

    // ---- Direct coin endpoints (test-backend fixture contract:
    // ~/workspace/coinbreaker/test-backend/app.py — Flask, localhost:5050).
    // Used when the backend does not implement /api/v1/coin/* (404/501).
    @POST("api/wallet/balance")
    suspend fun walletBalance(@Header("Authorization") auth: String): WalletBalanceResponse

    @POST("api/gifts/purchase")
    suspend fun giftPurchase(
        @Header("Authorization") auth: String,
        @Header("Idempotency-Key") idempotencyKey: String?,
        @Body req: GiftPurchaseRequest
    ): GiftPurchaseResponse

    @POST("api/gifts/send")
    suspend fun giftSend(
        @Header("Authorization") auth: String,
        @Body req: GiftSendRequest
    ): GiftSendResponse

    @POST("api/subscription/upgrade")
    suspend fun subscriptionUpgrade(
        @Header("Authorization") auth: String,
        @Body req: SubscriptionUpgradeRequest
    ): SubscriptionUpgradeResponse

    @POST("api/test/reset")
    suspend fun testReset(): TestResetResponse
}

/** Pure Gson parsing helpers — used by unit tests against contract JSON fixtures. */
object CoinbreakerApi {
    val gson: Gson = Gson()

    fun parseScopeResponse(json: String): ScopeResponse =
        gson.fromJson(json, ScopeResponse::class.java)

    fun parseAssessmentResponse(json: String): AssessmentResponse =
        gson.fromJson(json, AssessmentResponse::class.java)

    fun parseAssessmentDetail(json: String): AssessmentDetail =
        gson.fromJson(json, AssessmentDetail::class.java)

    fun parseFindings(json: String): List<FindingDto> =
        gson.fromJson(json, Array<FindingDto>::class.java).toList()

    fun parseHealth(json: String): HealthResponse =
        gson.fromJson(json, HealthResponse::class.java)

    fun parseAiPlan(json: String): AiPlanResponse =
        gson.fromJson(json, AiPlanResponse::class.java)

    fun parseAudit(json: String): List<AuditEntryDto> =
        gson.fromJson(json, Array<AuditEntryDto>::class.java).toList()

    fun parseRecon(json: String): ReconResponse =
        gson.fromJson(json, ReconResponse::class.java)

    fun parseRunTests(json: String): RunTestsResponse =
        gson.fromJson(json, RunTestsResponse::class.java)

    fun parseCoinTestPlan(json: String): CoinTestPlanResponse =
        gson.fromJson(json, CoinTestPlanResponse::class.java)

    fun parseCoinRun(json: String): CoinRunResponse =
        gson.fromJson(json, CoinRunResponse::class.java)

    fun parseWalletBalance(json: String): WalletBalanceResponse =
        gson.fromJson(json, WalletBalanceResponse::class.java)

    fun parseGiftPurchase(json: String): GiftPurchaseResponse =
        gson.fromJson(json, GiftPurchaseResponse::class.java)

    fun parseGiftSend(json: String): GiftSendResponse =
        gson.fromJson(json, GiftSendResponse::class.java)

    fun parseSubscriptionUpgrade(json: String): SubscriptionUpgradeResponse =
        gson.fromJson(json, SubscriptionUpgradeResponse::class.java)

    fun buildService(baseUrl: String): CoinbreakerService {
        val url = baseUrl.trim().removeSuffix("/") + "/"
        val client = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .build()
        return Retrofit.Builder()
            .baseUrl(url)
            .client(client)
            .addConverterFactory(GsonConverterFactory.create(gson))
            .build()
            .create(CoinbreakerService::class.java)
    }
}

/**
 * Backend client wrapper. Every call maps transport failure to
 * NOT_CONNECTED and HTTP 501 to MODULE_UNAVAILABLE so the UI can show an
 * honest state instead of inventing data. No secrets are ever logged.
 */
class CoinbreakerBackend(baseUrl: String) {
    private val service: CoinbreakerService = CoinbreakerApi.buildService(baseUrl)

    private suspend fun <T> call(block: suspend CoinbreakerService.() -> T): BackendResult<T> {
        return try {
            BackendResult.Ok(block(service))
        } catch (e: HttpException) {
            if (e.code() == 501) {
                BackendResult.Failed(
                    BackendStatus.MODULE_UNAVAILABLE,
                    "Module not available on this backend (HTTP 501)."
                )
            } else {
                BackendResult.Failed(BackendStatus.NOT_CONNECTED, "Backend error: HTTP ${e.code()}")
            }
        } catch (e: IOException) {
            BackendResult.Failed(BackendStatus.NOT_CONNECTED, "Backend not connected: ${e.javaClass.simpleName}")
        } catch (e: Exception) {
            BackendResult.Failed(BackendStatus.NOT_CONNECTED, "Backend error: ${e.javaClass.simpleName}")
        }
    }

    suspend fun health(): BackendResult<HealthResponse> = call { health() }
    suspend fun createScope(req: ScopeRequest): BackendResult<ScopeResponse> = call { createScope(req) }
    suspend fun createAssessment(req: AssessmentRequest): BackendResult<AssessmentResponse> =
        call { createAssessment(req) }

    suspend fun getAssessment(id: String): BackendResult<AssessmentDetail> = call { getAssessment(id) }
    suspend fun getFindings(id: String): BackendResult<List<FindingDto>> = call { getFindings(id) }
    suspend fun runTests(id: String, modules: List<String>): BackendResult<RunTestsResponse> =
        call { runTests(id, RunTestsRequest(modules)) }

    suspend fun stopAssessment(id: String): BackendResult<Unit> = call {
        val resp = stopAssessment(id)
        if (!resp.isSuccessful && resp.code() == 501) throw HttpException(resp)
        Unit
    }

    suspend fun getReport(id: String, format: String): BackendResult<ByteArray> {
        return try {
            val resp = service.getReport(id, format)
            if (resp.code() == 501) {
                BackendResult.Failed(BackendStatus.MODULE_UNAVAILABLE, "Report module not available (HTTP 501).")
            } else if (!resp.isSuccessful) {
                BackendResult.Failed(BackendStatus.NOT_CONNECTED, "Backend error: HTTP ${resp.code()}")
            } else {
                BackendResult.Ok(resp.body()?.bytes() ?: ByteArray(0))
            }
        } catch (e: IOException) {
            BackendResult.Failed(BackendStatus.NOT_CONNECTED, "Backend not connected: ${e.javaClass.simpleName}")
        }
    }

    suspend fun getAudit(): BackendResult<List<AuditEntryDto>> = call { getAudit() }

    /** POST /api/v1/recon/openapi — multipart upload of an OpenAPI spec file. */
    suspend fun reconOpenApi(assessmentId: String?, fileName: String, bytes: ByteArray): BackendResult<ReconResponse> {
        return try {
            val part = MultipartBody.Part.createFormData(
                "file", fileName,
                bytes.toRequestBody("application/octet-stream".toMediaType())
            )
            BackendResult.Ok(service.reconOpenApi(assessmentId, part))
        } catch (e: HttpException) {
            if (e.code() == 501) {
                BackendResult.Failed(BackendStatus.MODULE_UNAVAILABLE, "Recon module not available (HTTP 501).")
            } else {
                BackendResult.Failed(BackendStatus.NOT_CONNECTED, "Backend error: HTTP ${e.code()}")
            }
        } catch (e: IOException) {
            BackendResult.Failed(BackendStatus.NOT_CONNECTED, "Backend not connected: ${e.javaClass.simpleName}")
        }
    }

    suspend fun aiPlan(assessmentId: String): BackendResult<AiPlanResponse> =
        call { aiPlan(AiPlanRequest(assessmentId)) }

    // ---- Coin-test API (FastAPI backend contract) ----

    /** POST /api/v1/coin/test-plan — returns a plan_id + the cases to run. */
    suspend fun coinTestPlan(req: CoinTestPlanRequest): BackendResult<CoinTestPlanResponse> =
        call { coinTestPlan(req) }

    /** POST /api/v1/coin/run — runs a plan and returns per-case results with ledger data. */
    suspend fun coinRun(req: CoinRunRequest): BackendResult<CoinRunResponse> =
        call { coinRun(req) }

    // ---- Direct coin endpoints (test-backend fixture contract) ----

    suspend fun walletBalance(token: String): BackendResult<WalletBalanceResponse> =
        call { walletBalance("Bearer $token") }

    suspend fun giftPurchase(
        token: String,
        idempotencyKey: String?,
        req: GiftPurchaseRequest
    ): BackendResult<GiftPurchaseResponse> =
        call { giftPurchase("Bearer $token", idempotencyKey, req) }

    suspend fun giftSend(
        token: String,
        req: GiftSendRequest
    ): BackendResult<GiftSendResponse> =
        call { giftSend("Bearer $token", req) }

    suspend fun subscriptionUpgrade(
        token: String,
        req: SubscriptionUpgradeRequest
    ): BackendResult<SubscriptionUpgradeResponse> =
        call { subscriptionUpgrade("Bearer $token", req) }

    suspend fun testReset(): BackendResult<TestResetResponse> = call { testReset() }

    suspend fun uploadApk(id: String, fileName: String, bytes: ByteArray): BackendResult<Unit> {
        return try {
            val part = MultipartBody.Part.createFormData(
                "file", fileName,
                bytes.toRequestBody("application/vnd.android.package-archive".toMediaType())
            )
            val resp = service.uploadApk(id, part)
            if (resp.code() == 501) {
                BackendResult.Failed(BackendStatus.MODULE_UNAVAILABLE, "APK upload module not available (HTTP 501).")
            } else if (!resp.isSuccessful) {
                BackendResult.Failed(BackendStatus.NOT_CONNECTED, "Backend error: HTTP ${resp.code()}")
            } else {
                BackendResult.Ok(Unit)
            }
        } catch (e: IOException) {
            BackendResult.Failed(BackendStatus.NOT_CONNECTED, "Backend not connected: ${e.javaClass.simpleName}")
        }
    }
}
