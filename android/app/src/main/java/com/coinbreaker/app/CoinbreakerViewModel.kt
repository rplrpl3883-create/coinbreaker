package com.coinbreaker.app

import android.app.Application
import android.content.ContentValues
import android.content.Intent
import android.content.SharedPreferences
import android.net.Uri
import android.os.Environment
import android.provider.MediaStore
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.workDataOf
import com.coinbreaker.app.db.AssessmentEntity
import com.coinbreaker.app.db.AuditEntity
import com.coinbreaker.app.db.ScanEntity
import com.coinbreaker.app.model.Assessment
import com.coinbreaker.app.model.DiscoveredEndpoint
import com.coinbreaker.app.model.Finding
import com.coinbreaker.app.model.Project
import com.coinbreaker.app.model.ProbeResult
import com.coinbreaker.app.model.RedTeamReport
import com.coinbreaker.app.model.ScanResult
import com.coinbreaker.app.model.Severity
import com.coinbreaker.app.model.TestAccount
import com.coinbreaker.app.model.TestCase
import com.coinbreaker.app.model.Verification
import com.coinbreaker.app.model.operationForPath
import com.coinbreaker.app.network.AssessmentRequest
import com.coinbreaker.app.network.BackendResult
import com.coinbreaker.app.network.BackendStatus
import com.coinbreaker.app.network.CoinTestEngine
import com.coinbreaker.app.network.FindingDto
import com.coinbreaker.app.network.ScopeRequest
import com.coinbreaker.app.network.CoinbreakerBackend
import com.coinbreaker.app.verification.LedgerVerdict
import com.coinbreaker.app.redteam.RedTeamAgent
import com.coinbreaker.app.report.ReportBuilder
import com.coinbreaker.app.security.SecureStore
import com.coinbreaker.app.strings.Lang
import com.coinbreaker.app.validation.ScopeValidation
import com.coinbreaker.app.work.ApkAnalysisWorker
import com.coinbreaker.app.work.BackendPollWorker
import com.coinbreaker.app.work.WorkKeys
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class CreateAssessmentResult { CREATED, LOCAL_ONLY, INVALID }

class CoinbreakerViewModel(app: Application) : AndroidViewModel(app) {

    private val prefs: SharedPreferences =
        app.getSharedPreferences("coinbreaker", Application.MODE_PRIVATE)
    private val dao = (app as CoinbreakerApp).db.dao()
    private val prober = com.coinbreaker.app.network.Prober()
    val secureStore = SecureStore(app)

    // ---- Language ----
    private val _lang = MutableStateFlow(
        if (prefs.getString("lang", "EN") == "AR") Lang.AR else Lang.EN
    )
    val lang: StateFlow<Lang> = _lang.asStateFlow()

    fun setLang(l: Lang) {
        _lang.value = l
        prefs.edit().putString("lang", l.name).apply()
        viewModelScope.launch { audit("Language changed", l.name) }
    }

    // ---- Backend ----
    private var backend: CoinbreakerBackend = CoinbreakerBackend(secureStore.backendUrl)

    private val _backendUrl = MutableStateFlow(secureStore.backendUrl)
    val backendUrl: StateFlow<String> = _backendUrl.asStateFlow()

    private val _backendStatus = MutableStateFlow(BackendStatus.UNKNOWN)
    val backendStatus: StateFlow<BackendStatus> = _backendStatus.asStateFlow()

    private val _backendMessage = MutableStateFlow<String?>(null)
    val backendMessage: StateFlow<String?> = _backendMessage.asStateFlow()

    private val _backendHealth = MutableStateFlow<String?>(null)
    val backendHealth: StateFlow<String?> = _backendHealth.asStateFlow()

    fun setBackendUrl(url: String) {
        val clean = url.trim().removeSuffix("/")
        secureStore.backendUrl = clean
        _backendUrl.value = clean
        backend = CoinbreakerBackend(clean)
        _backendStatus.value = BackendStatus.UNKNOWN
        _backendMessage.value = null
        viewModelScope.launch { audit("Backend URL changed", clean) }
        checkBackendHealth()
    }

    fun setApiKey(key: String) {
        secureStore.apiKey = key.trim()
        viewModelScope.launch { audit("API key updated", "stored in encrypted storage") }
    }

    /** GET /health — honest connected / not-connected state, never faked. */
    fun checkBackendHealth() {
        viewModelScope.launch {
            when (val r = backend.health()) {
                is BackendResult.Ok -> {
                    _backendStatus.value = BackendStatus.CONNECTED
                    _backendHealth.value = r.value.status ?: "ok"
                    _backendMessage.value = null
                }
                is BackendResult.Failed -> {
                    _backendStatus.value = r.status
                    _backendMessage.value = r.message
                    _backendHealth.value = null
                }
            }
        }
    }

    // ---- Projects / authorization (local scopes, same rule as before) ----
    private val _projects = MutableStateFlow(loadProjects())
    val projects: StateFlow<List<Project>> = _projects.asStateFlow()

    private fun loadProjects(): List<Project> {
        val raw = prefs.getString("projects_json", "[]") ?: "[]"
        val out = mutableListOf<Project>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                out.add(
                    Project(
                        o.getString("name"), o.getString("scope"),
                        o.optBoolean("attested", true), o.optLong("createdAt", 0L)
                    )
                )
            }
        } catch (e: Exception) { /* corrupted prefs: start empty */ }
        return out
    }

    private fun saveProjects() {
        val arr = JSONArray()
        for (p in _projects.value) {
            arr.put(
                JSONObject().put("name", p.name).put("scope", p.scope)
                    .put("attested", p.attested).put("createdAt", p.createdAt)
            )
        }
        prefs.edit().putString("projects_json", arr.toString()).apply()
    }

    /** Returns false when attestation is missing or the scope is blank. */
    fun addProject(name: String, scope: String, attested: Boolean): Boolean {
        if (!attested || scope.isBlank() || name.isBlank()) return false
        val cleaned = scope.trim().removePrefix("https://").removePrefix("http://")
            .substringBefore("/").substringBefore(":")
        _projects.value = _projects.value + Project(name.trim(), cleaned, true)
        saveProjects()
        viewModelScope.launch { audit("Project created", "$name — scope $cleaned") }
        return true
    }

    fun authorizedScopes(): Set<String> = _projects.value.map { it.scope }.toSet()

    // ---- Assessments (Room-backed) ----
    val assessments: StateFlow<List<Assessment>> =
        dao.assessments().map { list ->
            list.map {
                Assessment(
                    it.id, it.backendId, it.scopeId, it.name, it.targetType,
                    it.targetRef, it.scopeHosts, it.status, it.createdAt
                )
            }
        }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    private val _selectedAssessment = MutableStateFlow<Assessment?>(null)
    val selectedAssessment: StateFlow<Assessment?> = _selectedAssessment.asStateFlow()

    fun selectAssessment(a: Assessment?) {
        _selectedAssessment.value = a
        _backendFindings.value = emptyList()
        _aiPlanText.value = null
        viewModelScope.launch { if (a != null) audit("Assessment selected", "${a.name} — ${a.targetRef}") }
    }

    fun deleteAssessment(a: Assessment) {
        viewModelScope.launch {
            dao.deleteAssessment(a.localId)
            if (_selectedAssessment.value?.localId == a.localId) _selectedAssessment.value = null
            audit("Assessment deleted", a.name)
        }
    }

    private val _createErrorKey = MutableStateFlow<String?>(null)
    val createErrorKey: StateFlow<String?> = _createErrorKey.asStateFlow()

    private val _createOutcome = MutableStateFlow<CreateAssessmentResult?>(null)
    val createOutcome: StateFlow<CreateAssessmentResult?> = _createOutcome.asStateFlow()

    /**
     * Creates an assessment. Authorization first: attestation + valid scope
     * hosts are required. When the backend is reachable, the scope and the
     * assessment are created there (POST /api/v1/auth/scope, then
     * POST /api/v1/assessments). When it is not, the assessment is saved
     * locally with status LOCAL_ONLY and the UI says so honestly.
     * The outcome is reported via [createOutcome] once the backend call
     * finishes — the synchronous return only reports validation.
     */
    fun createAssessment(
        name: String,
        targetType: String,
        targetRef: String,
        hostsRaw: String,
        attested: Boolean
    ): CreateAssessmentResult {
        val v = ScopeValidation.validateAssessment(name, targetRef, hostsRaw, attested)
        if (!v.ok) {
            _createErrorKey.value = v.errorKey
            _createOutcome.value = CreateAssessmentResult.INVALID
            return CreateAssessmentResult.INVALID
        }
        _createErrorKey.value = null
        _createOutcome.value = null
        val hosts = ScopeValidation.parseHosts(hostsRaw)
        viewModelScope.launch {
            val scopeResult = backend.createScope(
                ScopeRequest(name.trim(), true, hosts)
            )
            when (scopeResult) {
                is BackendResult.Ok -> {
                    val scopeId = scopeResult.value.scopeId
                    when (val a = backend.createAssessment(
                        AssessmentRequest(scopeId, targetType, targetRef.trim())
                    )) {
                        is BackendResult.Ok -> {
                            dao.insertAssessment(
                                AssessmentEntity(
                                    backendId = a.value.id, scopeId = scopeId,
                                    name = name.trim(), targetType = targetType,
                                    targetRef = targetRef.trim(), scopeHosts = hosts.joinToString(","),
                                    status = a.value.status ?: "ACTIVE",
                                    createdAt = System.currentTimeMillis()
                                )
                            )
                            _backendStatus.value = BackendStatus.CONNECTED
                            _backendMessage.value = null
                            _createOutcome.value = CreateAssessmentResult.CREATED
                            audit("Assessment created (backend)", "$name — ${a.value.id}")
                        }
                        is BackendResult.Failed -> {
                            _backendStatus.value = a.status
                            _backendMessage.value = a.message
                            saveLocalOnlyAssessment(name, targetType, targetRef, hosts, scopeId)
                        }
                    }
                }
                is BackendResult.Failed -> {
                    _backendStatus.value = scopeResult.status
                    _backendMessage.value = scopeResult.message
                    saveLocalOnlyAssessment(name, targetType, targetRef, hosts, null)
                }
            }
        }
        return CreateAssessmentResult.CREATED
    }

    private suspend fun saveLocalOnlyAssessment(
        name: String, targetType: String, targetRef: String, hosts: List<String>, scopeId: String?
    ) {
        dao.insertAssessment(
            AssessmentEntity(
                backendId = null, scopeId = scopeId,
                name = name.trim(), targetType = targetType,
                targetRef = targetRef.trim(), scopeHosts = hosts.joinToString(","),
                status = "LOCAL_ONLY",
                createdAt = System.currentTimeMillis()
            )
        )
        _createOutcome.value = CreateAssessmentResult.LOCAL_ONLY
        audit("Assessment created (local only — backend not connected)", name)
    }

    // ---- Scan state ----
    private val _analyzing = MutableStateFlow(false)
    val analyzing: StateFlow<Boolean> = _analyzing.asStateFlow()
    private val _analysisError = MutableStateFlow<String?>(null)
    val analysisError: StateFlow<String?> = _analysisError.asStateFlow()
    private val _lastScan = MutableStateFlow<ScanResult?>(null)
    val lastScan: StateFlow<ScanResult?> = _lastScan.asStateFlow()

    private val _probeRunning = MutableStateFlow(false)
    val probeRunning: StateFlow<Boolean> = _probeRunning.asStateFlow()
    private val _probeError = MutableStateFlow<String?>(null)
    val probeError: StateFlow<String?> = _probeError.asStateFlow()
    private val _lastProbe = MutableStateFlow<ProbeResult?>(null)
    val lastProbe: StateFlow<ProbeResult?> = _lastProbe.asStateFlow()

    private val _redTeam = MutableStateFlow<RedTeamReport?>(null)
    val redTeam: StateFlow<RedTeamReport?> = _redTeam.asStateFlow()
    private val _testCases = MutableStateFlow<List<TestCase>>(emptyList())
    val testCases: StateFlow<List<TestCase>> = _testCases.asStateFlow()

    private val _reportUri = MutableStateFlow<Uri?>(null)
    val reportUri: StateFlow<Uri?> = _reportUri.asStateFlow()
    private val _reportMessage = MutableStateFlow<String?>(null)
    val reportMessage: StateFlow<String?> = _reportMessage.asStateFlow()

    private val _selectedFinding = MutableStateFlow<Finding?>(null)
    val selectedFinding: StateFlow<Finding?> = _selectedFinding.asStateFlow()
    fun selectFinding(f: Finding?) { _selectedFinding.value = f }

    // ---- Backend-backed state ----
    private val _backendFindings = MutableStateFlow<List<Finding>>(emptyList())
    val backendFindings: StateFlow<List<Finding>> = _backendFindings.asStateFlow()

    private val _pollStatus = MutableStateFlow<String?>(null)
    val pollStatus: StateFlow<String?> = _pollStatus.asStateFlow()

    private val _aiPlanText = MutableStateFlow<String?>(null)
    val aiPlanText: StateFlow<String?> = _aiPlanText.asStateFlow()

    private val _backendAuditLines = MutableStateFlow<List<String>>(emptyList())
    val backendAuditLines: StateFlow<List<String>> = _backendAuditLines.asStateFlow()

    private val _reconEndpoints = MutableStateFlow<List<String>>(emptyList())
    val reconEndpoints: StateFlow<List<String>> = _reconEndpoints.asStateFlow()

    private val _runResults = MutableStateFlow<List<String>>(emptyList())
    val runResults: StateFlow<List<String>> = _runResults.asStateFlow()

    private val _pickedApkUri = MutableStateFlow<Uri?>(null)
    val pickedApkUri: StateFlow<Uri?> = _pickedApkUri.asStateFlow()
    private val _pickedApkName = MutableStateFlow("")
    val pickedApkName: StateFlow<String> = _pickedApkName.asStateFlow()

    fun setPickedApk(uri: Uri, fileName: String) {
        _pickedApkUri.value = uri
        _pickedApkName.value = fileName
        try {
            getApplication<Application>().contentResolver.takePersistableUriPermission(
                uri, Intent.FLAG_GRANT_READ_URI_PERMISSION
            )
        } catch (e: Exception) { /* SAF grant may already be held */ }
    }

    // ---- Room flows ----
    val scans: StateFlow<List<ScanEntity>> =
        dao.scans().stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())
    val auditLog: StateFlow<List<AuditEntity>> =
        dao.audit().stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    suspend fun audit(action: String, detail: String) {
        dao.insertAudit(AuditEntity(timestamp = System.currentTimeMillis(), action = action, detail = detail))
    }

    fun clearAudit() {
        viewModelScope.launch { dao.clearAudit() }
    }

    // ---- Engine A: APK analysis as real WorkManager background work ----
    fun analyzeApk(uri: Uri, fileName: String) {
        viewModelScope.launch {
            _analyzing.value = true
            _analysisError.value = null
            try {
                val request = OneTimeWorkRequestBuilder<ApkAnalysisWorker>()
                    .setInputData(
                        workDataOf(
                            WorkKeys.APK_URI to uri.toString(),
                            WorkKeys.FILE_NAME to fileName
                        )
                    )
                    .build()
                val wm = WorkManager.getInstance(getApplication())
                wm.enqueue(request)
                wm.getWorkInfoByIdFlow(request.id).collect { info ->
                    if (info == null) return@collect
                    when (info.state) {
                        WorkInfo.State.SUCCEEDED -> {
                            _analyzing.value = false
                            loadLatestScanFromRoom()
                            return@collect
                        }
                        WorkInfo.State.FAILED, WorkInfo.State.CANCELLED -> {
                            _analyzing.value = false
                            _analysisError.value =
                                info.outputData.getString(WorkKeys.ERROR) ?: "Analysis failed"
                            return@collect
                        }
                        else -> { /* RUNNING / ENQUEUED: keep the spinner */ }
                    }
                }
            } catch (e: Exception) {
                _analyzing.value = false
                _analysisError.value = e.message ?: "Analysis failed"
            }
        }
    }

    private suspend fun loadLatestScanFromRoom() {
        val entity = withContext(Dispatchers.IO) { dao.latestScan() } ?: return
        val findings = findingsFromJson(entity.findingsJson)
        val result = ScanResult(
            targetLabel = entity.targetLabel,
            packageName = entity.packageName,
            versionName = null,
            score = entity.score,
            findings = findings,
            timestamp = entity.timestamp
        )
        _lastScan.value = result
        refreshDiscoveredEndpoints()
        val report = RedTeamAgent.analyze(findings)
        _redTeam.value = report
        _testCases.value = report.testCases
    }

    /** Parse findings JSON written by [findingsToJson] / the worker. */
    fun findingsFromJson(json: String): List<Finding> {
        val out = mutableListOf<Finding>()
        try {
            val arr = JSONArray(json)
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                out.add(
                    Finding(
                        id = o.optString("id"), type = o.optString("type"),
                        title = o.optString("title"), titleAr = o.optString("titleAr"),
                        severity = runCatching { Severity.valueOf(o.optString("severity", "INFO")) }
                            .getOrDefault(Severity.INFO),
                        cvss = o.optDouble("cvss", 0.0), owasp = o.optString("owasp"),
                        target = o.optString("target"), evidence = o.optString("evidence"),
                        explanation = o.optString("explanation"),
                        explanationAr = o.optString("explanationAr"),
                        repro = o.optString("repro"), impact = o.optString("impact"),
                        remediation = o.optString("remediation"),
                        status = runCatching { Verification.valueOf(o.optString("status", "THEORETICAL")) }
                            .getOrDefault(Verification.THEORETICAL),
                        vulnCode = o.optString("vulnCode"), fixedCode = o.optString("fixedCode"),
                        confidence = o.optDouble("confidence", 0.5)
                    )
                )
            }
        } catch (e: Exception) { /* corrupted JSON: return what parsed */ }
        return out
    }

    /** Upload the picked APK to the backend for the selected assessment. */
    fun uploadPickedApkToBackend() {
        val assessment = _selectedAssessment.value
        val uri = _pickedApkUri.value
        if (assessment?.backendId == null || uri == null) {
            _backendMessage.value = "Pick an APK and select a backend-linked assessment first."
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val bytes = getApplication<Application>().contentResolver
                    .openInputStream(uri)?.use { it.readBytes() }
                if (bytes == null) {
                    _backendMessage.value = "Could not read the selected APK."
                    return@launch
                }
                when (val r = backend.uploadApk(assessment.backendId, _pickedApkName.value, bytes)) {
                    is BackendResult.Ok -> {
                        _backendMessage.value = null
                        audit("APK uploaded to backend", "${_pickedApkName.value} → ${assessment.backendId}")
                        fetchBackendFindings()
                    }
                    is BackendResult.Failed -> {
                        _backendStatus.value = r.status
                        _backendMessage.value = r.message
                    }
                }
            } catch (e: Exception) {
                _backendMessage.value = "Upload failed: ${e.message}"
            }
        }
    }

    /** GET /api/v1/assessments/{id}/findings — mapped to local Finding models. */
    fun fetchBackendFindings() {
        val id = _selectedAssessment.value?.backendId ?: run {
            _backendMessage.value = "Select a backend-linked assessment first."
            return
        }
        viewModelScope.launch {
            when (val r = backend.getFindings(id)) {
                is BackendResult.Ok -> {
                    _backendFindings.value = r.value.map { dto -> dto.toFinding() }
                    _backendMessage.value = null
                    audit("Backend findings fetched", "$id — ${r.value.size} findings")
                }
                is BackendResult.Failed -> {
                    _backendStatus.value = r.status
                    _backendMessage.value = r.message
                }
            }
        }
    }

    private fun FindingDto.toFinding(): Finding {
        val sev = runCatching { Severity.valueOf((severity ?: "INFO").uppercase()) }
            .getOrDefault(Severity.INFO)
        val st = runCatching { Verification.valueOf((status ?: "THEORETICAL").uppercase()) }
            .getOrDefault(Verification.THEORETICAL)
        // Live backend keys: rule_id / name / file + location / explanation.
        val targetText = listOfNotNull(file, location).joinToString(" ").ifBlank { "" }
        return Finding(
            id = ruleId ?: "B-?", type = type ?: "BACKEND",
            title = name ?: "Backend finding", titleAr = name ?: "Backend finding",
            severity = sev, cvss = cvss ?: 0.0, owasp = owasp ?: "—",
            target = targetText, evidence = evidence ?: "",
            explanation = explanation ?: "", explanationAr = "", repro = "", impact = "",
            remediation = "", status = st,
            confidence = if (st == Verification.CONFIRMED) 0.9 else 0.5
        )
    }

    // ---- COINBREAKER: test accounts (staging/localhost only) ----

    private val _testAccounts = MutableStateFlow(loadTestAccounts())
    val testAccounts: StateFlow<List<TestAccount>> = _testAccounts.asStateFlow()

    private val _selectedTestAccount = MutableStateFlow<TestAccount?>(null)
    val selectedTestAccount: StateFlow<TestAccount?> = _selectedTestAccount.asStateFlow()

    private val _testAccountError = MutableStateFlow<String?>(null)
    val testAccountError: StateFlow<String?> = _testAccountError.asStateFlow()

    private fun loadTestAccounts(): List<TestAccount> {
        val raw = prefs.getString("test_accounts_json", "[]") ?: "[]"
        val out = mutableListOf<TestAccount>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                out.add(
                    TestAccount(
                        o.getString("name"), o.getString("userId"),
                        o.optString("environment", "localhost"),
                        o.optLong("createdAt", 0L)
                    )
                )
            }
        } catch (e: Exception) { /* corrupted prefs: start empty */ }
        return out
    }

    private fun saveTestAccounts() {
        val arr = JSONArray()
        for (a in _testAccounts.value) {
            arr.put(
                JSONObject().put("name", a.name).put("userId", a.userId)
                    .put("environment", a.environment).put("createdAt", a.createdAt)
            )
        }
        prefs.edit().putString("test_accounts_json", arr.toString()).apply()
    }

    /**
     * Adds a test account. Production targets are refused outright.
     * The token is stored encrypted in SecureStore, never in this list.
     * Returns false (and sets [testAccountError]) on invalid input.
     */
    fun addTestAccount(name: String, userId: String, token: String, environment: String): Boolean {
        if (name.isBlank() || userId.isBlank() || token.isBlank()) {
            _testAccountError.value = "testAccountInvalid"
            return false
        }
        if (environment.trim().lowercase() == "production") {
            _testAccountError.value = "envProductionRefused"
            return false
        }
        val env = if (environment.trim().lowercase() == "staging") "staging" else "localhost"
        val account = TestAccount(name.trim(), userId.trim(), env)
        secureStore.setAccountToken(account.userId, token.trim())
        _testAccounts.value = _testAccounts.value.filter { it.userId != account.userId } + account
        if (_selectedTestAccount.value == null) _selectedTestAccount.value = account
        saveTestAccounts()
        _testAccountError.value = null
        viewModelScope.launch { audit("Test account added", "${account.name} (${account.userId}, ${account.environment})") }
        return true
    }

    fun selectTestAccount(a: TestAccount?) {
        _selectedTestAccount.value = a
    }

    fun removeTestAccount(a: TestAccount) {
        secureStore.clearAccountToken(a.userId)
        _testAccounts.value = _testAccounts.value.filter { it.userId != a.userId }
        if (_selectedTestAccount.value?.userId == a.userId) {
            _selectedTestAccount.value = _testAccounts.value.firstOrNull()
        }
        saveTestAccounts()
        viewModelScope.launch { audit("Test account removed", "${a.name} (${a.userId})") }
    }

    fun tokenFor(account: TestAccount): String = secureStore.getAccountToken(account.userId)

    // ---- COINBREAKER: target amount ----

    private val _targetAmount = MutableStateFlow(secureStore.targetAmount)
    val targetAmount: StateFlow<Int> = _targetAmount.asStateFlow()

    private val _targetAmountError = MutableStateFlow<String?>(null)
    val targetAmountError: StateFlow<String?> = _targetAmountError.asStateFlow()

    /** Validates and stores the target amount (positive integer only). */
    fun setTargetAmount(raw: String): Boolean {
        val check = CoinTestEngine.validateTargetAmount(raw)
        if (check.amount == null) {
            _targetAmountError.value = when (check.errorCode) {
                "empty" -> "amountEmpty"
                "too_large" -> "amountTooLarge"
                else -> "amountInvalid"
            }
            return false
        }
        _targetAmount.value = check.amount
        secureStore.targetAmount = check.amount
        _targetAmountError.value = null
        viewModelScope.launch { audit("Target amount set", check.amount.toString()) }
        return true
    }

    // ---- COINBREAKER: coin security testing ----

    private val _coinRunning = MutableStateFlow(false)
    val coinRunning: StateFlow<Boolean> = _coinRunning.asStateFlow()

    private val _coinResults = MutableStateFlow<List<CoinTestEngine.CoinTestResult>>(emptyList())
    val coinResults: StateFlow<List<CoinTestEngine.CoinTestResult>> = _coinResults.asStateFlow()

    private val _coinMessage = MutableStateFlow<String?>(null)
    val coinMessage: StateFlow<String?> = _coinMessage.asStateFlow()

    /** Coin findings (mapped from coin results) for the Vulnerability Scanner. */
    val coinFindings: StateFlow<List<Finding>> =
        _coinResults.map { list -> list.map { it.toFinding() } }
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    /**
     * Runs the six coin test cases through the backend coin-test API.
     * Requires two test accounts with tokens. When the backend is not
     * connected, [coinMessage] is set to the honest not-connected state
     * and no results are produced — never fake results.
     */
    fun runCoinTests() {
        val accounts = _testAccounts.value
        if (accounts.isEmpty()) {
            _coinMessage.value = "coinNeedAccounts"
            return
        }
        if (accounts.size < 2) {
            _coinMessage.value = "coinNeedSecondAccount"
            return
        }
        val buyer = _selectedTestAccount.value ?: accounts[0]
        val other = accounts.first { it.userId != buyer.userId }
        val buyerToken = tokenFor(buyer)
        val otherToken = tokenFor(other)
        if (buyerToken.isBlank() || otherToken.isBlank()) {
            _coinMessage.value = "coinNeedAccounts"
            return
        }
        val buyerId = buyer.userId.toIntOrNull()
        val otherId = other.userId.toIntOrNull()
        if (buyerId == null || otherId == null) {
            _coinMessage.value = "testAccountInvalid"
            return
        }
        _coinRunning.value = true
        _coinMessage.value = null
        viewModelScope.launch(Dispatchers.IO) {
            when (val outcome = CoinTestEngine.runCoinTests(
                backend, _targetAmount.value, buyerToken, buyerId, otherToken, otherId
            )) {
                is CoinTestEngine.CoinRunOutcome.Ran -> {
                    _coinResults.value = outcome.results
                    _coinMessage.value = null
                    val confirmed = outcome.results.count { it.confirmed }
                    audit("Coin tests ran", "target ${_targetAmount.value} — ${outcome.results.size} cases, $confirmed confirmed")
                }
                is CoinTestEngine.CoinRunOutcome.NotImplemented -> {
                    _coinMessage.value = "backendModuleUnavailable"
                }
                is CoinTestEngine.CoinRunOutcome.Failed -> {
                    _coinMessage.value = "coinNotConnected"
                    _backendMessage.value = outcome.message
                    _backendStatus.value = BackendStatus.NOT_CONNECTED
                }
            }
            _coinRunning.value = false
        }
    }

    // ---- COINBREAKER: API discovery ----

    private val _discoveredEndpoints = MutableStateFlow<List<DiscoveredEndpoint>>(emptyList())
    val discoveredEndpoints: StateFlow<List<DiscoveredEndpoint>> = _discoveredEndpoints.asStateFlow()

    /**
     * Rebuilds the endpoint list from evidence only:
     *  (a) HTTP endpoint findings from the on-device APK analysis, and
     *  (b) endpoints imported via the backend OpenAPI upload.
     * Nothing is invented — an endpoint appears only with its source.
     */
    fun refreshDiscoveredEndpoints() {
        val fromApk = (_lastScan.value?.findings ?: emptyList())
            .filter { it.type == "HTTP_ENDPOINT" }
            .mapNotNull { f ->
                val url = f.target.substringBefore(" ").trim()
                if (url.isBlank()) null
                else DiscoveredEndpoint(
                    method = if ("POST" in f.evidence.uppercase()) "POST" else "GET",
                    path = url,
                    operation = operationForPath(url),
                    source = DiscoveredEndpoint.SOURCE_APK_STRINGS,
                    summary = f.evidence
                )
            }
        val fromRecon = _reconEndpoints.value.mapNotNull { line ->
            // Lines look like "GET /path — summary".
            val method = line.substringBefore(" ").trim()
            val rest = line.substringAfter(" ").trim()
            if (method.isBlank() || rest.isBlank()) null
            else DiscoveredEndpoint(
                method = method,
                path = rest.substringBefore(" — ").trim(),
                operation = operationForPath(rest),
                source = DiscoveredEndpoint.SOURCE_OPENAPI_UPLOAD,
                summary = rest.substringAfter(" — ", "")
            )
        }
        val merged = (fromApk + fromRecon)
            .distinctBy { "${it.method} ${it.path}" }
            .sortedBy { it.operation }
        _discoveredEndpoints.value = merged
    }

    /** POST /api/v1/assessments/{id}/run-tests */
    fun runBackendTests(modules: List<String>) {
        val id = _selectedAssessment.value?.backendId ?: run {
            _backendMessage.value = "Select a backend-linked assessment first."
            return
        }
        if (modules.isEmpty()) {
            _backendMessage.value = "Pick at least one test module."
            return
        }
        viewModelScope.launch {
            when (val r = backend.runTests(id, modules)) {
                is BackendResult.Ok -> {
                    _backendMessage.value = null
                    _pollStatus.value = r.value.status ?: "started"
                    _runResults.value = r.value.results.map {
                        "${it.module ?: "?"} — ${it.name ?: "?"}: ${it.status ?: "?"}"
                    }
                    audit("Backend tests started", "$id — modules ${modules.joinToString(",")}")
                }
                is BackendResult.Failed -> {
                    _backendStatus.value = r.status
                    _backendMessage.value = r.message
                }
            }
        }
    }

    /** POST /api/v1/assessments/{id}/stop */
    fun stopBackendAssessment() {
        val id = _selectedAssessment.value?.backendId ?: return
        viewModelScope.launch {
            when (val r = backend.stopAssessment(id)) {
                is BackendResult.Ok -> {
                    _pollStatus.value = "stopped"
                    audit("Backend assessment stopped", id)
                }
                is BackendResult.Failed -> {
                    _backendStatus.value = r.status
                    _backendMessage.value = r.message
                }
            }
        }
    }

    /** Poll GET /api/v1/assessments/{id} as real WorkManager background work. */
    fun pollBackendAssessment() {
        val id = _selectedAssessment.value?.backendId ?: run {
            _backendMessage.value = "Select a backend-linked assessment first."
            return
        }
        viewModelScope.launch {
            try {
                val request = OneTimeWorkRequestBuilder<BackendPollWorker>()
                    .setInputData(
                        workDataOf(
                            WorkKeys.BASE_URL to _backendUrl.value,
                            WorkKeys.ASSESSMENT_ID to id
                        )
                    )
                    .build()
                val wm = WorkManager.getInstance(getApplication())
                wm.enqueue(request)
                wm.getWorkInfoByIdFlow(request.id).collect { info ->
                    if (info == null) return@collect
                    when (info.state) {
                        WorkInfo.State.SUCCEEDED -> {
                            _pollStatus.value =
                                info.outputData.getString(WorkKeys.POLL_STATUS) ?: "unknown"
                            return@collect
                        }
                        WorkInfo.State.FAILED -> {
                            _backendMessage.value =
                                info.outputData.getString(WorkKeys.ERROR) ?: "Poll failed"
                            return@collect
                        }
                        else -> {}
                    }
                }
            } catch (e: Exception) {
                _backendMessage.value = "Poll failed: ${e.message}"
            }
        }
    }

    /** GET /api/v1/assessments/{id}/report — saved to Downloads. */
    fun downloadBackendReport(format: String) {
        val id = _selectedAssessment.value?.backendId ?: run {
            _backendMessage.value = "Select a backend-linked assessment first."
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            when (val r = backend.getReport(id, format)) {
                is BackendResult.Ok -> {
                    val app = getApplication<Application>()
                    val mime = when (format) {
                        "json" -> "application/json"
                        "pdf" -> "application/pdf"
                        else -> "text/html"
                    }
                    try {
                        val values = ContentValues().apply {
                            put(MediaStore.Downloads.DISPLAY_NAME, "coinbreaker-report-$id-${System.currentTimeMillis()}.$format")
                            put(MediaStore.Downloads.MIME_TYPE, mime)
                            put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                        }
                        val uri = app.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                        if (uri != null) {
                            app.contentResolver.openOutputStream(uri)?.use { it.write(r.value) }
                            _reportUri.value = uri
                            _reportMessage.value = "saved"
                            audit("Backend report downloaded", "$id ($format)")
                        } else {
                            _reportMessage.value = "failed"
                        }
                    } catch (e: Exception) {
                        _reportMessage.value = "failed: ${e.message}"
                    }
                }
                is BackendResult.Failed -> {
                    _backendStatus.value = r.status
                    _backendMessage.value = r.message
                }
            }
        }
    }

    /** GET /api/v1/audit */
    fun fetchBackendAudit() {
        viewModelScope.launch {
            when (val r = backend.getAudit()) {
                is BackendResult.Ok -> {
                    _backendAuditLines.value = r.value.map {
                        "${it.at ?: ""} — ${it.action ?: ""}: ${it.detail ?: ""}" +
                            (it.target?.let { t -> " [$t]" } ?: "") +
                            (it.actor?.let { a -> " ($a)" } ?: "")
                    }
                    _backendMessage.value = null
                }
                is BackendResult.Failed -> {
                    _backendStatus.value = r.status
                    _backendMessage.value = r.message
                }
            }
        }
    }

    /**
     * POST /api/v1/recon/openapi — the live backend takes a multipart
     * OpenAPI spec FILE (not a JSON body), with assessment_id as a query
     * parameter. The picked file is uploaded from its SAF Uri.
     */
    fun uploadOpenApiSpec(uri: Uri, fileName: String) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val bytes = getApplication<Application>().contentResolver
                    .openInputStream(uri)?.use { it.readBytes() }
                if (bytes == null) {
                    _backendMessage.value = "Could not read the selected spec file."
                    return@launch
                }
                when (val r = backend.reconOpenApi(_selectedAssessment.value?.backendId, fileName, bytes)) {
                    is BackendResult.Ok -> {
                        _reconEndpoints.value = r.value.endpoints.map {
                            "${it.method ?: "?"} ${it.path ?: "?"}${it.summary?.let { s -> " — $s" } ?: ""}"
                        }
                        _backendMessage.value = null
                        refreshDiscoveredEndpoints()
                        audit("OpenAPI recon", "$fileName — ${r.value.endpoints.size} endpoints")
                    }
                    is BackendResult.Failed -> {
                        _backendStatus.value = r.status
                        _backendMessage.value = r.message
                    }
                }
            } catch (e: Exception) {
                _backendMessage.value = "Recon upload failed: ${e.message}"
            }
        }
    }

    /** POST /api/v1/ai/plan */
    fun requestAiPlan() {
        val id = _selectedAssessment.value?.backendId ?: run {
            _backendMessage.value = "Select a backend-linked assessment first."
            return
        }
        viewModelScope.launch {
            when (val r = backend.aiPlan(id)) {
                is BackendResult.Ok -> {
                    val lines = StringBuilder()
                    for (step in r.value.steps) {
                        lines.append("• [${step.priority ?: "?"}] ${step.module ?: "?"} — ${step.reason ?: ""}\n")
                    }
                    for (chain in r.value.chains) {
                        lines.append("\nChain: ${chain.chain ?: ""}\n${chain.risk ?: ""}\n")
                    }
                    r.value.retest?.let { lines.append("\nRetest: $it") }
                    _aiPlanText.value = lines.toString().ifBlank {
                        r.value.plan ?: r.value.summary ?: "No plan steps returned."
                    }
                    _backendMessage.value = null
                    audit("AI plan requested", id)
                }
                is BackendResult.Failed -> {
                    _backendStatus.value = r.status
                    _backendMessage.value = r.message
                }
            }
        }
    }

    // ---- Engine B ----
    fun probe(url: String, param: String) {
        viewModelScope.launch(Dispatchers.IO) {
            _probeRunning.value = true
            _probeError.value = null
            val host = prober.hostOf(url.trim())
            if (host == null) {
                _probeError.value = "Invalid URL."
                _probeRunning.value = false
                return@launch
            }
            if (!prober.isInScope(host, authorizedScopes())) {
                _probeError.value =
                    "OUT_OF_SCOPE: $host is not inside any authorized project scope."
                viewModelScope.launch { audit("Probe refused (out of scope)", host) }
                _probeRunning.value = false
                return@launch
            }
            try {
                val base = prober.probeBase(url.trim())
                val endpoint = if (param.isNotBlank()) prober.probeEndpoint(url.trim(), param.trim()) else emptyList()
                val all = base + endpoint
                val summary = "Base probe: ${base.size} findings; endpoint probe: ${endpoint.size} findings."
                _lastProbe.value = ProbeResult(url.trim(), all, summary)
                val combined = (_lastScan.value?.findings ?: emptyList()) + all
                val report = RedTeamAgent.analyze(combined)
                _redTeam.value = report
                _testCases.value = report.testCases
                audit("Live probe", "$url — ${all.size} findings ($summary)")
            } catch (e: Exception) {
                _probeError.value = e.message ?: "Probe failed"
            } finally {
                _probeRunning.value = false
            }
        }
    }

    fun markRetested(testCaseId: String) {
        _testCases.value = _testCases.value.map {
            if (it.id == testCaseId) it.copy(status = "PASSED", retested = true) else it
        }
        viewModelScope.launch { audit("Test case retested", testCaseId) }
    }

    // ---- Reports (local) ----
    fun exportReport() {
        viewModelScope.launch(Dispatchers.IO) {
            val lines = auditLog.value.map {
                "${fmtTime(it.timestamp)} — ${it.action}: ${it.detail}"
            }
            val html = ReportBuilder.buildHtml(_lastScan.value, _redTeam.value, lines)
            val app = getApplication<Application>()
            try {
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, "coinbreaker-report-${System.currentTimeMillis()}.html")
                    put(MediaStore.Downloads.MIME_TYPE, "text/html")
                    put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                }
                val uri = app.contentResolver.insert(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI, values
                )
                if (uri != null) {
                    app.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(html.toByteArray(Charsets.UTF_8))
                    }
                    _reportUri.value = uri
                    _reportMessage.value = "saved"
                    audit("Report exported", uri.toString())
                } else {
                    _reportMessage.value = "failed"
                }
            } catch (e: Exception) {
                _reportMessage.value = "failed: ${e.message}"
            }
        }
    }

    fun findingsToJson(findings: List<Finding>): String =
        ApkAnalysisWorker.findingsToJson(findings)

    fun fmtTime(ts: Long): String =
        SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date(ts))

    class Factory(private val app: Application) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            if (modelClass.isAssignableFrom(CoinbreakerViewModel::class.java)) {
                return CoinbreakerViewModel(app) as T
            }
            throw IllegalArgumentException("Unknown ViewModel class")
        }
    }
}
