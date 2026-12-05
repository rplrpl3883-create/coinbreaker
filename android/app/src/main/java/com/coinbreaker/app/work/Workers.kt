package com.coinbreaker.app.work

import android.content.Context
import android.net.Uri
import androidx.work.CoroutineWorker
import androidx.work.Data
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import com.coinbreaker.app.analysis.ApkAnalyzer
import com.coinbreaker.app.db.AppDatabase
import com.coinbreaker.app.db.AuditEntity
import com.coinbreaker.app.db.ScanEntity
import com.coinbreaker.app.model.Finding
import com.coinbreaker.app.network.CoinbreakerBackend
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

/** WorkManager keys shared by workers and the ViewModel. */
object WorkKeys {
    const val APK_URI = "apk_uri"
    const val FILE_NAME = "file_name"
    const val SCORE = "score"
    const val FINDING_COUNT = "finding_count"
    const val ERROR = "error"
    const val BASE_URL = "base_url"
    const val ASSESSMENT_ID = "assessment_id"
    const val POLL_STATUS = "poll_status"
}

/**
 * Real background APK analysis. Reads the APK via the SAF Uri, runs the
 * on-device analyzer (Engine A), stores the scan + audit row in Room and
 * returns the score / finding count in output data. The UI observes the
 * WorkInfo and reloads the scan from Room — nothing is faked.
 */
class ApkAnalysisWorker(appContext: Context, params: WorkerParameters) :
    CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val uriString = inputData.getString(WorkKeys.APK_URI) ?: return@withContext Result.failure(
            workDataOf(WorkKeys.ERROR to "No APK Uri supplied")
        )
        val fileName = inputData.getString(WorkKeys.FILE_NAME) ?: "app.apk"
        val dao = AppDatabase.get(applicationContext).dao()
        try {
            val stream = applicationContext.contentResolver.openInputStream(Uri.parse(uriString))
                ?: return@withContext Result.failure(workDataOf(WorkKeys.ERROR to "Could not open the selected file"))
            val result = stream.use { ApkAnalyzer.analyze(it, fileName) }
            dao.insertScan(
                ScanEntity(
                    targetLabel = result.targetLabel,
                    packageName = result.packageName,
                    score = result.score,
                    critical = result.critical,
                    high = result.high,
                    medium = result.medium,
                    low = result.low,
                    timestamp = result.timestamp,
                    findingsJson = findingsToJson(result.findings)
                )
            )
            dao.insertAudit(
                AuditEntity(
                    timestamp = System.currentTimeMillis(),
                    action = "APK analysis (background)",
                    detail = "$fileName — score ${result.score}/100, ${result.findings.size} findings " +
                        "(${result.critical} critical, ${result.high} high)"
                )
            )
            Result.success(
                workDataOf(
                    WorkKeys.SCORE to result.score,
                    WorkKeys.FINDING_COUNT to result.findings.size
                )
            )
        } catch (e: Exception) {
            Result.failure(workDataOf(WorkKeys.ERROR to (e.message ?: "Analysis failed")))
        }
    }

    companion object {
        fun findingsToJson(findings: List<Finding>): String {
            val arr = JSONArray()
            for (f in findings) {
                arr.put(
                    JSONObject()
                        .put("id", f.id).put("type", f.type).put("title", f.title)
                        .put("titleAr", f.titleAr).put("severity", f.severity.name).put("cvss", f.cvss)
                        .put("owasp", f.owasp).put("target", f.target)
                        .put("evidence", f.evidence).put("explanation", f.explanation)
                        .put("explanationAr", f.explanationAr).put("repro", f.repro)
                        .put("impact", f.impact).put("remediation", f.remediation)
                        .put("status", f.status.name)
                        .put("confidence", f.confidence)
                        .put("vulnCode", f.vulnCode).put("fixedCode", f.fixedCode)
                )
            }
            return arr.toString()
        }
    }
}

/**
 * Real background backend polling. Calls GET /api/v1/assessments/{id} once
 * and returns the backend status string in output data; the ViewModel
 * surfaces it. A 501 / unreachable backend is reported as such, never as
 * fake progress.
 */
class BackendPollWorker(appContext: Context, params: WorkerParameters) :
    CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val baseUrl = inputData.getString(WorkKeys.BASE_URL) ?: ""
        val assessmentId = inputData.getString(WorkKeys.ASSESSMENT_ID) ?: ""
        if (baseUrl.isBlank() || assessmentId.isBlank()) {
            return@withContext Result.failure(workDataOf(WorkKeys.ERROR to "Missing base URL or assessment id"))
        }
        return@withContext when (val r = CoinbreakerBackend(baseUrl).getAssessment(assessmentId)) {
            is com.coinbreaker.app.network.BackendResult.Ok ->
                Result.success(workDataOf(WorkKeys.POLL_STATUS to (r.value.status ?: "unknown")))
            is com.coinbreaker.app.network.BackendResult.Failed ->
                Result.failure(workDataOf(WorkKeys.ERROR to r.message))
        }
    }
}
