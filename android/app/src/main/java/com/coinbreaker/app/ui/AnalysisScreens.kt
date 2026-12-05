package com.coinbreaker.app.ui

import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavController
import com.coinbreaker.app.CodeBlock
import com.coinbreaker.app.CoinbreakerColors
import com.coinbreaker.app.CoinbreakerViewModel
import com.coinbreaker.app.FindingRow
import com.coinbreaker.app.SeverityChip
import com.coinbreaker.app.T
import com.coinbreaker.app.remediation.Remediation
import com.coinbreaker.app.strings.Lang
import com.coinbreaker.app.LocalLang
import com.coinbreaker.app.navigation.CoinbreakerRoutes

@Composable
fun ApkScreen(vm: CoinbreakerViewModel, nav: NavController) {
    val ctx = LocalContext.current
    var selectedUri by remember { mutableStateOf<Uri?>(null) }
    var fileName by remember { mutableStateOf("") }
    val analyzing by vm.analyzing.collectAsState()
    val analysisError by vm.analysisError.collectAsState()
    val scan by vm.lastScan.collectAsState()
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            selectedUri = uri
            fileName = ctx.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    cursor.getString(cursor.getColumnIndexOrThrow(OpenableColumns.DISPLAY_NAME))
                } else {
                    uri.lastPathSegment ?: "app.apk"
                }
            } ?: (uri.lastPathSegment ?: "app.apk")
            vm.setPickedApk(uri, fileName)
        }
    }
    LazyColumn(modifier = Modifier.fillMaxSize()) {
        item {
            Text(text = T("apkAnalysis"), fontWeight = FontWeight.Bold, fontSize = 18.sp, color = CoinbreakerColors.TextMain)
            Text(text = T("runAnalysisHint"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp))
            Button(
                onClick = { picker.launch(arrayOf("*/*")) },
                modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
                colors = ButtonDefaults.buttonColors(containerColor = CoinbreakerColors.Surface)
            ) { Text(text = T("pickApk"), color = CoinbreakerColors.TextMain) }
            if (fileName.isNotEmpty()) {
                Text(text = fileName, color = CoinbreakerColors.Secondary, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp))
            }
            Button(
                onClick = { selectedUri?.let { vm.analyzeApk(it, fileName) } },
                enabled = selectedUri != null && !analyzing,
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                colors = ButtonDefaults.buttonColors(containerColor = CoinbreakerColors.Primary)
            ) { Text(text = T("analyze"), color = Color.Black) }
            OutlinedButton(
                onClick = { vm.uploadPickedApkToBackend() },
                enabled = selectedUri != null,
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            ) { Text(text = T("uploadToBackend")) }
            val backendMessage by vm.backendMessage.collectAsState()
            if (backendMessage != null) {
                Text(text = backendMessage!!, color = CoinbreakerColors.High, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp))
            }
            if (analyzing) {
                CircularProgressIndicator(color = CoinbreakerColors.Primary, modifier = Modifier.padding(top = 12.dp))
                Text(text = T("analyzing"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp))
            }
            if (analysisError != null) {
                Text(text = analysisError!!, color = CoinbreakerColors.Critical, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp))
            }
            if (scan != null) {
                Text(
                    text = "${T("securityScore")}: ${scan!!.score}/100 · ${T("totalFindings")}: ${scan!!.findings.size} " +
                        "(${T("critical")} ${scan!!.critical}, ${T("high")} ${scan!!.high}, ${T("medium")} ${scan!!.medium}, ${T("low")} ${scan!!.low})",
                    color = CoinbreakerColors.TextMain,
                    fontWeight = FontWeight.Bold,
                    fontSize = 14.sp,
                    modifier = Modifier.padding(top = 12.dp, bottom = 4.dp)
                )
            }
        }
        val findings = scan?.findings ?: emptyList()
        items(findings) { f ->
            FindingRow(f) {
                vm.selectFinding(f)
                nav.navigate(CoinbreakerRoutes.DETAIL)
            }
        }
        if (scan != null && findings.isEmpty()) {
            item { Text(text = T("noFindings"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp) }
        }
    }
}

@Composable
fun FindingDetailScreen(vm: CoinbreakerViewModel, nav: NavController) {
    val f by vm.selectedFinding.collectAsState()
    if (f == null) {
        Text(text = T("noFindings"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp)
        return
    }
    val finding = f!!
    val lang = LocalLang.current
    val snippet = Remediation.forType(finding.type)
    LazyColumn(modifier = Modifier.fillMaxSize()) {
        item {
            SeverityChip(finding.severity)
            Text(
                text = if (lang == Lang.AR) finding.titleAr else finding.title,
                color = CoinbreakerColors.TextMain,
                fontWeight = FontWeight.Bold,
                fontSize = 18.sp,
                modifier = Modifier.padding(top = 10.dp)
            )
            Text(
                text = "${T("cvss")} ${finding.cvss} · ${T("owasp")} ${finding.owasp} · ${T("status")}: ${finding.status}",
                color = CoinbreakerColors.TextMuted,
                fontSize = 13.sp,
                modifier = Modifier.padding(top = 4.dp)
            )
            Text(text = finding.target, color = CoinbreakerColors.Secondary, fontSize = 13.sp, modifier = Modifier.padding(top = 4.dp))
            Text(text = T("evidence"), color = CoinbreakerColors.TextMain, fontWeight = FontWeight.Bold, fontSize = 14.sp, modifier = Modifier.padding(top = 14.dp))
            Text(text = finding.evidence, color = CoinbreakerColors.TextMain, fontSize = 13.sp)
            Text(text = T("explanation"), color = CoinbreakerColors.TextMain, fontWeight = FontWeight.Bold, fontSize = 14.sp, modifier = Modifier.padding(top = 14.dp))
            Text(text = if (lang == Lang.AR) finding.explanationAr else finding.explanation, color = CoinbreakerColors.TextMain, fontSize = 13.sp)
            Text(text = T("repro"), color = CoinbreakerColors.TextMain, fontWeight = FontWeight.Bold, fontSize = 14.sp, modifier = Modifier.padding(top = 14.dp))
            Text(text = finding.repro, color = CoinbreakerColors.TextMain, fontSize = 13.sp)
            Text(text = T("impact"), color = CoinbreakerColors.TextMain, fontWeight = FontWeight.Bold, fontSize = 14.sp, modifier = Modifier.padding(top = 14.dp))
            Text(text = finding.impact, color = CoinbreakerColors.TextMain, fontSize = 13.sp)
            Text(text = T("remediation"), color = CoinbreakerColors.TextMain, fontWeight = FontWeight.Bold, fontSize = 14.sp, modifier = Modifier.padding(top = 14.dp))
            Text(text = finding.remediation, color = CoinbreakerColors.TextMain, fontSize = 13.sp)
            val vuln = finding.vulnCode.ifEmpty { snippet?.vulnerable ?: "" }
            val fixed = finding.fixedCode.ifEmpty { snippet?.fixed ?: "" }
            CodeBlock(T("vulnerableCode"), vuln)
            CodeBlock(T("fixedCode"), fixed)
        }
    }
}
