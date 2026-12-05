package com.coinbreaker.app.ui

import android.content.Intent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavController
import com.coinbreaker.app.CoinbreakerColors
import com.coinbreaker.app.CoinbreakerViewModel
import com.coinbreaker.app.T

@Composable
fun ReportsScreen(vm: CoinbreakerViewModel, nav: NavController) {
    val ctx = LocalContext.current
    val reportUri by vm.reportUri.collectAsState()
    val reportMessage by vm.reportMessage.collectAsState()
    val scan by vm.lastScan.collectAsState()
    Column(modifier = Modifier.fillMaxSize()) {
        Text(text = T("reports"), fontWeight = FontWeight.Bold, fontSize = 18.sp, color = CoinbreakerColors.TextMain)
        Text(
            text = if (scan != null) "Target: ${scan!!.targetLabel} · Score ${scan!!.score}/100 · ${scan!!.findings.size} findings"
            else T("noReportYet"),
            color = CoinbreakerColors.TextMuted,
            fontSize = 13.sp,
            modifier = Modifier.padding(top = 10.dp)
        )
        Button(
            onClick = { vm.exportReport() },
            enabled = scan != null,
            modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
            colors = ButtonDefaults.buttonColors(containerColor = CoinbreakerColors.Primary)
        ) { Text(text = T("exportHtml"), color = Color.Black) }
        if (reportMessage == "saved") {
            Text(text = T("reportSaved"), color = CoinbreakerColors.Primary, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp))
        } else if (reportMessage != null && reportMessage!!.startsWith("failed")) {
            Text(text = reportMessage!!, color = CoinbreakerColors.Critical, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp))
        }
        OutlinedButton(
            onClick = {
                val uri = reportUri ?: return@OutlinedButton
                val intent = Intent(Intent.ACTION_SEND).apply {
                    type = "text/html"
                    putExtra(Intent.EXTRA_STREAM, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                ctx.startActivity(Intent.createChooser(intent, "Share report"))
            },
            enabled = reportUri != null,
            modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
        ) { Text(text = T("shareReport")) }
        Text(text = T("downloadReport"), fontWeight = FontWeight.Bold, fontSize = 15.sp, color = CoinbreakerColors.TextMain, modifier = Modifier.padding(top = 18.dp))
        Text(text = T("reportFormat") + ": html / pdf / json", color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 4.dp))
        Row(modifier = Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            for (format in listOf("html", "pdf", "json")) {
                OutlinedButton(onClick = { vm.downloadBackendReport(format) }) { Text(text = format) }
            }
        }
        val backendMessage by vm.backendMessage.collectAsState()
        if (backendMessage != null) {
            Text(text = backendMessage!!, color = CoinbreakerColors.High, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp))
        }
    }
}
