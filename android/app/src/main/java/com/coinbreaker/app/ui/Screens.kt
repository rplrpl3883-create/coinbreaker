package com.coinbreaker.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavController
import com.coinbreaker.app.CoinbreakerColors
import com.coinbreaker.app.CoinbreakerViewModel
import com.coinbreaker.app.T
import com.coinbreaker.app.navigation.CoinbreakerRoutes
import com.coinbreaker.app.network.BackendStatus
import com.coinbreaker.app.strings.Lang

@Composable
fun BackendStatusBanner(vm: CoinbreakerViewModel) {
    val status by vm.backendStatus.collectAsState()
    val message by vm.backendMessage.collectAsState()
    val url by vm.backendUrl.collectAsState()
    if (status == BackendStatus.CONNECTED) return
    Card(
        modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
        colors = CardDefaults.cardColors(
            containerColor = if (status == BackendStatus.MODULE_UNAVAILABLE) CoinbreakerColors.High else CoinbreakerColors.Critical
        )
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(
                text = when (status) {
                    BackendStatus.NOT_CONNECTED -> T("backendNotConnected")
                    BackendStatus.MODULE_UNAVAILABLE -> T("backendModuleUnavailable")
                    BackendStatus.UNKNOWN -> T("backendUnknown")
                    BackendStatus.CONNECTED -> T("backendConnected")
                },
                fontWeight = FontWeight.Bold, fontSize = 14.sp, color = Color.Black
            )
            Text(
                text = "$url${if (message != null) " — $message" else ""}",
                color = Color.Black, fontSize = 12.sp
            )
            Text(text = T("notConnectedHint"), color = Color.Black, fontSize = 12.sp)
        }
    }
}

@Composable
fun DashboardScreen(vm: CoinbreakerViewModel, nav: NavController) {
    val scan by vm.lastScan.collectAsState()
    val scans by vm.scans.collectAsState()
    val projects by vm.projects.collectAsState()
    val assessments by vm.assessments.collectAsState()
    LazyColumn(modifier = Modifier.fillMaxSize()) {
        item {
            BackendStatusBanner(vm)
            if (projects.isEmpty() && assessments.isEmpty()) {
                Card(
                    modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
                    colors = CardDefaults.cardColors(containerColor = CoinbreakerColors.High)
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Text(text = T("authRequired"), fontWeight = FontWeight.Bold, fontSize = 14.sp, color = Color.Black)
                        OutlinedButton(
                            onClick = { nav.navigate(CoinbreakerRoutes.BACKEND_CONFIG) },
                            modifier = Modifier.padding(top = 8.dp)
                        ) { Text(text = T("newAssessment")) }
                    }
                }
            }
            // Score card — only from real scans; "—" when nothing has run.
            Card(
                modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
                colors = CardDefaults.cardColors(containerColor = CoinbreakerColors.Card)
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(text = T("securityScore"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp)
                    Text(
                        text = if (scan != null) "${scan!!.score} / 100" else "— / 100",
                        color = CoinbreakerColors.Primary,
                        fontSize = 40.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(text = "${T("critical")}: ${scan?.critical ?: 0}", color = CoinbreakerColors.Critical, fontSize = 13.sp)
                        Text(text = "${T("high")}: ${scan?.high ?: 0}", color = CoinbreakerColors.High, fontSize = 13.sp)
                        Text(text = "${T("medium")}: ${scan?.medium ?: 0}", color = CoinbreakerColors.Medium, fontSize = 13.sp)
                        Text(text = "${T("low")}: ${scan?.low ?: 0}", color = CoinbreakerColors.Low, fontSize = 13.sp)
                    }
                    Text(
                        text = if (scan != null) "${T("totalFindings")}: ${scan!!.findings.size} · ${T("confirmed")}: ${scan!!.confirmed}" else T("noScansYet"),
                        color = CoinbreakerColors.TextMuted,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(top = 6.dp)
                    )
                    Text(
                        text = "${T("targets")}: ${assessments.size} · ${T("assessmentHistory")}: ${scans.size}",
                        color = CoinbreakerColors.TextMuted,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(top = 4.dp)
                    )
                }
            }
            Text(
                text = T("allScreens"),
                color = CoinbreakerColors.TextMain,
                fontWeight = FontWeight.Bold,
                fontSize = 16.sp,
                modifier = Modifier.padding(top = 12.dp, bottom = 4.dp)
            )
            for (route in CoinbreakerRoutes.all10) {
                if (route == CoinbreakerRoutes.DASHBOARD) continue
                val labelKey = CoinbreakerRoutes.titleKey[route] ?: route
                Button(
                    onClick = { nav.navigate(route) },
                    modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = CoinbreakerColors.Surface)
                ) {
                    Text(text = T(labelKey), color = CoinbreakerColors.TextMain, fontSize = 15.sp)
                }
            }
            Text(
                text = T("recentScans"),
                color = CoinbreakerColors.TextMain,
                fontWeight = FontWeight.Bold,
                fontSize = 16.sp,
                modifier = Modifier.padding(top = 12.dp, bottom = 4.dp)
            )
        }
        if (scans.isEmpty()) {
            item { Text(text = T("noScansYet"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp) }
        } else {
            items(scans.take(10)) { s ->
                Card(
                    modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    colors = CardDefaults.cardColors(containerColor = CoinbreakerColors.Card)
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Text(text = s.targetLabel, color = CoinbreakerColors.TextMain, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                        Text(
                            text = "Score ${s.score}/100 · C${s.critical} H${s.high} M${s.medium} L${s.low} · ${vm.fmtTime(s.timestamp)}",
                            color = CoinbreakerColors.TextMuted, fontSize = 12.sp
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun SettingsScreen(vm: CoinbreakerViewModel, nav: NavController) {
    val lang by vm.lang.collectAsState()
    val backendUrl by vm.backendUrl.collectAsState()
    val backendStatus by vm.backendStatus.collectAsState()
    var urlText by remember(backendUrl) { mutableStateOf(backendUrl) }
    var apiKeyText by remember { mutableStateOf("") }
    var saved by remember { mutableStateOf(false) }
    LazyColumn(modifier = Modifier.fillMaxSize()) {
        item {
            Text(text = T("language"), fontWeight = FontWeight.Bold, fontSize = 18.sp, color = CoinbreakerColors.TextMain)
            Row(modifier = Modifier.fillMaxWidth().padding(top = 12.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { vm.setLang(Lang.EN) },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (lang == Lang.EN) CoinbreakerColors.Primary else CoinbreakerColors.Surface
                    )
                ) { Text(text = T("english"), color = if (lang == Lang.EN) Color.Black else CoinbreakerColors.TextMain) }
                Button(
                    onClick = { vm.setLang(Lang.AR) },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (lang == Lang.AR) CoinbreakerColors.Primary else CoinbreakerColors.Surface
                    )
                ) { Text(text = T("arabic"), color = if (lang == Lang.AR) Color.Black else CoinbreakerColors.TextMain) }
            }
            Text(text = T("backendUrl"), fontWeight = FontWeight.Bold, fontSize = 16.sp, color = CoinbreakerColors.TextMain, modifier = Modifier.padding(top = 20.dp))
            OutlinedTextField(
                value = urlText,
                onValueChange = { urlText = it; saved = false },
                label = { Text(text = T("backendUrl")) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            )
            Text(
                text = "${T("backendStatus")}: $backendStatus",
                color = if (backendStatus == BackendStatus.CONNECTED) CoinbreakerColors.Primary else CoinbreakerColors.High,
                fontSize = 13.sp,
                modifier = Modifier.padding(top = 6.dp)
            )
            Row(modifier = Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { vm.setBackendUrl(urlText); saved = true },
                    colors = ButtonDefaults.buttonColors(containerColor = CoinbreakerColors.Primary)
                ) { Text(text = T("saveBackendUrl"), color = Color.Black) }
                OutlinedButton(onClick = { vm.checkBackendHealth() }) { Text(text = T("checkBackend")) }
            }
            if (saved) {
                Text(text = T("backendConnected"), color = CoinbreakerColors.Primary, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp))
            }
            Text(text = T("apiKey"), fontWeight = FontWeight.Bold, fontSize = 16.sp, color = CoinbreakerColors.TextMain, modifier = Modifier.padding(top = 20.dp))
            OutlinedTextField(
                value = apiKeyText,
                onValueChange = { apiKeyText = it },
                label = { Text(text = T("apiKey")) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            )
            Button(
                onClick = { vm.setApiKey(apiKeyText); apiKeyText = "" },
                enabled = apiKeyText.isNotBlank(),
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                colors = ButtonDefaults.buttonColors(containerColor = CoinbreakerColors.Primary)
            ) { Text(text = T("save"), color = Color.Black) }
            Text(text = T("backendNote"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 20.dp))
            Text(text = T("cveCheck"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 12.dp))
            Text(text = T("noDecompile"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 12.dp))
            Text(text = T("noAdb"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 12.dp))
            Text(text = "COINBREAKER 1.0.0", color = CoinbreakerColors.TextMuted, fontSize = 12.sp, modifier = Modifier.padding(top = 20.dp))
            OutlinedButton(
                onClick = { nav.navigate(CoinbreakerRoutes.LOGS) },
                modifier = Modifier.fillMaxWidth().padding(top = 12.dp)
            ) { Text(text = T("auditLog")) }
        }
    }
}
