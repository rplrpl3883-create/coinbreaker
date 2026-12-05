package com.coinbreaker.app.ui

import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavController
import com.coinbreaker.app.CoinbreakerColors
import com.coinbreaker.app.CoinbreakerViewModel
import com.coinbreaker.app.CreateAssessmentResult
import com.coinbreaker.app.FindingRow
import com.coinbreaker.app.T
import com.coinbreaker.app.model.Assessment
import com.coinbreaker.app.model.DiscoveredEndpoint
import com.coinbreaker.app.navigation.CoinbreakerRoutes
import com.coinbreaker.app.network.CoinTestEngine
import com.coinbreaker.app.verification.LedgerVerdict

@Composable
private fun ScreenTitle(text: String) {
    Text(text = text, fontWeight = FontWeight.Bold, fontSize = 18.sp, color = CoinbreakerColors.TextMain)
}

@Composable
private fun BackendMessage(vm: CoinbreakerViewModel) {
    val message by vm.backendMessage.collectAsState()
    if (message != null) {
        Text(text = message!!, color = CoinbreakerColors.High, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp))
    }
}

@Composable
private fun SelectedAssessmentCard(vm: CoinbreakerViewModel) {
    val selected by vm.selectedAssessment.collectAsState()
    Card(
        modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
        colors = CardDefaults.cardColors(containerColor = CoinbreakerColors.Card)
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(
                text = if (selected != null) "${T("selectAssessment")}: ${selected!!.name} (${selected!!.targetRef})" else T("noAssessments"),
                color = CoinbreakerColors.TextMain, fontWeight = FontWeight.Bold, fontSize = 14.sp
            )
            if (selected != null) {
                Text(
                    text = if (selected!!.isBackendLinked) "${T("backendLinked")} · ${selected!!.status}" else T("localOnly"),
                    color = if (selected!!.isBackendLinked) CoinbreakerColors.Primary else CoinbreakerColors.High,
                    fontSize = 12.sp
                )
            }
        }
    }
}

private fun operationLabelKey(operation: String): String = when (operation) {
    "wallet" -> "opWallet"
    "coin_purchase" -> "opCoinPurchase"
    "gift" -> "opGift"
    "rewards" -> "opRewards"
    "bonus" -> "opBonus"
    "transactions" -> "opTransactions"
    "auth" -> "opAuth"
    "token_refresh" -> "opTokenRefresh"
    else -> "opOther"
}

private fun sourceLabel(source: String): String = when (source) {
    DiscoveredEndpoint.SOURCE_APK_STRINGS -> "APK_STRINGS"
    DiscoveredEndpoint.SOURCE_OPENAPI_UPLOAD -> "OPENAPI_UPLOAD"
    else -> "BACKEND_RECON"
}

/** 4. Backend Configuration — assessment scope + backend URL + health check. */
@Composable
fun BackendConfigScreen(vm: CoinbreakerViewModel, nav: NavController) {
    var name by remember { mutableStateOf("") }
    var targetType by remember { mutableStateOf("apk") }
    var targetRef by remember { mutableStateOf("") }
    var hosts by remember { mutableStateOf("") }
    var attested by remember { mutableStateOf(false) }
    val errorKey by vm.createErrorKey.collectAsState()
    val outcome by vm.createOutcome.collectAsState()
    val backendUrl by vm.backendUrl.collectAsState()
    var urlText by remember(backendUrl) { mutableStateOf(backendUrl) }
    val pollStatus by vm.pollStatus.collectAsState()
    LazyColumn(modifier = Modifier.fillMaxSize()) {
        item {
            ScreenTitle(T("backendConfig"))
            BackendStatusBanner(vm)
            Text(text = T("backendConfigNote"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp))
            Text(text = T("backendUrl"), fontWeight = FontWeight.Bold, fontSize = 15.sp, color = CoinbreakerColors.TextMain, modifier = Modifier.padding(top = 16.dp))
            OutlinedTextField(
                value = urlText, onValueChange = { urlText = it },
                label = { Text(text = T("backendUrl")) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            )
            Row(modifier = Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { vm.setBackendUrl(urlText) },
                    colors = ButtonDefaults.buttonColors(containerColor = CoinbreakerColors.Primary)
                ) { Text(text = T("saveBackendUrl"), color = Color.Black) }
                OutlinedButton(onClick = { vm.checkBackendHealth() }) { Text(text = T("checkBackend")) }
            }
            Text(text = T("newAssessment"), fontWeight = FontWeight.Bold, fontSize = 15.sp, color = CoinbreakerColors.TextMain, modifier = Modifier.padding(top = 20.dp))
            OutlinedTextField(
                value = name, onValueChange = { name = it },
                label = { Text(text = T("assessmentName")) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            )
            Text(text = T("targetType"), color = CoinbreakerColors.TextMain, fontWeight = FontWeight.Bold, fontSize = 14.sp, modifier = Modifier.padding(top = 12.dp))
            Row(modifier = Modifier.fillMaxWidth().padding(top = 6.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                // Live backend accepts target_type "apk" or "api" only.
                for ((type, labelKey) in listOf("apk" to "targetApk", "api" to "targetApi")) {
                    Button(
                        onClick = { targetType = type },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (targetType == type) CoinbreakerColors.Primary else CoinbreakerColors.Surface
                        )
                    ) { Text(text = T(labelKey), color = if (targetType == type) Color.Black else CoinbreakerColors.TextMain) }
                }
            }
            OutlinedTextField(
                value = targetRef, onValueChange = { targetRef = it },
                label = { Text(text = T("targetRef")) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            )
            OutlinedTextField(
                value = hosts, onValueChange = { hosts = it },
                label = { Text(text = T("scopeHosts")) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            )
            Row(modifier = Modifier.fillMaxWidth().padding(top = 8.dp), verticalAlignment = Alignment.Top) {
                Checkbox(checked = attested, onCheckedChange = { attested = it })
                Text(text = T("attestation"), color = CoinbreakerColors.TextMain, fontSize = 13.sp, modifier = Modifier.padding(start = 4.dp, top = 10.dp))
            }
            if (errorKey != null) {
                Text(text = T(errorKey!!), color = CoinbreakerColors.Critical, fontSize = 13.sp)
            }
            Button(
                onClick = { vm.createAssessment(name, targetType, targetRef, hosts, attested) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                colors = ButtonDefaults.buttonColors(containerColor = CoinbreakerColors.Primary)
            ) { Text(text = T("createAssessment"), color = Color.Black) }
            when (outcome) {
                CreateAssessmentResult.CREATED -> Text(text = T("assessmentCreated"), color = CoinbreakerColors.Primary, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp))
                CreateAssessmentResult.LOCAL_ONLY -> Text(text = T("assessmentLocalOnly"), color = CoinbreakerColors.High, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp))
                else -> {}
            }
            BackendMessage(vm)
            Row(modifier = Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { vm.pollBackendAssessment() }) { Text(text = T("pollStatus")) }
                OutlinedButton(onClick = { vm.stopBackendAssessment() }) { Text(text = T("stopTests")) }
            }
            if (pollStatus != null) {
                Text(text = "${T("pollStatus")}: $pollStatus", color = CoinbreakerColors.Secondary, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp))
            }
            SelectedAssessmentCard(vm)
            OutlinedButton(
                onClick = { nav.navigate(CoinbreakerRoutes.TEST_ACCOUNTS) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            ) { Text(text = T("testAccounts")) }
        }
    }
}

/** 5. Test Accounts — multiple test identities, attestation + scope allowlist, staging/localhost only. */
@Composable
fun TestAccountsScreen(vm: CoinbreakerViewModel, nav: NavController) {
    var name by remember { mutableStateOf("") }
    var userId by remember { mutableStateOf("") }
    var token by remember { mutableStateOf("") }
    var environment by remember { mutableStateOf("localhost") }
    var scope by remember { mutableStateOf("") }
    var attested by remember { mutableStateOf(false) }
    var projectError by remember { mutableStateOf(false) }
    val accounts by vm.testAccounts.collectAsState()
    val selected by vm.selectedTestAccount.collectAsState()
    val accountError by vm.testAccountError.collectAsState()
    val projects by vm.projects.collectAsState()
    val assessments by vm.assessments.collectAsState()
    val selectedAssessment by vm.selectedAssessment.collectAsState()
    LazyColumn(modifier = Modifier.fillMaxSize()) {
        item {
            ScreenTitle(T("testAccounts"))
            BackendStatusBanner(vm)
            Text(text = T("coinNeedSecondAccount"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp))
            if (selected != null) {
                Text(
                    text = "${T("selectTestAccount")}: ${selected!!.name} (${selected!!.userId}, ${selected!!.environment})",
                    color = CoinbreakerColors.Primary, fontWeight = FontWeight.Bold, fontSize = 14.sp,
                    modifier = Modifier.padding(top = 8.dp)
                )
            }
            OutlinedTextField(
                value = name, onValueChange = { name = it },
                label = { Text(text = T("testAccountName")) },
                modifier = Modifier.fillMaxWidth().padding(top = 12.dp)
            )
            OutlinedTextField(
                value = userId, onValueChange = { userId = it },
                label = { Text(text = T("testAccountUserId")) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            )
            OutlinedTextField(
                value = token, onValueChange = { token = it },
                label = { Text(text = T("testAccountToken")) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            )
            Text(text = T("testAccountEnv"), color = CoinbreakerColors.TextMain, fontWeight = FontWeight.Bold, fontSize = 14.sp, modifier = Modifier.padding(top = 12.dp))
            Row(modifier = Modifier.fillMaxWidth().padding(top = 6.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (env in listOf("localhost", "staging")) {
                    Button(
                        onClick = { environment = env },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (environment == env) CoinbreakerColors.Primary else CoinbreakerColors.Surface
                        )
                    ) { Text(text = env, color = if (environment == env) Color.Black else CoinbreakerColors.TextMain) }
                }
            }
            Text(text = T("envProductionRefused"), color = CoinbreakerColors.High, fontSize = 12.sp, modifier = Modifier.padding(top = 6.dp))
            if (accountError != null) {
                Text(text = T(accountError!!), color = CoinbreakerColors.Critical, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp))
            }
            Button(
                onClick = {
                    if (vm.addTestAccount(name, userId, token, environment)) {
                        name = ""; userId = ""; token = ""
                    }
                },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                colors = ButtonDefaults.buttonColors(containerColor = CoinbreakerColors.Primary)
            ) { Text(text = T("addTestAccount"), color = Color.Black) }
        }
        if (accounts.isEmpty()) {
            item { Text(text = T("noTestAccounts"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp)) }
        } else {
            items(accounts) { a ->
                Card(
                    modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    colors = CardDefaults.cardColors(
                        containerColor = if (selected?.userId == a.userId) CoinbreakerColors.Surface else CoinbreakerColors.Card
                    ),
                    onClick = { vm.selectTestAccount(a) }
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Text(text = "${a.name} (id ${a.userId})", color = CoinbreakerColors.TextMain, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                        Text(text = a.environment, color = CoinbreakerColors.Secondary, fontSize = 13.sp)
                        Text(text = vm.fmtTime(a.createdAt), color = CoinbreakerColors.TextMuted, fontSize = 12.sp)
                        OutlinedButton(
                            onClick = { vm.removeTestAccount(a) },
                            modifier = Modifier.padding(top = 6.dp)
                        ) { Text(text = T("deleteTestAccount")) }
                    }
                }
            }
        }
        item {
            Text(text = T("scopeAllowlist"), fontWeight = FontWeight.Bold, fontSize = 16.sp, color = CoinbreakerColors.TextMain, modifier = Modifier.padding(top = 16.dp))
            SelectedAssessmentCard(vm)
            if (assessments.isEmpty()) {
                Text(text = T("noAssessments"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp))
            }
        }
        items(assessments) { a: Assessment ->
            Card(
                modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                colors = CardDefaults.cardColors(
                    containerColor = if (selectedAssessment?.localId == a.localId) CoinbreakerColors.Surface else CoinbreakerColors.Card
                ),
                onClick = { vm.selectAssessment(a) }
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text(text = a.name, color = CoinbreakerColors.TextMain, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                    Text(text = "${a.targetType} · ${a.targetRef}", color = CoinbreakerColors.Secondary, fontSize = 13.sp)
                    Text(text = "Scope: ${a.scopeHosts} · ${a.status}", color = CoinbreakerColors.TextMuted, fontSize = 12.sp)
                    OutlinedButton(
                        onClick = { vm.deleteAssessment(a) },
                        modifier = Modifier.padding(top = 6.dp)
                    ) { Text(text = T("deleteAssessment")) }
                }
            }
        }
        item {
            Text(text = T("projects"), fontWeight = FontWeight.Bold, fontSize = 16.sp, color = CoinbreakerColors.TextMain, modifier = Modifier.padding(top = 16.dp))
            OutlinedTextField(
                value = name, onValueChange = { name = it },
                label = { Text(text = T("projectName")) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            )
            OutlinedTextField(
                value = scope, onValueChange = { scope = it },
                label = { Text(text = T("targetScope")) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            )
            Row(modifier = Modifier.fillMaxWidth().padding(top = 8.dp), verticalAlignment = Alignment.Top) {
                Checkbox(checked = attested, onCheckedChange = { attested = it })
                Text(text = T("attestation"), color = CoinbreakerColors.TextMain, fontSize = 13.sp, modifier = Modifier.padding(start = 4.dp, top = 10.dp))
            }
            if (projectError) {
                Text(text = T("attestRequired"), color = CoinbreakerColors.Critical, fontSize = 13.sp)
            }
            Button(
                onClick = {
                    if (vm.addProject(name, scope, attested)) {
                        name = ""; scope = ""; attested = false; projectError = false
                    } else {
                        projectError = true
                    }
                },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                colors = ButtonDefaults.buttonColors(containerColor = CoinbreakerColors.Primary)
            ) { Text(text = T("createProject"), color = Color.Black) }
        }
        items(projects) { p ->
            Card(
                modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                colors = CardDefaults.cardColors(containerColor = CoinbreakerColors.Card)
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text(text = p.name, color = CoinbreakerColors.TextMain, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                    Text(text = "Scope: ${p.scope}", color = CoinbreakerColors.Secondary, fontSize = 13.sp)
                    Text(text = vm.fmtTime(p.createdAt), color = CoinbreakerColors.TextMuted, fontSize = 12.sp)
                }
            }
        }
    }
}

/** 3. API Discovery — endpoints with evidence only, grouped by operation. */
@Composable
fun ApiDiscoveryScreen(vm: CoinbreakerViewModel, nav: NavController) {
    val ctx = LocalContext.current
    var specUri by remember { mutableStateOf<android.net.Uri?>(null) }
    var specName by remember { mutableStateOf("") }
    val specPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            specUri = uri
            specName = ctx.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    cursor.getString(cursor.getColumnIndexOrThrow(OpenableColumns.DISPLAY_NAME))
                } else {
                    uri.lastPathSegment ?: "openapi.yaml"
                }
            } ?: (uri.lastPathSegment ?: "openapi.yaml")
        }
    }
    val endpoints by vm.discoveredEndpoints.collectAsState()
    val scan by vm.lastScan.collectAsState()
    LazyColumn(modifier = Modifier.fillMaxSize()) {
        item {
            ScreenTitle(T("apiDiscovery"))
            BackendStatusBanner(vm)
            Text(text = T("reconSpecHint"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp))
            Button(
                onClick = { specPicker.launch(arrayOf("*/*")) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                colors = ButtonDefaults.buttonColors(containerColor = CoinbreakerColors.Surface)
            ) { Text(text = T("pickSpec"), color = CoinbreakerColors.TextMain) }
            if (specName.isNotEmpty()) {
                Text(text = specName, color = CoinbreakerColors.Secondary, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp))
            }
            Button(
                onClick = { specUri?.let { vm.uploadOpenApiSpec(it, specName) } },
                enabled = specUri != null,
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                colors = ButtonDefaults.buttonColors(containerColor = CoinbreakerColors.Primary)
            ) { Text(text = T("uploadSpec"), color = Color.Black) }
            BackendMessage(vm)
            OutlinedButton(
                onClick = { vm.refreshDiscoveredEndpoints() },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            ) { Text(text = T("apiEndpoints")) }
            if (scan == null) {
                Text(text = T("noScansYet"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp))
            }
            Text(text = T("apiEndpoints"), fontWeight = FontWeight.Bold, fontSize = 15.sp, color = CoinbreakerColors.TextMain, modifier = Modifier.padding(top = 14.dp))
            if (endpoints.isEmpty()) {
                Text(text = T("apiNoEndpoints"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp))
            }
        }
        val grouped = endpoints.groupBy { it.operation }
        for ((operation, eps) in grouped) {
            item {
                Text(
                    text = T(operationLabelKey(operation)),
                    color = CoinbreakerColors.Primary, fontWeight = FontWeight.Bold, fontSize = 15.sp,
                    modifier = Modifier.padding(top = 12.dp)
                )
            }
            items(eps) { ep ->
                Card(
                    modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    colors = CardDefaults.cardColors(containerColor = CoinbreakerColors.Card)
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Text(text = "${ep.method} ${ep.path}", color = CoinbreakerColors.TextMain, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                        Text(text = "${T("apiSource")}: ${sourceLabel(ep.source)}", color = CoinbreakerColors.Secondary, fontSize = 12.sp)
                        if (ep.summary.isNotEmpty()) {
                            Text(text = ep.summary, color = CoinbreakerColors.TextMuted, fontSize = 12.sp, modifier = Modifier.padding(top = 2.dp))
                        }
                    }
                }
            }
        }
    }
}

/** 6. Coin Security Testing — target amount + controlled test cases + ledger-verified results. */
@Composable
fun CoinTestingScreen(vm: CoinbreakerViewModel, nav: NavController) {
    val targetAmount by vm.targetAmount.collectAsState()
    val amountError by vm.targetAmountError.collectAsState()
    val running by vm.coinRunning.collectAsState()
    val results by vm.coinResults.collectAsState()
    val coinMessage by vm.coinMessage.collectAsState()
    val accounts by vm.testAccounts.collectAsState()
    val selectedAccount by vm.selectedTestAccount.collectAsState()
    var customText by remember(targetAmount) { mutableStateOf(targetAmount.toString()) }
    val plan = remember(targetAmount) { CoinTestEngine.buildTestPlan(targetAmount) }
    val gift = remember(targetAmount) { CoinTestEngine.giftForTarget(targetAmount) }
    LazyColumn(modifier = Modifier.fillMaxSize()) {
        item {
            ScreenTitle(T("coinTesting"))
            BackendStatusBanner(vm)
            Text(text = T("coinApiNote"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp))
            Text(text = T("ledgerNote"), color = CoinbreakerColors.High, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp))
            Text(text = T("targetAmount"), fontWeight = FontWeight.Bold, fontSize = 15.sp, color = CoinbreakerColors.TextMain, modifier = Modifier.padding(top = 16.dp))
            Row(modifier = Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (preset in CoinTestEngine.TARGET_PRESETS) {
                    Button(
                        onClick = { vm.setTargetAmount(preset.toString()) },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (targetAmount == preset) CoinbreakerColors.Primary else CoinbreakerColors.Surface
                        )
                    ) { Text(text = "$preset", color = if (targetAmount == preset) Color.Black else CoinbreakerColors.TextMain) }
                }
            }
            OutlinedTextField(
                value = customText, onValueChange = { customText = it },
                label = { Text(text = T("customAmount")) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            )
            Button(
                onClick = { vm.setTargetAmount(customText) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                colors = ButtonDefaults.buttonColors(containerColor = CoinbreakerColors.Primary)
            ) { Text(text = T("save"), color = Color.Black) }
            if (amountError != null) {
                Text(text = T(amountError!!), color = CoinbreakerColors.Critical, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp))
            }
            Text(
                text = "${T("coinGiftCatalog")}: ${gift.name} (id ${gift.id}, catalog ${gift.price})",
                color = CoinbreakerColors.TextMain, fontSize = 14.sp, fontWeight = FontWeight.Bold,
                modifier = Modifier.padding(top = 12.dp)
            )
            Text(
                text = "${T("coinBuyer")}: ${selectedAccount?.name ?: "—"} · ${T("coinOther")}: ${accounts.firstOrNull { it.userId != selectedAccount?.userId }?.name ?: "—"}",
                color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 4.dp)
            )
            Text(text = T("coinResetNote"), color = CoinbreakerColors.TextMuted, fontSize = 12.sp, modifier = Modifier.padding(top = 4.dp))
            Button(
                onClick = { vm.runCoinTests() },
                enabled = !running,
                modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
                colors = ButtonDefaults.buttonColors(containerColor = CoinbreakerColors.Primary)
            ) { Text(text = T("runCoinTests"), color = Color.Black) }
            if (running) {
                CircularProgressIndicator(color = CoinbreakerColors.Primary, modifier = Modifier.padding(top = 12.dp))
                Text(text = T("coinTestsRunning"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp))
            }
            if (coinMessage != null) {
                Text(text = T(coinMessage!!), color = CoinbreakerColors.Critical, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp))
            }
            BackendMessage(vm)
            Text(text = T("coinPlan"), fontWeight = FontWeight.Bold, fontSize = 15.sp, color = CoinbreakerColors.TextMain, modifier = Modifier.padding(top = 16.dp))
            for (c in plan) {
                Text(text = "• ${c.title}", color = CoinbreakerColors.TextMain, fontSize = 13.sp, modifier = Modifier.padding(top = 4.dp))
            }
            Text(text = T("coinResults"), fontWeight = FontWeight.Bold, fontSize = 15.sp, color = CoinbreakerColors.TextMain, modifier = Modifier.padding(top = 16.dp))
            if (results.isEmpty()) {
                Text(text = T("coinNoResults"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp))
            }
        }
        items(results) { r ->
            Card(
                modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                colors = CardDefaults.cardColors(containerColor = CoinbreakerColors.Card)
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text(text = r.title, color = CoinbreakerColors.TextMain, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Text(
                        text = when (r.verdict) {
                            LedgerVerdict.CONFIRMED -> "● ${T("vulnConfirmed")}"
                            LedgerVerdict.NOT_CONFIRMED -> "○ ${T("vulnPotential")} — ${T("confirmed")}: no"
                            LedgerVerdict.INCONCLUSIVE -> "○ ${T("vulnPotential")} — inconclusive"
                        },
                        color = if (r.confirmed) CoinbreakerColors.Critical else CoinbreakerColors.TextMuted,
                        fontWeight = FontWeight.Bold, fontSize = 13.sp, modifier = Modifier.padding(top = 4.dp)
                    )
                    Text(text = r.evidence, color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 4.dp))
                    if (r.initialBalance != null && r.finalBalance != null) {
                        Text(
                            text = "balance ${r.initialBalance} → ${r.finalBalance}" +
                                (r.charged?.let { " · charged $it" } ?: "") +
                                (r.catalogPrice?.let { " · catalog $it" } ?: ""),
                            color = CoinbreakerColors.Secondary, fontSize = 12.sp, modifier = Modifier.padding(top = 4.dp)
                        )
                    }
                }
            }
        }
    }
}

/** 7. Vulnerability Scanner — findings with severity + confidence, Confirmed / Potential / Informational. */
@Composable
fun VulnScannerScreen(vm: CoinbreakerViewModel, nav: NavController) {
    val scan by vm.lastScan.collectAsState()
    val probe by vm.lastProbe.collectAsState()
    val backendFindings by vm.backendFindings.collectAsState()
    val coinFindings by vm.coinFindings.collectAsState()
    val all = (scan?.findings ?: emptyList()) + (probe?.findings ?: emptyList()) +
        backendFindings + coinFindings
    val confirmed = all.filter { it.confidenceBucket == "CONFIRMED" }
    val potential = all.filter { it.confidenceBucket == "POTENTIAL" }
    val informational = all.filter { it.confidenceBucket == "INFORMATIONAL" }
    LazyColumn(modifier = Modifier.fillMaxSize()) {
        item {
            ScreenTitle(T("vulnScanner"))
            BackendStatusBanner(vm)
            if (all.isEmpty()) {
                Text(text = T("vulnNoFindings"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 12.dp))
            } else {
                Text(
                    text = "${T("vulnConfirmed")}: ${confirmed.size} · ${T("vulnPotential")}: ${potential.size} · ${T("vulnInformational")}: ${informational.size}",
                    color = CoinbreakerColors.TextMain, fontWeight = FontWeight.Bold, fontSize = 14.sp,
                    modifier = Modifier.padding(top = 12.dp)
                )
            }
            OutlinedButton(
                onClick = { nav.navigate(CoinbreakerRoutes.APK) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            ) { Text(text = T("apkAnalysis")) }
            OutlinedButton(
                onClick = { nav.navigate(CoinbreakerRoutes.COIN_TESTING) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            ) { Text(text = T("coinTesting")) }
        }
        for ((labelKey, group) in listOf(
            "vulnConfirmed" to confirmed,
            "vulnPotential" to potential,
            "vulnInformational" to informational
        )) {
            if (group.isEmpty()) continue
            item {
                Text(
                    text = T(labelKey),
                    color = CoinbreakerColors.Primary, fontWeight = FontWeight.Bold, fontSize = 15.sp,
                    modifier = Modifier.padding(top = 14.dp)
                )
            }
            items(group) { f ->
                Column(modifier = Modifier.fillMaxWidth()) {
                    FindingRow(f) {
                        vm.selectFinding(f)
                        nav.navigate(CoinbreakerRoutes.DETAIL)
                    }
                    Text(
                        text = "${T("vulnConfidence")}: ${(f.confidence * 100).toInt()}%",
                        color = CoinbreakerColors.Secondary, fontSize = 12.sp,
                        modifier = Modifier.padding(start = 4.dp, bottom = 4.dp)
                    )
                }
            }
        }
    }
}

/** 9. Execution Logs — assessments, scans and the audit log. */
@Composable
fun ExecutionLogsScreen(vm: CoinbreakerViewModel, nav: NavController) {
    val scans by vm.scans.collectAsState()
    val assessments by vm.assessments.collectAsState()
    val log by vm.auditLog.collectAsState()
    val backendAudit by vm.backendAuditLines.collectAsState()
    LazyColumn(modifier = Modifier.fillMaxSize()) {
        item {
            ScreenTitle(T("executionLogs"))
            Text(text = T("assessmentHistory"), fontWeight = FontWeight.Bold, fontSize = 15.sp, color = CoinbreakerColors.TextMain, modifier = Modifier.padding(top = 12.dp))
        }
        if (assessments.isEmpty()) {
            item { Text(text = T("noAssessments"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp) }
        } else {
            items(assessments) { a: Assessment ->
                Card(
                    modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    colors = CardDefaults.cardColors(containerColor = CoinbreakerColors.Card),
                    onClick = { vm.selectAssessment(a) }
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Text(text = a.name, color = CoinbreakerColors.TextMain, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                        Text(text = "${a.targetType} · ${a.targetRef} · ${a.status}", color = CoinbreakerColors.TextMuted, fontSize = 12.sp)
                        Text(text = vm.fmtTime(a.createdAt), color = CoinbreakerColors.TextMuted, fontSize = 12.sp)
                    }
                }
            }
        }
        item {
            Text(text = T("recentScans"), fontWeight = FontWeight.Bold, fontSize = 15.sp, color = CoinbreakerColors.TextMain, modifier = Modifier.padding(top = 14.dp))
        }
        if (scans.isEmpty()) {
            item { Text(text = T("noScansYet"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp) }
        } else {
            items(scans.take(20)) { s ->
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
        item {
            Row(
                modifier = Modifier.fillMaxWidth().padding(top = 14.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(text = T("auditLog"), fontWeight = FontWeight.Bold, fontSize = 15.sp, color = CoinbreakerColors.TextMain)
                OutlinedButton(onClick = { vm.clearAudit() }) { Text(text = T("clearAudit")) }
            }
            OutlinedButton(
                onClick = { vm.fetchBackendAudit() },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            ) { Text(text = T("fetchBackendAudit")) }
            BackendMessage(vm)
            Text(text = T("backendAudit"), fontWeight = FontWeight.Bold, fontSize = 14.sp, color = CoinbreakerColors.TextMain, modifier = Modifier.padding(top = 10.dp))
            if (backendAudit.isEmpty()) {
                Text(text = T("noBackendAudit"), color = CoinbreakerColors.TextMuted, fontSize = 13.sp, modifier = Modifier.padding(top = 4.dp))
            } else {
                for (line in backendAudit) {
                    Text(text = line, color = CoinbreakerColors.TextMuted, fontSize = 12.sp, modifier = Modifier.padding(top = 4.dp))
                }
            }
        }
        items(log.take(50)) { e ->
            Card(
                modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                colors = CardDefaults.cardColors(containerColor = CoinbreakerColors.Card)
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text(text = e.action, color = CoinbreakerColors.TextMain, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Text(text = e.detail, color = CoinbreakerColors.TextMuted, fontSize = 13.sp)
                    Text(text = vm.fmtTime(e.timestamp), color = CoinbreakerColors.TextMuted, fontSize = 11.sp)
                }
            }
        }
    }
}
