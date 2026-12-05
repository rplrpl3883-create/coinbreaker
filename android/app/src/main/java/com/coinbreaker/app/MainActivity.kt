package com.coinbreaker.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.coinbreaker.app.model.Finding
import com.coinbreaker.app.model.Severity
import com.coinbreaker.app.navigation.CoinbreakerRoutes
import com.coinbreaker.app.network.BackendStatus
import com.coinbreaker.app.strings.Lang
import com.coinbreaker.app.strings.Strings
import com.coinbreaker.app.ui.ApiDiscoveryScreen
import com.coinbreaker.app.ui.ApkScreen
import com.coinbreaker.app.ui.BackendConfigScreen
import com.coinbreaker.app.ui.CoinTestingScreen
import com.coinbreaker.app.ui.DashboardScreen
import com.coinbreaker.app.ui.ExecutionLogsScreen
import com.coinbreaker.app.ui.FindingDetailScreen
import com.coinbreaker.app.ui.ReportsScreen
import com.coinbreaker.app.ui.SettingsScreen
import com.coinbreaker.app.ui.TestAccountsScreen
import com.coinbreaker.app.ui.VulnScannerScreen

val LocalLang = compositionLocalOf { Lang.EN }

@Composable
fun T(key: String): String = Strings.t(key, LocalLang.current)

/** COINBREAKER visual identity: dark purple/black backgrounds, purple
 *  primary accent, gold reserved for VIP/premium accents only,
 *  red/orange severity indicators. */
object CoinbreakerColors {
    val Bg = Color(0xFF0F0F13)
    val Surface = Color(0xFF16161C)
    val Card = Color(0xFF1E1E26)
    val Primary = Color(0xFF7C4DFF)
    val PrimaryDim = Color(0xFF5E3BEE)
    val Secondary = Color(0xFFB388FF)
    val Gold = Color(0xFFF5B82E)
    val TextMain = Color(0xFFF2EEFF)
    val TextMuted = Color(0xFF9E9EAE)
    val Critical = Color(0xFFFF3B30)
    val High = Color(0xFFFF6B00)
    val Medium = Color(0xFFFFA726)
    val Low = Color(0xFFFFCC02)
    val Info = Color(0xFF8E8E93)
}

/** Backwards-compatible alias used by the reused CyberLab screens. */
typealias CoinbreakerColorsAlias = CoinbreakerColors

fun severityColor(s: Severity): Color = when (s) {
    Severity.CRITICAL -> CoinbreakerColors.Critical
    Severity.HIGH -> CoinbreakerColors.High
    Severity.MEDIUM -> CoinbreakerColors.Medium
    Severity.LOW -> CoinbreakerColors.Low
    Severity.INFO -> CoinbreakerColors.Info
}

@Composable
fun SeverityChip(severity: Severity) {
    Box(
        modifier = Modifier
            .background(severityColor(severity), shape = androidx.compose.foundation.shape.RoundedCornerShape(12.dp))
            .padding(horizontal = 10.dp, vertical = 3.dp)
    ) {
        Text(
            text = severity.name,
            color = Color.Black,
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold
        )
    }
}

@Composable
fun FindingRow(f: Finding, onClick: () -> Unit) {
    Card(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
        colors = CardDefaults.cardColors(containerColor = CoinbreakerColors.Card)
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = if (LocalLang.current == Lang.AR) f.titleAr else f.title,
                    color = CoinbreakerColors.TextMain,
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp,
                    modifier = Modifier.weight(1f).padding(end = 8.dp)
                )
                SeverityChip(f.severity)
            }
            Text(
                text = "CVSS ${f.cvss} · ${f.owasp} · ${f.status}",
                color = CoinbreakerColors.TextMuted,
                fontSize = 12.sp,
                modifier = Modifier.padding(top = 4.dp)
            )
            Text(
                text = f.target,
                color = CoinbreakerColors.Secondary,
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace
            )
        }
    }
}

@Composable
fun CodeBlock(label: String, code: String) {
    if (code.isEmpty()) return
    Text(
        text = label,
        color = CoinbreakerColors.TextMain,
        fontWeight = FontWeight.Bold,
        fontSize = 14.sp,
        modifier = Modifier.padding(top = 12.dp, bottom = 4.dp)
    )
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .background(Color(0xFF1A1626), shape = androidx.compose.foundation.shape.RoundedCornerShape(8.dp))
            .padding(10.dp)
    ) {
        Text(text = code, color = CoinbreakerColors.TextMain, fontFamily = FontFamily.Monospace, fontSize = 13.sp)
    }
}

class MainActivity : ComponentActivity() {

    private val vm: CoinbreakerViewModel by viewModels { CoinbreakerViewModel.Factory(application) }

    @OptIn(ExperimentalMaterial3Api::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val lang by vm.lang.collectAsState()
            val backendStatus by vm.backendStatus.collectAsState()
            CompositionLocalProvider(
                LocalLang provides lang,
                LocalLayoutDirection provides if (lang == Lang.AR) LayoutDirection.Rtl else LayoutDirection.Ltr
            ) {
                MaterialTheme(
                    colorScheme = darkColorScheme(
                        primary = CoinbreakerColors.Primary,
                        secondary = CoinbreakerColors.Secondary,
                        background = CoinbreakerColors.Bg,
                        surface = CoinbreakerColors.Surface,
                        onBackground = CoinbreakerColors.TextMain,
                        onSurface = CoinbreakerColors.TextMain,
                        error = CoinbreakerColors.Critical
                    )
                ) {
                    val nav = rememberNavController()
                    val backStack by nav.currentBackStackEntryAsState()
                    val route = backStack?.destination?.route ?: CoinbreakerRoutes.DASHBOARD
                    Scaffold(
                        topBar = {
                            TopAppBar(
                                title = {
                                    Column {
                                        Text(
                                            text = "⬢ COINBREAKER",
                                            color = CoinbreakerColors.Primary,
                                            fontWeight = FontWeight.Bold,
                                            fontSize = 19.sp
                                        )
                                        Text(
                                            text = when (backendStatus) {
                                                BackendStatus.CONNECTED -> "● ${T("backendConnected")}"
                                                BackendStatus.NOT_CONNECTED -> "● ${T("backendNotConnected")}"
                                                BackendStatus.MODULE_UNAVAILABLE -> "● ${T("backendModuleUnavailable")}"
                                                BackendStatus.UNKNOWN -> "● ${T("backendUnknown")}"
                                            },
                                            color = when (backendStatus) {
                                                BackendStatus.CONNECTED -> CoinbreakerColors.Primary
                                                BackendStatus.NOT_CONNECTED -> CoinbreakerColors.Critical
                                                BackendStatus.MODULE_UNAVAILABLE -> CoinbreakerColors.High
                                                BackendStatus.UNKNOWN -> CoinbreakerColors.TextMuted
                                            },
                                            fontSize = 11.sp
                                        )
                                    }
                                },
                                colors = TopAppBarDefaults.topAppBarColors(containerColor = CoinbreakerColors.Surface)
                            )
                        },
                        bottomBar = {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .background(CoinbreakerColors.Surface)
                                    .padding(vertical = 4.dp),
                                horizontalArrangement = Arrangement.SpaceEvenly
                            ) {
                                for (r in CoinbreakerRoutes.bottomBar) {
                                    val labelKey = CoinbreakerRoutes.titleKey[r] ?: r
                                    TextButton(onClick = {
                                        nav.navigate(r) {
                                            popUpTo(CoinbreakerRoutes.DASHBOARD) { inclusive = false }
                                            launchSingleTop = true
                                        }
                                    }) {
                                        Text(
                                            text = T(labelKey),
                                            color = if (route == r) CoinbreakerColors.Primary else CoinbreakerColors.TextMuted,
                                            fontWeight = if (route == r) FontWeight.Bold else FontWeight.Normal,
                                            fontSize = 12.sp
                                        )
                                    }
                                }
                            }
                        },
                        containerColor = CoinbreakerColors.Bg
                    ) { padding ->
                        Box(
                            modifier = Modifier
                                .fillMaxSize()
                                .background(CoinbreakerColors.Bg)
                                .padding(padding)
                                .padding(horizontal = 14.dp, vertical = 8.dp)
                        ) {
                            NavHost(navController = nav, startDestination = CoinbreakerRoutes.DASHBOARD) {
                                // Exactly 10 spec destinations + finding detail.
                                composable(CoinbreakerRoutes.DASHBOARD) { DashboardScreen(vm, nav) }
                                composable(CoinbreakerRoutes.APK) { ApkScreen(vm, nav) }
                                composable(CoinbreakerRoutes.API_DISCOVERY) { ApiDiscoveryScreen(vm, nav) }
                                composable(CoinbreakerRoutes.BACKEND_CONFIG) { BackendConfigScreen(vm, nav) }
                                composable(CoinbreakerRoutes.TEST_ACCOUNTS) { TestAccountsScreen(vm, nav) }
                                composable(CoinbreakerRoutes.COIN_TESTING) { CoinTestingScreen(vm, nav) }
                                composable(CoinbreakerRoutes.VULN_SCANNER) { VulnScannerScreen(vm, nav) }
                                composable(CoinbreakerRoutes.REPORTS) { ReportsScreen(vm, nav) }
                                composable(CoinbreakerRoutes.LOGS) { ExecutionLogsScreen(vm, nav) }
                                composable(CoinbreakerRoutes.SETTINGS) { SettingsScreen(vm, nav) }
                                composable(CoinbreakerRoutes.DETAIL) { FindingDetailScreen(vm, nav) }
                            }
                        }
                    }
                }
            }
        }
    }
}
