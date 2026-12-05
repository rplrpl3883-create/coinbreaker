package com.coinbreaker.app.navigation

/** All 10 COINBREAKER destinations plus the finding-detail destination. */
object CoinbreakerRoutes {
    const val DASHBOARD = "dashboard"
    const val APK = "apk"
    const val API_DISCOVERY = "api_discovery"
    const val BACKEND_CONFIG = "backend_config"
    const val TEST_ACCOUNTS = "test_accounts"
    const val COIN_TESTING = "coin_testing"
    const val VULN_SCANNER = "vuln_scanner"
    const val REPORTS = "reports"
    const val LOGS = "logs"
    const val SETTINGS = "settings"
    const val DETAIL = "detail"

    /** The 10 spec screens, in spec order. */
    val all10: List<String> = listOf(
        DASHBOARD, APK, API_DISCOVERY, BACKEND_CONFIG, TEST_ACCOUNTS,
        COIN_TESTING, VULN_SCANNER, REPORTS, LOGS, SETTINGS
    )

    /** Bottom-bar destinations. */
    val bottomBar: List<String> = listOf(DASHBOARD, APK, COIN_TESTING, REPORTS, SETTINGS)

    /** String key for each route's title. */
    val titleKey: Map<String, String> = mapOf(
        DASHBOARD to "dashboard",
        APK to "apkAnalysis",
        API_DISCOVERY to "apiDiscovery",
        BACKEND_CONFIG to "backendConfig",
        TEST_ACCOUNTS to "testAccounts",
        COIN_TESTING to "coinTesting",
        VULN_SCANNER to "vulnScanner",
        REPORTS to "reports",
        LOGS to "executionLogs",
        SETTINGS to "settings",
        DETAIL to "findingDetail"
    )

    fun isValidRoute(route: String?): Boolean =
        route != null && (route in all10 || route == DETAIL)

    /**
     * Modules the legacy backend run-tests endpoint accepts.
     * Kept for the backend-linked assessment flows (Backend Configuration
     * screen); coin testing uses the coin-test API instead.
     */
    val testModules: List<String> = listOf(
        "auth", "authz", "api", "injection",
        "business_logic", "session", "network", "android"
    )

    /** Operation groups used by API Discovery to categorize endpoints. */
    val coinOperations: List<String> = listOf(
        "wallet", "coin_purchase", "gift", "rewards",
        "bonus", "transactions", "auth", "token_refresh"
    )
}
