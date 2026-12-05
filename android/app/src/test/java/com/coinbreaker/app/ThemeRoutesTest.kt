package com.coinbreaker.app

import androidx.compose.ui.graphics.Color
import com.coinbreaker.app.navigation.CoinbreakerRoutes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ThemeTest {

    @Test
    fun `primary accent is purple 7C4DFF`() {
        assertEquals(Color(0xFF7C4DFF), CoinbreakerColors.Primary)
    }

    @Test
    fun `primary dark is 5E3BEE and gold is F5B82E`() {
        assertEquals(Color(0xFF5E3BEE), CoinbreakerColors.PrimaryDim)
        assertEquals(Color(0xFFF5B82E), CoinbreakerColors.Gold)
    }

    @Test
    fun `background is dark purple-black`() {
        assertEquals(Color(0xFF0F0F13), CoinbreakerColors.Bg)
        assertEquals(Color(0xFF16161C), CoinbreakerColors.Surface)
        assertEquals(Color(0xFF1E1E26), CoinbreakerColors.Card)
    }

    @Test
    fun `severity colors are red and orange family`() {
        assertEquals(Color(0xFFFF3B30), CoinbreakerColors.Critical)
        assertEquals(Color(0xFFFF6B00), CoinbreakerColors.High)
        assertEquals(Color(0xFFFFA726), CoinbreakerColors.Medium)
    }

    @Test
    fun `severityColor maps every severity to the theme`() {
        assertEquals(CoinbreakerColors.Critical, severityColor(com.coinbreaker.app.model.Severity.CRITICAL))
        assertEquals(CoinbreakerColors.High, severityColor(com.coinbreaker.app.model.Severity.HIGH))
        assertEquals(CoinbreakerColors.Medium, severityColor(com.coinbreaker.app.model.Severity.MEDIUM))
        assertEquals(CoinbreakerColors.Low, severityColor(com.coinbreaker.app.model.Severity.LOW))
        assertEquals(CoinbreakerColors.Info, severityColor(com.coinbreaker.app.model.Severity.INFO))
    }
}

class RoutesTest {

    @Test
    fun `all 10 spec screens exist as routes`() {
        assertEquals(10, CoinbreakerRoutes.all10.size)
        assertEquals(10, CoinbreakerRoutes.all10.distinct().size)
        for (r in listOf(
            "dashboard", "apk", "api_discovery", "backend_config",
            "test_accounts", "coin_testing", "vuln_scanner", "reports",
            "logs", "settings"
        )) {
            assertTrue("missing route $r", r in CoinbreakerRoutes.all10)
        }
    }

    @Test
    fun `every route has a title key and is valid`() {
        for (r in CoinbreakerRoutes.all10) {
            assertTrue(CoinbreakerRoutes.isValidRoute(r))
            assertTrue(CoinbreakerRoutes.titleKey.containsKey(r))
        }
        assertTrue(CoinbreakerRoutes.isValidRoute(CoinbreakerRoutes.DETAIL))
        assertTrue(!CoinbreakerRoutes.isValidRoute("nope"))
        assertTrue(!CoinbreakerRoutes.isValidRoute(null))
    }

    @Test
    fun `bottom bar is a subset of the 10 routes`() {
        assertEquals(5, CoinbreakerRoutes.bottomBar.size)
        for (r in CoinbreakerRoutes.bottomBar) {
            assertTrue(r in CoinbreakerRoutes.all10)
        }
    }

    @Test
    fun `dropped pentest screens are not routes`() {
        for (r in listOf(
            "new_assessment", "targets", "recon", "attack_surface",
            "pentest", "exploitation", "api_security", "android_security",
            "dynamic", "ai_assistant", "history"
        )) {
            assertTrue("dropped route $r still present", r !in CoinbreakerRoutes.all10)
            assertTrue(!CoinbreakerRoutes.isValidRoute(r))
        }
    }

    @Test
    fun `test modules match the live backend MODULES`() {
        // Live backend app/engines.py MODULES keys.
        assertEquals(
            listOf("auth", "authz", "api", "injection", "business_logic", "session", "network", "android"),
            CoinbreakerRoutes.testModules
        )
    }
}
