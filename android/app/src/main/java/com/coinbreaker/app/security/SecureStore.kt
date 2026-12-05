package com.coinbreaker.app.security

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

/**
 * Secure storage for the backend URL and any API key.
 * EncryptedSharedPreferences (AES256-GCM) when available; falls back to
 * plain private SharedPreferences only if the keystore is unavailable, and
 * never logs a stored value.
 */
class SecureStore(context: Context) {

    private val prefs: SharedPreferences = try {
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        EncryptedSharedPreferences.create(
            context,
            "coinbreaker_secure",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    } catch (e: Exception) {
        context.getSharedPreferences("coinbreaker_secure_fallback", Context.MODE_PRIVATE)
    }

    var backendUrl: String
        get() = prefs.getString(KEY_BACKEND_URL, com.coinbreaker.app.network.DEFAULT_BACKEND_URL)
            ?: com.coinbreaker.app.network.DEFAULT_BACKEND_URL
        set(value) { prefs.edit().putString(KEY_BACKEND_URL, value.trim()).apply() }

    var apiKey: String
        get() = prefs.getString(KEY_API_KEY, "") ?: ""
        set(value) { prefs.edit().putString(KEY_API_KEY, value).apply() }

    fun hasApiKey(): Boolean = apiKey.isNotBlank()

    /** Target amount for coin testing (positive integer, default 100). */
    var targetAmount: Int
        get() = prefs.getInt(KEY_TARGET_AMOUNT, 100)
        set(value) { prefs.edit().putInt(KEY_TARGET_AMOUNT, value).apply() }

    /** Per-test-account token, encrypted. Tokens are never logged or displayed. */
    fun setAccountToken(userId: String, token: String) {
        prefs.edit().putString(KEY_TOKEN_PREFIX + userId, token).apply()
    }

    fun getAccountToken(userId: String): String =
        prefs.getString(KEY_TOKEN_PREFIX + userId, "") ?: ""

    fun clearAccountToken(userId: String) {
        prefs.edit().remove(KEY_TOKEN_PREFIX + userId).apply()
    }

    companion object {
        const val KEY_BACKEND_URL = "backend_url"
        const val KEY_API_KEY = "api_key"
        const val KEY_TARGET_AMOUNT = "target_amount"
        const val KEY_TOKEN_PREFIX = "token_"
    }
}
