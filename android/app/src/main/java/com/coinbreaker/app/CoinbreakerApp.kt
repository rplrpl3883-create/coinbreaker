package com.coinbreaker.app

import android.app.Application
import com.coinbreaker.app.db.AppDatabase

class CoinbreakerApp : Application() {
    val db: AppDatabase by lazy { AppDatabase.get(this) }
}
