package com.coinbreaker.app.db

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import kotlinx.coroutines.flow.Flow

@Entity(tableName = "scans")
data class ScanEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val targetLabel: String,
    val packageName: String?,
    val score: Int,
    val critical: Int,
    val high: Int,
    val medium: Int,
    val low: Int,
    val timestamp: Long,
    val findingsJson: String
)

@Entity(tableName = "audit")
data class AuditEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestamp: Long,
    val action: String,
    val detail: String
)

/** An assessment: local record of a scope + target. `backendId` is null when
 *  the assessment was created while the backend was unreachable (local-only). */
@Entity(tableName = "assessments")
data class AssessmentEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val backendId: String?,
    val scopeId: String?,
    val name: String,
    val targetType: String,
    val targetRef: String,
    val scopeHosts: String,
    val status: String,
    val createdAt: Long
)

@Dao
interface COINBREAKERDao {
    @Insert
    suspend fun insertScan(scan: ScanEntity): Long

    @Query("SELECT * FROM scans ORDER BY timestamp DESC")
    fun scans(): Flow<List<ScanEntity>>

    @Insert
    suspend fun insertAudit(event: AuditEntity)

    @Query("SELECT * FROM audit ORDER BY timestamp DESC")
    fun audit(): Flow<List<AuditEntity>>

    @Query("DELETE FROM audit")
    suspend fun clearAudit()

    @Insert
    suspend fun insertAssessment(a: AssessmentEntity): Long

    @Query("SELECT * FROM assessments ORDER BY createdAt DESC")
    fun assessments(): Flow<List<AssessmentEntity>>

    @Query("SELECT * FROM scans ORDER BY timestamp DESC LIMIT 1")
    suspend fun latestScan(): ScanEntity?

    @Query("UPDATE assessments SET status = :status WHERE id = :id")
    suspend fun updateAssessmentStatus(id: Long, status: String)

    @Query("DELETE FROM assessments WHERE id = :id")
    suspend fun deleteAssessment(id: Long)
}

@Database(entities = [ScanEntity::class, AuditEntity::class, AssessmentEntity::class], version = 2, exportSchema = false)
abstract class AppDatabase : RoomDatabase() {
    abstract fun dao(): COINBREAKERDao

    companion object {
        @Volatile
        private var instance: AppDatabase? = null

        fun get(context: Context): AppDatabase =
            instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    AppDatabase::class.java,
                    "coinbreaker.db"
                ).fallbackToDestructiveMigration().build().also { instance = it }
            }
    }
}
