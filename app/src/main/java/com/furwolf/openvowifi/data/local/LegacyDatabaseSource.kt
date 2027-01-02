package com.furwolf.openvowifi.data.local

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import com.furwolf.openvowifi.data.PeerNormalizer
import com.furwolf.openvowifi.data.local.entity.CallLogDbEntity
import com.furwolf.openvowifi.data.local.entity.SmsMessageDbEntity
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import javax.inject.Inject
import javax.inject.Singleton

data class LegacyDatabaseCounts(
    val smsCount: Int,
    val callLogCount: Int,
    val hasLegacySmsDb: Boolean,
    val hasLegacyCallLogDb: Boolean
) {
    val totalRecords: Int get() = smsCount + callLogCount
    val hasAnyLegacyFile: Boolean get() = hasLegacySmsDb || hasLegacyCallLogDb
}

interface LegacyDatabaseSource {
    fun hasLegacyDatabases(): Boolean
    fun inspectLegacyCounts(): LegacyDatabaseCounts
    fun readLegacySmsMessages(): List<SmsMessageDbEntity>
    fun readLegacyCallLogs(): List<CallLogDbEntity>
    fun deleteLegacyDatabases()
}

@Singleton
class AndroidLegacyDatabaseSource @Inject constructor(
    @ApplicationContext private val context: Context
) : LegacyDatabaseSource {

    companion object {
        const val LEGACY_SMS_DB_NAME = "vowifi_sms.db"
        const val LEGACY_CALL_LOG_DB_NAME = "vowifi_calls.db"
        private const val TABLE_SMS = "sms_messages"
        private const val TABLE_CALL_LOGS = "call_logs"
    }

    private fun smsDbFile(): File = context.getDatabasePath(LEGACY_SMS_DB_NAME)
    private fun callLogDbFile(): File = context.getDatabasePath(LEGACY_CALL_LOG_DB_NAME)

    override fun hasLegacyDatabases(): Boolean = smsDbFile().exists() || callLogDbFile().exists()

    override fun inspectLegacyCounts(): LegacyDatabaseCounts {
        val smsFile = smsDbFile()
        val callFile = callLogDbFile()
        val hasSms = smsFile.exists()
        val hasCalls = callFile.exists()

        val smsCount = if (hasSms) countRows(smsFile, TABLE_SMS) else 0
        val callCount = if (hasCalls) countRows(callFile, TABLE_CALL_LOGS) else 0

        return LegacyDatabaseCounts(
            smsCount = smsCount,
            callLogCount = callCount,
            hasLegacySmsDb = hasSms,
            hasLegacyCallLogDb = hasCalls
        )
    }

    override fun readLegacySmsMessages(): List<SmsMessageDbEntity> {
        val file = smsDbFile()
        if (!file.exists()) return emptyList()
        return openReadOnly(file).use { db ->
            if (!tableExists(db, TABLE_SMS)) return@use emptyList()
            val result = mutableListOf<SmsMessageDbEntity>()
            db.rawQuery(
                "SELECT peer, is_outgoing, body, timestamp_ms, status, rp_mr, is_read FROM $TABLE_SMS ORDER BY timestamp_ms ASC, id ASC",
                null
            ).use { c ->
                while (c.moveToNext()) {
                    result.add(
                        SmsMessageDbEntity(
                            id = 0L,
                            peer = PeerNormalizer.normalize(c.getString(0).orEmpty()),
                            isOutgoing = c.getInt(1) == 1,
                            body = c.getString(2).orEmpty(),
                            timestampMs = c.getLong(3),
                            status = c.getString(4).orEmpty(),
                            rpMr = c.getInt(5),
                            isRead = c.getInt(6) == 1
                        )
                    )
                }
            }
            result
        }
    }

    override fun readLegacyCallLogs(): List<CallLogDbEntity> {
        val file = callLogDbFile()
        if (!file.exists()) return emptyList()
        return openReadOnly(file).use { db ->
            if (!tableExists(db, TABLE_CALL_LOGS)) return@use emptyList()
            val result = mutableListOf<CallLogDbEntity>()
            db.rawQuery(
                "SELECT peer, is_outgoing, status, duration_sec, reason, timestamp_ms FROM $TABLE_CALL_LOGS ORDER BY timestamp_ms ASC, id ASC",
                null
            ).use { c ->
                while (c.moveToNext()) {
                    result.add(
                        CallLogDbEntity(
                            id = 0L,
                            peer = PeerNormalizer.normalize(c.getString(0).orEmpty()),
                            isOutgoing = c.getInt(1) == 1,
                            status = c.getString(2).orEmpty(),
                            durationSec = c.getInt(3).coerceAtLeast(0),
                            reason = c.getString(4).orEmpty(),
                            timestampMs = c.getLong(5)
                        )
                    )
                }
            }
            result
        }
    }

    override fun deleteLegacyDatabases() {
        try {
            context.deleteDatabase(LEGACY_SMS_DB_NAME)
        } catch (_: Throwable) {
        }
        try {
            context.deleteDatabase(LEGACY_CALL_LOG_DB_NAME)
        } catch (_: Throwable) {
        }
    }

    private fun countRows(file: File, table: String): Int =
        openReadOnly(file).use { db ->
            if (!tableExists(db, table)) return@use 0
            db.rawQuery("SELECT COUNT(*) FROM $table", null).use { c ->
                if (c.moveToFirst()) c.getInt(0) else 0
            }
        }

    private fun openReadOnly(file: File): SQLiteDatabase =
        SQLiteDatabase.openDatabase(file.path, null, SQLiteDatabase.OPEN_READONLY)

    private fun tableExists(db: SQLiteDatabase, table: String): Boolean {
        db.rawQuery(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ? LIMIT 1",
            arrayOf(table)
        ).use { c ->
            return c.moveToFirst()
        }
    }
}
