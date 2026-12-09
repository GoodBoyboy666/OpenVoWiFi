package com.furwolf.openvowifi.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

data class CallLogEntity(
    val id: Long,
    val peer: String,
    val isOutgoing: Boolean,
    val status: String, // CONNECTED, MISSED, REJECTED, CANCELLED, FAILED
    val durationSec: Int,
    val reason: String,
    val timestampMs: Long
)

/**
 * 原生 SQLite 本地通话记录仓库（独立于短信仓库，零第三方依赖）
 */
class CallLogRepository(context: Context) : SQLiteOpenHelper(
    context.applicationContext,
    DB_NAME,
    null,
    DB_VERSION
) {
    companion object {
        private const val DB_NAME = "vowifi_calls.db"
        private const val DB_VERSION = 1
        private const val TABLE_CALL_LOGS = "call_logs"

        const val STATUS_CONNECTED = "CONNECTED"
        const val STATUS_MISSED = "MISSED"
        const val STATUS_REJECTED = "REJECTED"
        const val STATUS_CANCELLED = "CANCELLED"
        const val STATUS_FAILED = "FAILED"
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS $TABLE_CALL_LOGS (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                peer TEXT NOT NULL,
                is_outgoing INTEGER NOT NULL,
                status TEXT NOT NULL,
                duration_sec INTEGER NOT NULL DEFAULT 0,
                reason TEXT NOT NULL DEFAULT '',
                timestamp_ms INTEGER NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_call_logs_time ON $TABLE_CALL_LOGS(timestamp_ms DESC)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        // v1
    }

    @Synchronized
    fun insertCallLog(
        rawPeer: String,
        isOutgoing: Boolean,
        status: String,
        durationSec: Int,
        reason: String,
        timestampMs: Long = System.currentTimeMillis()
    ): Long {
        val peer = SmsRepository.normalizePeer(rawPeer)
        val cv = ContentValues().apply {
            put("peer", peer)
            put("is_outgoing", if (isOutgoing) 1 else 0)
            put("status", status)
            put("duration_sec", durationSec.coerceAtLeast(0))
            put("reason", reason)
            put("timestamp_ms", timestampMs)
        }
        return writableDatabase.insert(TABLE_CALL_LOGS, null, cv)
    }

    @Synchronized
    fun getCallLogs(limit: Int = 200): List<CallLogEntity> {
        val list = mutableListOf<CallLogEntity>()
        readableDatabase.rawQuery(
            "SELECT id, peer, is_outgoing, status, duration_sec, reason, timestamp_ms FROM $TABLE_CALL_LOGS ORDER BY timestamp_ms DESC, id DESC LIMIT ?",
            arrayOf(limit.toString())
        ).use { c ->
            while (c.moveToNext()) {
                list.add(
                    CallLogEntity(
                        id = c.getLong(0),
                        peer = c.getString(1),
                        isOutgoing = c.getInt(2) == 1,
                        status = c.getString(3),
                        durationSec = c.getInt(4),
                        reason = c.getString(5),
                        timestampMs = c.getLong(6)
                    )
                )
            }
        }
        return list
    }

    @Synchronized
    fun deleteCallLog(id: Long) {
        writableDatabase.delete(TABLE_CALL_LOGS, "id = ?", arrayOf(id.toString()))
    }

    @Synchronized
    fun clearCallLogs() {
        writableDatabase.delete(TABLE_CALL_LOGS, null, null)
    }
}
