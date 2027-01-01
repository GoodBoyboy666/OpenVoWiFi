package com.furwolf.openvowifi.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import androidx.core.database.sqlite.transaction
import com.furwolf.openvowifi.data.backup.BackupCallLogRecord
import com.furwolf.openvowifi.data.backup.BackupImportMode
import com.furwolf.openvowifi.data.backup.ImportTableStats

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

    @Synchronized
    fun getAllCallLogs(): List<CallLogEntity> {
        val list = mutableListOf<CallLogEntity>()
        readableDatabase.rawQuery(
            "SELECT id, peer, is_outgoing, status, duration_sec, reason, timestamp_ms FROM $TABLE_CALL_LOGS ORDER BY timestamp_ms ASC, id ASC",
            null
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
    fun importCallLogs(logs: List<BackupCallLogRecord>, mode: BackupImportMode): ImportTableStats {
        data class CallDedupKey(
            val peer: String,
            val isOutgoing: Boolean,
            val status: String,
            val durationSec: Int,
            val timestampMs: Long
        )

        val validStatuses = setOf(
            STATUS_CONNECTED,
            STATUS_MISSED,
            STATUS_REJECTED,
            STATUS_CANCELLED,
            STATUS_FAILED
        )
        val sorted = logs.sortedBy { it.timestampMs }
        val db = writableDatabase
        var inserted = 0
        var skipped = 0

        db.transaction {
            val existingKeys = HashSet<CallDedupKey>()
            if (mode == BackupImportMode.OVERWRITE) {
                delete(TABLE_CALL_LOGS, null, null)
            } else {
                rawQuery(
                    "SELECT peer, is_outgoing, status, duration_sec, timestamp_ms FROM $TABLE_CALL_LOGS",
                    null
                ).use { c ->
                    while (c.moveToNext()) {
                        existingKeys.add(
                            CallDedupKey(
                                peer = c.getString(0),
                                isOutgoing = c.getInt(1) == 1,
                                status = c.getString(2),
                                durationSec = c.getInt(3),
                                timestampMs = c.getLong(4)
                            )
                        )
                    }
                }
            }

            for (log in sorted) {
                val peer = SmsRepository.normalizePeer(log.peer)
                val safeStatus = if (log.status in validStatuses) {
                    log.status
                } else if (log.isOutgoing) {
                    STATUS_FAILED
                } else {
                    STATUS_MISSED
                }
                val safeDuration = log.durationSec.coerceAtLeast(0)
                val key = CallDedupKey(
                    peer = peer,
                    isOutgoing = log.isOutgoing,
                    status = safeStatus,
                    durationSec = safeDuration,
                    timestampMs = log.timestampMs
                )
                if (mode == BackupImportMode.MERGE && !existingKeys.add(key)) {
                    skipped++
                    continue
                }
                val cv = ContentValues().apply {
                    put("peer", peer)
                    put("is_outgoing", if (log.isOutgoing) 1 else 0)
                    put("status", safeStatus)
                    put("duration_sec", safeDuration)
                    put("reason", log.reason)
                    put("timestamp_ms", log.timestampMs)
                }
                insert(TABLE_CALL_LOGS, null, cv)
                inserted++
            }
        }
        return ImportTableStats(inserted = inserted, skipped = skipped)
    }
}
