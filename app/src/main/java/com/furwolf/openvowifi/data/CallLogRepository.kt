package com.furwolf.openvowifi.data

import com.furwolf.openvowifi.data.backup.BackupCallLogRecord
import com.furwolf.openvowifi.data.backup.BackupImportMode
import com.furwolf.openvowifi.data.backup.ImportTableStats
import com.furwolf.openvowifi.data.local.DatabaseTransactionRunner
import com.furwolf.openvowifi.data.local.dao.CallLogDao
import com.furwolf.openvowifi.data.local.entity.CallLogDbEntity
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import javax.inject.Inject
import javax.inject.Provider
import javax.inject.Singleton

data class CallLogEntity(
    val id: Long,
    val peer: String,
    val isOutgoing: Boolean,
    val status: String, // CONNECTED, MISSED, REJECTED, CANCELLED, FAILED
    val durationSec: Int,
    val reason: String,
    val timestampMs: Long
)

interface CallLogRepository {
    companion object {
        const val STATUS_CONNECTED = "CONNECTED"
        const val STATUS_MISSED = "MISSED"
        const val STATUS_REJECTED = "REJECTED"
        const val STATUS_CANCELLED = "CANCELLED"
        const val STATUS_FAILED = "FAILED"
    }

    fun observeCallLogs(limit: Int = 200): Flow<List<CallLogEntity>>
    suspend fun insertCallLog(
        rawPeer: String,
        isOutgoing: Boolean,
        status: String,
        durationSec: Int,
        reason: String,
        timestampMs: Long = System.currentTimeMillis()
    ): Long

    suspend fun deleteCallLog(id: Long)
    suspend fun clearCallLogs()
    suspend fun getAllCallLogs(): List<CallLogEntity>
    suspend fun importCallLogs(logs: List<BackupCallLogRecord>, mode: BackupImportMode): ImportTableStats
}

@Singleton
class RoomCallLogRepository @Inject constructor(
    private val callLogDaoProvider: Provider<CallLogDao>,
    private val transactionRunner: DatabaseTransactionRunner
) : CallLogRepository {

    private val callLogDao: CallLogDao get() = callLogDaoProvider.get()

    override fun observeCallLogs(limit: Int): Flow<List<CallLogEntity>> =
        callLogDao.observeCallLogs(limit).map { rows -> rows.map { it.toDomain() } }

    override suspend fun insertCallLog(
        rawPeer: String,
        isOutgoing: Boolean,
        status: String,
        durationSec: Int,
        reason: String,
        timestampMs: Long
    ): Long {
        val peer = PeerNormalizer.normalize(rawPeer)
        return callLogDao.insert(
            CallLogDbEntity(
                peer = peer,
                isOutgoing = isOutgoing,
                status = status,
                durationSec = durationSec.coerceAtLeast(0),
                reason = reason,
                timestampMs = timestampMs
            )
        )
    }

    override suspend fun deleteCallLog(id: Long) {
        callLogDao.deleteById(id)
    }

    override suspend fun clearCallLogs() {
        callLogDao.deleteAll()
    }

    override suspend fun getAllCallLogs(): List<CallLogEntity> =
        callLogDao.getAllOrderedAsc().map { it.toDomain() }

    override suspend fun importCallLogs(
        logs: List<BackupCallLogRecord>,
        mode: BackupImportMode
    ): ImportTableStats {
        data class CallDedupKey(
            val peer: String,
            val isOutgoing: Boolean,
            val status: String,
            val durationSec: Int,
            val timestampMs: Long
        )

        val validStatuses = setOf(
            CallLogRepository.STATUS_CONNECTED,
            CallLogRepository.STATUS_MISSED,
            CallLogRepository.STATUS_REJECTED,
            CallLogRepository.STATUS_CANCELLED,
            CallLogRepository.STATUS_FAILED
        )
        val sorted = logs.sortedBy { it.timestampMs }

        return transactionRunner.runInTransaction {
            val existingKeys = HashSet<CallDedupKey>()
            if (mode == BackupImportMode.OVERWRITE) {
                callLogDao.deleteAll()
            } else {
                callLogDao.getAllDedupKeys().forEach { row ->
                    existingKeys.add(
                        CallDedupKey(
                            peer = row.peer,
                            isOutgoing = row.isOutgoing,
                            status = row.status,
                            durationSec = row.durationSec,
                            timestampMs = row.timestampMs
                        )
                    )
                }
            }

            val toInsert = ArrayList<CallLogDbEntity>(sorted.size)
            var skipped = 0
            for (log in sorted) {
                val peer = PeerNormalizer.normalize(log.peer)
                val safeStatus = if (log.status in validStatuses) {
                    log.status
                } else if (log.isOutgoing) {
                    CallLogRepository.STATUS_FAILED
                } else {
                    CallLogRepository.STATUS_MISSED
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
                toInsert.add(
                    CallLogDbEntity(
                        peer = peer,
                        isOutgoing = log.isOutgoing,
                        status = safeStatus,
                        durationSec = safeDuration,
                        reason = log.reason,
                        timestampMs = log.timestampMs
                    )
                )
            }
            if (toInsert.isNotEmpty()) {
                callLogDao.insertAll(toInsert)
            }
            ImportTableStats(inserted = toInsert.size, skipped = skipped)
        }
    }
}
