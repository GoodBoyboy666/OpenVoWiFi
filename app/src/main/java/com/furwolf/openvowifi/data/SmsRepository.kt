package com.furwolf.openvowifi.data

import com.furwolf.openvowifi.data.backup.BackupImportMode
import com.furwolf.openvowifi.data.backup.BackupSmsRecord
import com.furwolf.openvowifi.data.backup.ImportTableStats
import com.furwolf.openvowifi.data.local.DatabaseTransactionRunner
import com.furwolf.openvowifi.data.local.dao.SmsDao
import com.furwolf.openvowifi.data.local.entity.SmsMessageDbEntity
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import javax.inject.Inject
import javax.inject.Provider
import javax.inject.Singleton

data class SmsMessageEntity(
    val id: Long,
    val peer: String,
    val isOutgoing: Boolean,
    val body: String,
    val timestampMs: Long,
    val status: String, // RECEIVED, SENDING, ACCEPTED, DELIVERED, FAILED
    val rpMr: Int,
    val isRead: Boolean
)

data class ConversationSummary(
    val peer: String,
    val lastBody: String,
    val lastTimestampMs: Long,
    val lastIsOutgoing: Boolean,
    val unreadCount: Int,
    val totalCount: Int
)

interface SmsRepository {
    companion object {
        const val STATUS_RECEIVED = "RECEIVED"
        const val STATUS_SENDING = "SENDING"
        const val STATUS_ACCEPTED = "ACCEPTED"
        const val STATUS_DELIVERED = "DELIVERED"
        const val STATUS_FAILED = "FAILED"

        fun normalizePeer(raw: String): String = PeerNormalizer.normalize(raw)
    }

    fun observeConversations(): Flow<List<ConversationSummary>>
    fun observeMessages(rawPeer: String): Flow<List<SmsMessageEntity>>
    fun observeTotalUnreadCount(): Flow<Int>

    suspend fun insertIncoming(rawPeer: String, body: String, timestampMs: Long = System.currentTimeMillis()): Long
    suspend fun insertOutgoing(rawPeer: String, body: String, timestampMs: Long = System.currentTimeMillis()): Long
    suspend fun updateOutgoingSubmitted(id: Long, rpMr: Int, accepted: Boolean)
    suspend fun updateDeliveryByRpMr(rpMr: Int, delivered: Boolean)
    suspend fun markConversationRead(rawPeer: String)
    suspend fun deleteConversation(rawPeer: String)
    suspend fun getAllMessages(): List<SmsMessageEntity>
    suspend fun importMessages(messages: List<BackupSmsRecord>, mode: BackupImportMode): ImportTableStats
}

@Singleton
class RoomSmsRepository @Inject constructor(
    private val smsDaoProvider: Provider<SmsDao>,
    private val transactionRunner: DatabaseTransactionRunner
) : SmsRepository {

    private val smsDao: SmsDao get() = smsDaoProvider.get()

    override fun observeConversations(): Flow<List<ConversationSummary>> =
        smsDao.observeConversations().map { tuples -> tuples.map { it.toDomain() } }

    override fun observeMessages(rawPeer: String): Flow<List<SmsMessageEntity>> {
        val peer = PeerNormalizer.normalize(rawPeer)
        return smsDao.observeMessagesByPeer(peer).map { rows -> rows.map { it.toDomain() } }
    }

    override fun observeTotalUnreadCount(): Flow<Int> = smsDao.observeTotalUnreadCount()

    override suspend fun insertIncoming(rawPeer: String, body: String, timestampMs: Long): Long {
        val peer = PeerNormalizer.normalize(rawPeer)
        return smsDao.insert(
            SmsMessageDbEntity(
                peer = peer,
                isOutgoing = false,
                body = body,
                timestampMs = timestampMs,
                status = SmsRepository.STATUS_RECEIVED,
                rpMr = -1,
                isRead = false
            )
        )
    }

    override suspend fun insertOutgoing(rawPeer: String, body: String, timestampMs: Long): Long {
        val peer = PeerNormalizer.normalize(rawPeer)
        return smsDao.insert(
            SmsMessageDbEntity(
                peer = peer,
                isOutgoing = true,
                body = body,
                timestampMs = timestampMs,
                status = SmsRepository.STATUS_SENDING,
                rpMr = -1,
                isRead = true
            )
        )
    }

    override suspend fun updateOutgoingSubmitted(id: Long, rpMr: Int, accepted: Boolean) {
        val status = if (accepted) SmsRepository.STATUS_ACCEPTED else SmsRepository.STATUS_FAILED
        smsDao.updateOutgoingSubmitted(id = id, rpMr = rpMr, status = status)
    }

    override suspend fun updateDeliveryByRpMr(rpMr: Int, delivered: Boolean) {
        transactionRunner.runInTransaction {
            val targetId = smsDao.findLatestOutgoingIdByRpMr(rpMr) ?: return@runInTransaction
            val status = if (delivered) SmsRepository.STATUS_DELIVERED else SmsRepository.STATUS_FAILED
            smsDao.updateStatusById(targetId, status)
        }
    }

    override suspend fun markConversationRead(rawPeer: String) {
        val peer = PeerNormalizer.normalize(rawPeer)
        smsDao.markConversationRead(peer)
    }

    override suspend fun deleteConversation(rawPeer: String) {
        val peer = PeerNormalizer.normalize(rawPeer)
        smsDao.deleteByPeer(peer)
    }

    override suspend fun getAllMessages(): List<SmsMessageEntity> =
        smsDao.getAllOrderedAsc().map { it.toDomain() }

    override suspend fun importMessages(
        messages: List<BackupSmsRecord>,
        mode: BackupImportMode
    ): ImportTableStats {
        data class SmsDedupKey(
            val peer: String,
            val isOutgoing: Boolean,
            val timestampMs: Long,
            val body: String
        )

        val validStatuses = setOf(
            SmsRepository.STATUS_RECEIVED,
            SmsRepository.STATUS_SENDING,
            SmsRepository.STATUS_ACCEPTED,
            SmsRepository.STATUS_DELIVERED,
            SmsRepository.STATUS_FAILED
        )
        val sorted = messages.sortedBy { it.timestampMs }

        return transactionRunner.runInTransaction {
            val existingKeys = HashSet<SmsDedupKey>()
            if (mode == BackupImportMode.OVERWRITE) {
                smsDao.deleteAll()
            } else {
                smsDao.getAllDedupKeys().forEach { row ->
                    existingKeys.add(
                        SmsDedupKey(
                            peer = row.peer,
                            isOutgoing = row.isOutgoing,
                            timestampMs = row.timestampMs,
                            body = row.body
                        )
                    )
                }
            }

            val toInsert = ArrayList<SmsMessageDbEntity>(sorted.size)
            var skipped = 0
            for (msg in sorted) {
                val peer = PeerNormalizer.normalize(msg.peer)
                val key = SmsDedupKey(
                    peer = peer,
                    isOutgoing = msg.isOutgoing,
                    timestampMs = msg.timestampMs,
                    body = msg.body
                )
                if (mode == BackupImportMode.MERGE && !existingKeys.add(key)) {
                    skipped++
                    continue
                }
                val safeStatus = if (msg.status in validStatuses) {
                    msg.status
                } else if (msg.isOutgoing) {
                    SmsRepository.STATUS_ACCEPTED
                } else {
                    SmsRepository.STATUS_RECEIVED
                }
                toInsert.add(
                    SmsMessageDbEntity(
                        peer = peer,
                        isOutgoing = msg.isOutgoing,
                        body = msg.body,
                        timestampMs = msg.timestampMs,
                        status = safeStatus,
                        rpMr = msg.rpMr,
                        isRead = msg.isRead
                    )
                )
            }
            if (toInsert.isNotEmpty()) {
                smsDao.insertAll(toInsert)
            }
            ImportTableStats(inserted = toInsert.size, skipped = skipped)
        }
    }
}
