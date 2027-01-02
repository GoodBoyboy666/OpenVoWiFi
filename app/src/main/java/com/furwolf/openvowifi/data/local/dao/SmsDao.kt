package com.furwolf.openvowifi.data.local.dao

import androidx.room.ColumnInfo
import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import com.furwolf.openvowifi.data.ConversationSummary
import com.furwolf.openvowifi.data.local.entity.SmsMessageDbEntity
import kotlinx.coroutines.flow.Flow

data class ConversationSummaryTuple(
    @ColumnInfo(name = "peer") val peer: String,
    @ColumnInfo(name = "last_body") val lastBody: String,
    @ColumnInfo(name = "last_timestamp_ms") val lastTimestampMs: Long,
    @ColumnInfo(name = "last_is_outgoing") val lastIsOutgoing: Boolean,
    @ColumnInfo(name = "unread_count") val unreadCount: Int,
    @ColumnInfo(name = "total_count") val totalCount: Int
) {
    fun toDomain(): ConversationSummary = ConversationSummary(
        peer = peer,
        lastBody = lastBody,
        lastTimestampMs = lastTimestampMs,
        lastIsOutgoing = lastIsOutgoing,
        unreadCount = unreadCount,
        totalCount = totalCount
    )
}

data class SmsDedupTuple(
    @ColumnInfo(name = "peer") val peer: String,
    @ColumnInfo(name = "is_outgoing") val isOutgoing: Boolean,
    @ColumnInfo(name = "timestamp_ms") val timestampMs: Long,
    @ColumnInfo(name = "body") val body: String
)

@Dao
interface SmsDao {
    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insert(entity: SmsMessageDbEntity): Long

    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insertAll(entities: List<SmsMessageDbEntity>)

    @Query("UPDATE sms_messages SET rp_mr = :rpMr, status = :status WHERE id = :id")
    suspend fun updateOutgoingSubmitted(id: Long, rpMr: Int, status: String)

    @Query("SELECT id FROM sms_messages WHERE is_outgoing = 1 AND rp_mr = :rpMr ORDER BY id DESC LIMIT 1")
    suspend fun findLatestOutgoingIdByRpMr(rpMr: Int): Long?

    @Query("UPDATE sms_messages SET status = :status WHERE id = :id")
    suspend fun updateStatusById(id: Long, status: String)

    @Query(
        """
        SELECT
            m.peer AS peer,
            m.body AS last_body,
            m.timestamp_ms AS last_timestamp_ms,
            m.is_outgoing AS last_is_outgoing,
            (SELECT COUNT(*) FROM sms_messages u WHERE u.peer = m.peer AND u.is_read = 0) AS unread_count,
            (SELECT COUNT(*) FROM sms_messages t WHERE t.peer = m.peer) AS total_count
        FROM sms_messages m
        WHERE m.id = (
            SELECT s.id
            FROM sms_messages s
            WHERE s.peer = m.peer
            ORDER BY s.timestamp_ms DESC, s.id DESC
            LIMIT 1
        )
        ORDER BY m.timestamp_ms DESC, m.id DESC
        """
    )
    fun observeConversations(): Flow<List<ConversationSummaryTuple>>

    @Query("SELECT * FROM sms_messages WHERE peer = :peer ORDER BY timestamp_ms ASC, id ASC")
    fun observeMessagesByPeer(peer: String): Flow<List<SmsMessageDbEntity>>

    @Query("SELECT COUNT(*) FROM sms_messages WHERE is_read = 0")
    fun observeTotalUnreadCount(): Flow<Int>

    @Query("UPDATE sms_messages SET is_read = 1 WHERE peer = :peer AND is_read = 0")
    suspend fun markConversationRead(peer: String)

    @Query("DELETE FROM sms_messages WHERE peer = :peer")
    suspend fun deleteByPeer(peer: String)

    @Query("DELETE FROM sms_messages")
    suspend fun deleteAll()

    @Query("SELECT * FROM sms_messages ORDER BY timestamp_ms ASC, id ASC")
    suspend fun getAllOrderedAsc(): List<SmsMessageDbEntity>

    @Query("SELECT peer, is_outgoing, timestamp_ms, body FROM sms_messages")
    suspend fun getAllDedupKeys(): List<SmsDedupTuple>

    @Query("SELECT COUNT(*) FROM sms_messages")
    suspend fun countAll(): Int
}
