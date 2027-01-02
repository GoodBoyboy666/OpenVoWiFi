package com.furwolf.openvowifi.data.local.entity

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import com.furwolf.openvowifi.data.SmsMessageEntity

@Entity(
    tableName = "sms_messages",
    indices = [Index(value = ["peer", "timestamp_ms"], name = "idx_sms_peer_time")]
)
data class SmsMessageDbEntity(
    @PrimaryKey(autoGenerate = true)
    @ColumnInfo(name = "id")
    val id: Long = 0L,
    @ColumnInfo(name = "peer")
    val peer: String,
    @ColumnInfo(name = "is_outgoing")
    val isOutgoing: Boolean,
    @ColumnInfo(name = "body")
    val body: String,
    @ColumnInfo(name = "timestamp_ms")
    val timestampMs: Long,
    @ColumnInfo(name = "status")
    val status: String,
    @ColumnInfo(name = "rp_mr", defaultValue = "-1")
    val rpMr: Int = -1,
    @ColumnInfo(name = "is_read", defaultValue = "1")
    val isRead: Boolean = true
) {
    fun toDomain(): SmsMessageEntity = SmsMessageEntity(
        id = id,
        peer = peer,
        isOutgoing = isOutgoing,
        body = body,
        timestampMs = timestampMs,
        status = status,
        rpMr = rpMr,
        isRead = isRead
    )
}
