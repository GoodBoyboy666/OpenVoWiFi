package com.furwolf.openvowifi.data.local.entity

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import com.furwolf.openvowifi.data.CallLogEntity

@Entity(
    tableName = "call_logs",
    indices = [Index(value = ["timestamp_ms"], orders = [Index.Order.DESC], name = "idx_call_logs_time")]
)
data class CallLogDbEntity(
    @PrimaryKey(autoGenerate = true)
    @ColumnInfo(name = "id")
    val id: Long = 0L,
    @ColumnInfo(name = "peer")
    val peer: String,
    @ColumnInfo(name = "is_outgoing")
    val isOutgoing: Boolean,
    @ColumnInfo(name = "status")
    val status: String,
    @ColumnInfo(name = "duration_sec", defaultValue = "0")
    val durationSec: Int = 0,
    @ColumnInfo(name = "reason", defaultValue = "''")
    val reason: String = "",
    @ColumnInfo(name = "timestamp_ms")
    val timestampMs: Long
) {
    fun toDomain(): CallLogEntity = CallLogEntity(
        id = id,
        peer = peer,
        isOutgoing = isOutgoing,
        status = status,
        durationSec = durationSec,
        reason = reason,
        timestampMs = timestampMs
    )
}
