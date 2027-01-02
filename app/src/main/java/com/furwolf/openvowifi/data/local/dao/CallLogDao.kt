package com.furwolf.openvowifi.data.local.dao

import androidx.room.ColumnInfo
import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import com.furwolf.openvowifi.data.local.entity.CallLogDbEntity
import kotlinx.coroutines.flow.Flow

data class CallLogDedupTuple(
    @ColumnInfo(name = "peer") val peer: String,
    @ColumnInfo(name = "is_outgoing") val isOutgoing: Boolean,
    @ColumnInfo(name = "status") val status: String,
    @ColumnInfo(name = "duration_sec") val durationSec: Int,
    @ColumnInfo(name = "timestamp_ms") val timestampMs: Long
)

@Dao
interface CallLogDao {
    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insert(entity: CallLogDbEntity): Long

    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insertAll(entities: List<CallLogDbEntity>)

    @Query("SELECT * FROM call_logs ORDER BY timestamp_ms DESC, id DESC LIMIT :limit")
    fun observeCallLogs(limit: Int = 200): Flow<List<CallLogDbEntity>>

    @Query("DELETE FROM call_logs WHERE id = :id")
    suspend fun deleteById(id: Long)

    @Query("DELETE FROM call_logs")
    suspend fun deleteAll()

    @Query("SELECT * FROM call_logs ORDER BY timestamp_ms ASC, id ASC")
    suspend fun getAllOrderedAsc(): List<CallLogDbEntity>

    @Query("SELECT peer, is_outgoing, status, duration_sec, timestamp_ms FROM call_logs")
    suspend fun getAllDedupKeys(): List<CallLogDedupTuple>

    @Query("SELECT COUNT(*) FROM call_logs")
    suspend fun countAll(): Int
}
