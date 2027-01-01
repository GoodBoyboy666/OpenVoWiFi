package com.furwolf.openvowifi.data.backup

import com.furwolf.openvowifi.data.CallLogEntity
import com.furwolf.openvowifi.data.SmsMessageEntity
import com.furwolf.openvowifi.data.VoWiFiConfig

data class Argon2Params(
    val mCostKiB: Int = DEFAULT_MEMORY_KIB,
    val tCost: Int = DEFAULT_ITERATIONS,
    val parallelism: Int = DEFAULT_PARALLELISM
) {
    companion object {
        const val DEFAULT_MEMORY_KIB = 65_536 // 64 MiB
        const val DEFAULT_ITERATIONS = 3
        const val DEFAULT_PARALLELISM = 1

        const val MIN_MEMORY_KIB = 4_096      // 4 MiB
        const val MAX_MEMORY_KIB = 524_288    // 512 MiB
        const val MIN_ITERATIONS = 1
        const val MAX_ITERATIONS = 64
        const val MIN_PARALLELISM = 1
        const val MAX_PARALLELISM = 16
    }

    fun isWithinSafeBounds(): Boolean =
        mCostKiB in MIN_MEMORY_KIB..MAX_MEMORY_KIB &&
            tCost in MIN_ITERATIONS..MAX_ITERATIONS &&
            parallelism in MIN_PARALLELISM..MAX_PARALLELISM
}

enum class BackupImportMode {
    MERGE,
    OVERWRITE
}

data class BackupSmsRecord(
    val peer: String,
    val isOutgoing: Boolean,
    val body: String,
    val timestampMs: Long,
    val status: String,
    val rpMr: Int,
    val isRead: Boolean
) {
    companion object {
        fun fromEntity(entity: SmsMessageEntity): BackupSmsRecord = BackupSmsRecord(
            peer = entity.peer,
            isOutgoing = entity.isOutgoing,
            body = entity.body,
            timestampMs = entity.timestampMs,
            status = entity.status,
            rpMr = entity.rpMr,
            isRead = entity.isRead
        )
    }
}

data class BackupCallLogRecord(
    val peer: String,
    val isOutgoing: Boolean,
    val status: String,
    val durationSec: Int,
    val reason: String,
    val timestampMs: Long
) {
    companion object {
        fun fromEntity(entity: CallLogEntity): BackupCallLogRecord = BackupCallLogRecord(
            peer = entity.peer,
            isOutgoing = entity.isOutgoing,
            status = entity.status,
            durationSec = entity.durationSec,
            reason = entity.reason,
            timestampMs = entity.timestampMs
        )
    }
}

data class BackupPayload(
    val schemaVersion: Int = CURRENT_SCHEMA_VERSION,
    val exportedAtMs: Long,
    val appVersion: String,
    val smsMessages: List<BackupSmsRecord>?,
    val callLogs: List<BackupCallLogRecord>?,
    val config: VoWiFiConfig?
) {
    companion object {
        const val CURRENT_SCHEMA_VERSION = 1
    }

    val hasSms: Boolean get() = smsMessages != null
    val hasCallLogs: Boolean get() = callLogs != null
    val hasConfig: Boolean get() = config != null
}

data class ImportTableStats(
    val inserted: Int,
    val skipped: Int
)

data class ExportBundleResult(
    val encryptedBytes: ByteArray,
    val smsCount: Int,
    val callLogCount: Int,
    val configIncluded: Boolean
)

data class BackupImportResult(
    val smsStats: ImportTableStats?,
    val callLogStats: ImportTableStats?,
    val configImported: Boolean
)

class BackupException(
    val code: ErrorCode,
    override val message: String,
    cause: Throwable? = null
) : Exception(message, cause) {
    enum class ErrorCode {
        INVALID_FORMAT,
        UNSUPPORTED_VERSION,
        WRONG_PASSWORD_OR_CORRUPTED,
        PAYLOAD_TOO_LARGE,
        IO_ERROR
    }
}
