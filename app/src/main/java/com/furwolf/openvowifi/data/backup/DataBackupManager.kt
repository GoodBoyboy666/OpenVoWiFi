package com.furwolf.openvowifi.data.backup

import com.furwolf.openvowifi.data.CallLogRepository
import com.furwolf.openvowifi.data.SmsRepository
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

class DataBackupManager(
    private val smsRepo: SmsRepository,
    private val callLogRepo: CallLogRepository,
    private val crypto: BackupCrypto = BackupCrypto()
) {
    companion object {
        private val fileNameFormatter = DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss", Locale.US)

        fun defaultBackupFileName(timestampMs: Long = System.currentTimeMillis()): String {
            val stamp = Instant.ofEpochMilli(timestampMs)
                .atZone(ZoneId.systemDefault())
                .format(fileNameFormatter)
            return "OpenVoWiFi_Backup_$stamp.ovwbak"
        }
    }

    fun exportEncrypted(
        includeSms: Boolean,
        includeCallLogs: Boolean,
        includeConfig: Boolean,
        password: CharArray,
        appVersion: String
    ): ExportBundleResult {
        if (!includeSms && !includeCallLogs && !includeConfig) {
            throw BackupException(BackupException.ErrorCode.INVALID_FORMAT, "请至少选择一项要导出的数据")
        }
        val smsRecords = if (includeSms) {
            smsRepo.getAllMessages().map { BackupSmsRecord.fromEntity(it) }
        } else {
            null
        }
        val callRecords = if (includeCallLogs) {
            callLogRepo.getAllCallLogs().map { BackupCallLogRecord.fromEntity(it) }
        } else {
            null
        }
        val config = if (includeConfig) smsRepo.loadConfig() else null

        val payload = BackupPayload(
            exportedAtMs = System.currentTimeMillis(),
            appVersion = appVersion,
            smsMessages = smsRecords,
            callLogs = callRecords,
            config = config
        )
        val jsonBytes = BackupJsonCodec.encode(payload)
        val encryptedBytes = crypto.encrypt(jsonBytes, password)
        return ExportBundleResult(
            encryptedBytes = encryptedBytes,
            smsCount = smsRecords?.size ?: 0,
            callLogCount = callRecords?.size ?: 0,
            configIncluded = config != null
        )
    }

    fun inspectEncryptedHeader(rawBytes: ByteArray): BackupEnvelopeHeader =
        crypto.validateHeader(rawBytes)

    fun decryptBackup(rawBytes: ByteArray, password: CharArray): BackupPayload {
        val jsonBytes = crypto.decrypt(rawBytes, password)
        return BackupJsonCodec.decode(jsonBytes)
    }

    fun applyBackup(
        payload: BackupPayload,
        includeSms: Boolean,
        includeCallLogs: Boolean,
        includeConfig: Boolean,
        mode: BackupImportMode
    ): BackupImportResult {
        val smsStats = if (includeSms && payload.smsMessages != null) {
            smsRepo.importMessages(payload.smsMessages, mode)
        } else {
            null
        }
        val callLogStats = if (includeCallLogs && payload.callLogs != null) {
            callLogRepo.importCallLogs(payload.callLogs, mode)
        } else {
            null
        }
        val configImported = if (includeConfig && payload.config != null) {
            smsRepo.saveConfig(payload.config)
            true
        } else {
            false
        }
        return BackupImportResult(
            smsStats = smsStats,
            callLogStats = callLogStats,
            configImported = configImported
        )
    }
}
