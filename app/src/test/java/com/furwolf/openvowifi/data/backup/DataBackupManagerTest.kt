package com.furwolf.openvowifi.data.backup

import com.furwolf.openvowifi.data.CallLogEntity
import com.furwolf.openvowifi.data.CallLogRepository
import com.furwolf.openvowifi.data.ConfigRepository
import com.furwolf.openvowifi.data.ConversationSummary
import com.furwolf.openvowifi.data.PeerNormalizer
import com.furwolf.openvowifi.data.SmsMessageEntity
import com.furwolf.openvowifi.data.SmsRepository
import com.furwolf.openvowifi.data.VoWiFiConfig
import com.furwolf.openvowifi.data.local.DatabaseTransactionRunner
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.MessageDigest

class DataBackupManagerTest {

    private class DeterministicKeyDeriver : BackupKeyDeriver {
        override fun deriveKey(passwordUtf8: ByteArray, salt: ByteArray, params: Argon2Params): ByteArray {
            val md = MessageDigest.getInstance("SHA-256")
            md.update(passwordUtf8)
            md.update(salt)
            return md.digest()
        }
    }

    private class FakeSmsRepository : SmsRepository {
        val records = mutableListOf<SmsMessageEntity>()
        private var nextId = 1L

        override fun observeConversations(): Flow<List<ConversationSummary>> = flowOf(emptyList())
        override fun observeMessages(rawPeer: String): Flow<List<SmsMessageEntity>> = flowOf(emptyList())
        override fun observeTotalUnreadCount(): Flow<Int> = flowOf(0)

        override suspend fun insertIncoming(rawPeer: String, body: String, timestampMs: Long): Long {
            val id = nextId++
            records.add(
                SmsMessageEntity(id, PeerNormalizer.normalize(rawPeer), false, body, timestampMs, SmsRepository.STATUS_RECEIVED, -1, false)
            )
            return id
        }

        override suspend fun insertOutgoing(rawPeer: String, body: String, timestampMs: Long): Long {
            val id = nextId++
            records.add(
                SmsMessageEntity(id, PeerNormalizer.normalize(rawPeer), true, body, timestampMs, SmsRepository.STATUS_SENDING, -1, true)
            )
            return id
        }

        override suspend fun updateOutgoingSubmitted(id: Long, rpMr: Int, accepted: Boolean) {}
        override suspend fun updateDeliveryByRpMr(rpMr: Int, delivered: Boolean) {}
        override suspend fun markConversationRead(rawPeer: String) {}
        override suspend fun deleteConversation(rawPeer: String) {
            val peer = PeerNormalizer.normalize(rawPeer)
            records.removeAll { it.peer == peer }
        }

        override suspend fun getAllMessages(): List<SmsMessageEntity> = records.toList()

        override suspend fun importMessages(messages: List<BackupSmsRecord>, mode: BackupImportMode): ImportTableStats {
            if (mode == BackupImportMode.OVERWRITE) records.clear()
            var inserted = 0
            var skipped = 0
            for (msg in messages) {
                val peer = PeerNormalizer.normalize(msg.peer)
                val dup = mode == BackupImportMode.MERGE && records.any {
                    it.peer == peer && it.isOutgoing == msg.isOutgoing && it.timestampMs == msg.timestampMs && it.body == msg.body
                }
                if (dup) {
                    skipped++
                } else {
                    records.add(
                        SmsMessageEntity(nextId++, peer, msg.isOutgoing, msg.body, msg.timestampMs, msg.status, msg.rpMr, msg.isRead)
                    )
                    inserted++
                }
            }
            return ImportTableStats(inserted, skipped)
        }
    }

    private class FakeCallLogRepository : CallLogRepository {
        val records = mutableListOf<CallLogEntity>()
        private var nextId = 1L
        var throwOnImport: Throwable? = null

        override fun observeCallLogs(limit: Int): Flow<List<CallLogEntity>> = flowOf(records.take(limit))

        override suspend fun insertCallLog(
            rawPeer: String,
            isOutgoing: Boolean,
            status: String,
            durationSec: Int,
            reason: String,
            timestampMs: Long
        ): Long {
            val id = nextId++
            records.add(CallLogEntity(id, PeerNormalizer.normalize(rawPeer), isOutgoing, status, durationSec, reason, timestampMs))
            return id
        }

        override suspend fun deleteCallLog(id: Long) {
            records.removeAll { it.id == id }
        }

        override suspend fun clearCallLogs() {
            records.clear()
        }

        override suspend fun getAllCallLogs(): List<CallLogEntity> = records.toList()

        override suspend fun importCallLogs(logs: List<BackupCallLogRecord>, mode: BackupImportMode): ImportTableStats {
            throwOnImport?.let { throw it }
            if (mode == BackupImportMode.OVERWRITE) records.clear()
            var inserted = 0
            var skipped = 0
            for (log in logs) {
                val peer = PeerNormalizer.normalize(log.peer)
                val dup = mode == BackupImportMode.MERGE && records.any {
                    it.peer == peer && it.isOutgoing == log.isOutgoing && it.status == log.status &&
                        it.durationSec == log.durationSec && it.timestampMs == log.timestampMs
                }
                if (dup) {
                    skipped++
                } else {
                    records.add(CallLogEntity(nextId++, peer, log.isOutgoing, log.status, log.durationSec, log.reason, log.timestampMs))
                    inserted++
                }
            }
            return ImportTableStats(inserted, skipped)
        }
    }

    private class FakeConfigRepository(initial: VoWiFiConfig = VoWiFiConfig()) : ConfigRepository {
        private val flow = MutableStateFlow(initial)
        override val configFlow: StateFlow<VoWiFiConfig> = flow.asStateFlow()
        override fun getConfig(): VoWiFiConfig = flow.value
        override fun saveConfig(cfg: VoWiFiConfig) {
            flow.value = cfg
        }
    }

    private class RollbackTransactionRunner(
        private val smsRepo: FakeSmsRepository,
        private val callRepo: FakeCallLogRepository
    ) : DatabaseTransactionRunner {
        var txCount = 0

        override suspend fun <T> runInTransaction(block: suspend () -> T): T {
            txCount++
            val smsSnapshot = smsRepo.records.toList()
            val callSnapshot = callRepo.records.toList()
            return try {
                block()
            } catch (e: Throwable) {
                smsRepo.records.clear()
                smsRepo.records.addAll(smsSnapshot)
                callRepo.records.clear()
                callRepo.records.addAll(callSnapshot)
                throw e
            }
        }
    }

    @Test
    fun exportAndImportSupportsMergeDedupAndOverwrite() = runTest {
        val smsRepo = FakeSmsRepository()
        val callRepo = FakeCallLogRepository()
        val configRepo = FakeConfigRepository(VoWiFiConfig(epdgOverride = "epdg.test", apn = "ims", simSlot = 2))
        val txRunner = RollbackTransactionRunner(smsRepo, callRepo)
        val crypto = BackupCrypto(keyDeriver = DeterministicKeyDeriver())
        val manager = DataBackupManager(smsRepo, callRepo, configRepo, txRunner, crypto)

        smsRepo.insertIncoming("+447700900123", "Hello", 1000L)
        callRepo.insertCallLog("+447700900123", true, CallLogRepository.STATUS_CONNECTED, 60, "OK", 2000L)

        val exported = manager.exportEncrypted(
            includeSms = true,
            includeCallLogs = true,
            includeConfig = true,
            password = "StrongPass#1".toCharArray(),
            appVersion = "2.5.0"
        )
        assertEquals(1, exported.smsCount)
        assertEquals(1, exported.callLogCount)
        assertTrue(exported.configIncluded)

        val decrypted = manager.decryptBackup(exported.encryptedBytes, "StrongPass#1".toCharArray())

        // MERGE 导入同一份数据应全部去重跳过
        val mergeRes = manager.applyBackup(
            payload = decrypted,
            includeSms = true,
            includeCallLogs = true,
            includeConfig = false,
            mode = BackupImportMode.MERGE
        )
        assertEquals(ImportTableStats(inserted = 0, skipped = 1), mergeRes.smsStats)
        assertEquals(ImportTableStats(inserted = 0, skipped = 1), mergeRes.callLogStats)
        assertFalse(mergeRes.configImported)

        // OVERWRITE 导入应清空重建
        smsRepo.insertIncoming("+8613800138000", "Extra", 3000L)
        val overwriteRes = manager.applyBackup(
            payload = decrypted,
            includeSms = true,
            includeCallLogs = true,
            includeConfig = true,
            mode = BackupImportMode.OVERWRITE
        )
        assertEquals(ImportTableStats(inserted = 1, skipped = 0), overwriteRes.smsStats)
        assertEquals(ImportTableStats(inserted = 1, skipped = 0), overwriteRes.callLogStats)
        assertTrue(overwriteRes.configImported)
        assertEquals(1, smsRepo.records.size)
        assertEquals(2, txRunner.txCount)
    }

    @Test
    fun applyBackupRollsBackSmsAndSkipsConfigWhenCallImportFails() = runTest {
        val smsRepo = FakeSmsRepository()
        val callRepo = FakeCallLogRepository()
        val originalConfig = VoWiFiConfig(apn = "original", simSlot = VoWiFiConfig.SIM_SLOT_1)
        val configRepo = FakeConfigRepository(originalConfig)
        val txRunner = RollbackTransactionRunner(smsRepo, callRepo)
        val manager = DataBackupManager(
            smsRepo,
            callRepo,
            configRepo,
            txRunner,
            BackupCrypto(keyDeriver = DeterministicKeyDeriver())
        )

        smsRepo.insertIncoming("+8613800138000", "Existing", 100L)
        callRepo.throwOnImport = IllegalStateException("simulated db error")

        val payload = BackupPayload(
            exportedAtMs = 5000L,
            appVersion = "2.5.0",
            smsMessages = listOf(
                BackupSmsRecord("+447700900123", false, "New", 200L, SmsRepository.STATUS_RECEIVED, -1, false)
            ),
            callLogs = listOf(
                BackupCallLogRecord("+447700900123", true, CallLogRepository.STATUS_CONNECTED, 10, "OK", 300L)
            ),
            config = VoWiFiConfig(apn = "changed", simSlot = VoWiFiConfig.SIM_SLOT_2)
        )

        try {
            manager.applyBackup(payload, true, true, true, BackupImportMode.OVERWRITE)
            fail("预期应抛出导入异常")
        } catch (_: IllegalStateException) {
            // expected
        }

        // 验证事务回滚，原有短信完好保留且配置未被覆盖
        assertEquals(1, smsRepo.records.size)
        assertEquals("Existing", smsRepo.records.first().body)
        assertEquals(originalConfig, configRepo.getConfig())
    }
}
