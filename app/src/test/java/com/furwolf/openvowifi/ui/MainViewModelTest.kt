package com.furwolf.openvowifi.ui

import com.furwolf.openvowifi.data.CallLogEntity
import com.furwolf.openvowifi.data.CallLogRepository
import com.furwolf.openvowifi.data.ConfigRepository
import com.furwolf.openvowifi.data.ConversationSummary
import com.furwolf.openvowifi.data.PeerNormalizer
import com.furwolf.openvowifi.data.SmsMessageEntity
import com.furwolf.openvowifi.data.SmsRepository
import com.furwolf.openvowifi.data.VoWiFiConfig
import com.furwolf.openvowifi.data.backup.BackupCallLogRecord
import com.furwolf.openvowifi.data.backup.BackupCrypto
import com.furwolf.openvowifi.data.backup.BackupImportMode
import com.furwolf.openvowifi.data.backup.BackupSmsRecord
import com.furwolf.openvowifi.data.backup.DataBackupManager
import com.furwolf.openvowifi.data.backup.ImportTableStats
import com.furwolf.openvowifi.data.local.DatabaseMigrationCoordinator
import com.furwolf.openvowifi.data.local.DatabaseMigrationState
import com.furwolf.openvowifi.data.local.DatabaseTransactionRunner
import com.furwolf.openvowifi.data.local.LegacyDatabaseCounts
import com.furwolf.openvowifi.data.local.LegacyDatabaseSource
import com.furwolf.openvowifi.data.local.MigrationStateStore
import com.furwolf.openvowifi.data.local.MigrationTargetStore
import com.furwolf.openvowifi.data.local.entity.CallLogDbEntity
import com.furwolf.openvowifi.data.local.entity.SmsMessageDbEntity
import com.furwolf.openvowifi.service.VoWiFiForegroundService
import com.furwolf.openvowifi.service.VoWiFiServiceController
import com.furwolf.openvowifi.service.VoWiFiSessionStateHolder
import com.furwolf.openvowifi.sim.CardProfileReadResult
import com.furwolf.openvowifi.sim.SimDiagnosticsInteractor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class MainViewModelTest {

    private val testDispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private class FakeSmsRepo : SmsRepository {
        var observeConversationsCalls = 0
        val markedReadPeers = mutableListOf<String>()
        private val messagesFlow = MutableStateFlow<List<SmsMessageEntity>>(emptyList())

        fun setMessages(list: List<SmsMessageEntity>) {
            messagesFlow.value = list
        }

        override fun observeConversations(): Flow<List<ConversationSummary>> {
            observeConversationsCalls++
            return messagesFlow.map { list ->
                list.groupBy { it.peer }.map { (peer, msgs) ->
                    val last = msgs.maxBy { it.timestampMs }
                    ConversationSummary(
                        peer = peer,
                        lastBody = last.body,
                        lastTimestampMs = last.timestampMs,
                        lastIsOutgoing = last.isOutgoing,
                        unreadCount = msgs.count { !it.isRead },
                        totalCount = msgs.size
                    )
                }
            }
        }

        override fun observeMessages(rawPeer: String): Flow<List<SmsMessageEntity>> {
            val peer = PeerNormalizer.normalize(rawPeer)
            return messagesFlow.map { list -> list.filter { it.peer == peer } }
        }

        override fun observeTotalUnreadCount(): Flow<Int> =
            messagesFlow.map { list -> list.count { !it.isRead } }

        override suspend fun insertIncoming(rawPeer: String, body: String, timestampMs: Long): Long = 1L
        override suspend fun insertOutgoing(rawPeer: String, body: String, timestampMs: Long): Long = 1L
        override suspend fun updateOutgoingSubmitted(id: Long, rpMr: Int, accepted: Boolean) {}
        override suspend fun updateDeliveryByRpMr(rpMr: Int, delivered: Boolean) {}
        override suspend fun markConversationRead(rawPeer: String) {
            val peer = PeerNormalizer.normalize(rawPeer)
            markedReadPeers.add(peer)
            messagesFlow.value = messagesFlow.value.map {
                if (it.peer == peer) it.copy(isRead = true) else it
            }
        }

        override suspend fun deleteConversation(rawPeer: String) {
            val peer = PeerNormalizer.normalize(rawPeer)
            messagesFlow.value = messagesFlow.value.filterNot { it.peer == peer }
        }

        override suspend fun getAllMessages(): List<SmsMessageEntity> = messagesFlow.value
        override suspend fun importMessages(messages: List<BackupSmsRecord>, mode: BackupImportMode): ImportTableStats =
            ImportTableStats(0, 0)
    }

    private class FakeCallLogRepo : CallLogRepository {
        private val flow = MutableStateFlow<List<CallLogEntity>>(emptyList())
        override fun observeCallLogs(limit: Int): Flow<List<CallLogEntity>> = flow
        override suspend fun insertCallLog(
            rawPeer: String,
            isOutgoing: Boolean,
            status: String,
            durationSec: Int,
            reason: String,
            timestampMs: Long
        ): Long = 1L

        override suspend fun deleteCallLog(id: Long) {}
        override suspend fun clearCallLogs() {
            flow.value = emptyList()
        }

        override suspend fun getAllCallLogs(): List<CallLogEntity> = flow.value
        override suspend fun importCallLogs(logs: List<BackupCallLogRecord>, mode: BackupImportMode): ImportTableStats =
            ImportTableStats(0, 0)
    }

    private class FakeConfigRepo : ConfigRepository {
        private val flow = MutableStateFlow(VoWiFiConfig())
        override val configFlow: StateFlow<VoWiFiConfig> = flow.asStateFlow()
        override fun getConfig(): VoWiFiConfig = flow.value
        override fun saveConfig(cfg: VoWiFiConfig) {
            flow.value = cfg
        }
    }

    private class FakeServiceController : VoWiFiServiceController {
        var startCount = 0
        var stopCount = 0
        var refreshNotifCount = 0

        override fun startOnline() {
            startCount++
        }

        override fun stopOnline() {
            stopCount++
        }

        override fun sendSms(destNumber: String, text: String, smscOverride: String) {}
        override fun placeCall(destNumber: String) {}
        override fun answerCall(callId: String): Boolean = true
        override fun rejectIncomingCall(callId: String) {}
        override fun hangupCall(callId: String) {}
        override fun toggleMute(): Boolean = false
        override fun toggleSpeaker(): Boolean = false
        override fun sendDtmf(digit: Char) {}
        override fun consumeIncomingAnswerToken(callId: String, token: String?): Boolean = false
        override fun refreshNotification() {
            refreshNotifCount++
        }
    }

    private class FakeDiagnosticsInteractor : SimDiagnosticsInteractor {
        var readProfileCalls = 0
        override suspend fun readProfile(simSlot: Int): CardProfileReadResult {
            readProfileCalls++
            return CardProfileReadResult("SIM$simSlot OK", "epdg.auto", "+44123")
        }

        override suspend fun testEpdg(config: VoWiFiConfig) {}
        override suspend fun runFullProbe(simSlot: Int) {}
        override suspend fun testEnvelope(simSlot: Int, plmn: String): CardProfileReadResult? = null
    }

    private fun buildMigrationCoordinator(hasLegacyData: Boolean): DatabaseMigrationCoordinator {
        val sampleSms = if (hasLegacyData) {
            listOf(SmsMessageDbEntity(peer = "+441", isOutgoing = false, body = "old", timestampMs = 1L, status = SmsRepository.STATUS_RECEIVED))
        } else {
            emptyList()
        }
        val source = object : LegacyDatabaseSource {
            private var exists = hasLegacyData
            override fun hasLegacyDatabases(): Boolean = exists
            override fun inspectLegacyCounts(): LegacyDatabaseCounts =
                LegacyDatabaseCounts(sampleSms.size, 0, exists, false)

            override fun readLegacySmsMessages(): List<SmsMessageDbEntity> = sampleSms
            override fun readLegacyCallLogs(): List<CallLogDbEntity> = emptyList()
            override fun deleteLegacyDatabases() {
                exists = false
            }
        }
        val target = object : MigrationTargetStore {
            override suspend fun replaceAndVerify(smsMessages: List<SmsMessageDbEntity>, callLogs: List<CallLogDbEntity>) {}
        }
        val store = object : MigrationStateStore {
            private var migrated = false
            override fun isMigrated(): Boolean = migrated
            override fun markMigrated() {
                migrated = true
            }
        }
        return DatabaseMigrationCoordinator(source, target, store, testDispatcher)
    }

    @Test
    fun roomFlowsAndAutoCardReadStayGatedUntilExplicitUpgradeCompletes() = runTest(testDispatcher) {
        val smsRepo = FakeSmsRepo()
        val callRepo = FakeCallLogRepo()
        val configRepo = FakeConfigRepo()
        val stateHolder = VoWiFiSessionStateHolder()
        val controller = FakeServiceController()
        val diagnostics = FakeDiagnosticsInteractor()
        val migration = buildMigrationCoordinator(hasLegacyData = true)
        val backupManager = DataBackupManager(
            smsRepo,
            callRepo,
            configRepo,
            object : DatabaseTransactionRunner {
                override suspend fun <T> runInTransaction(block: suspend () -> T): T = block()
            },
            BackupCrypto()
        )

        val vm = MainViewModel(
            migrationCoordinator = migration,
            smsRepo = smsRepo,
            callLogRepo = callRepo,
            configRepo = configRepo,
            backupManager = backupManager,
            sessionStateHolder = stateHolder,
            serviceController = controller,
            diagnosticsInteractor = diagnostics,
            ioDispatcher = testDispatcher
        )

        val uiJob = launch { vm.uiState.collect {} }
        advanceUntilIdle()

        // 升级完成前处于 Required 态：既不订阅 Room，也不自动读卡
        assertEquals(DatabaseMigrationState.Required(smsCount = 1, callLogCount = 0), vm.migrationState.value)
        assertEquals(0, smsRepo.observeConversationsCalls)
        assertEquals(0, diagnostics.readProfileCalls)

        // 用户点击升级按钮：先进入 Completed 确认页，仍未触发 Room 订阅
        vm.onStartDatabaseMigration()
        advanceUntilIdle()

        assertEquals(DatabaseMigrationState.Completed(smsCount = 1, callLogCount = 0), vm.migrationState.value)
        assertEquals(0, smsRepo.observeConversationsCalls)
        assertEquals(0, diagnostics.readProfileCalls)

        // 用户点击「进入应用」确认后，切至 Ready 并开始订阅与读卡
        vm.onCompleteDatabaseMigration()
        advanceUntilIdle()

        assertEquals(DatabaseMigrationState.Ready, vm.migrationState.value)
        assertEquals(1, smsRepo.observeConversationsCalls)
        assertEquals(1, diagnostics.readProfileCalls)
        assertEquals("SIM1 OK", vm.uiState.value.cardInfoText)

        uiJob.cancel()
    }

    @Test
    fun reactiveSmsFlowAutoMarksReadAndGuardsSimSwitchWhenOnline() = runTest(testDispatcher) {
        val smsRepo = FakeSmsRepo()
        val callRepo = FakeCallLogRepo()
        val configRepo = FakeConfigRepo()
        val stateHolder = VoWiFiSessionStateHolder()
        val controller = FakeServiceController()
        val diagnostics = FakeDiagnosticsInteractor()
        val migration = buildMigrationCoordinator(hasLegacyData = false)
        val backupManager = DataBackupManager(
            smsRepo,
            callRepo,
            configRepo,
            object : DatabaseTransactionRunner {
                override suspend fun <T> runInTransaction(block: suspend () -> T): T = block()
            },
            BackupCrypto()
        )

        val vm = MainViewModel(
            migrationCoordinator = migration,
            smsRepo = smsRepo,
            callLogRepo = callRepo,
            configRepo = configRepo,
            backupManager = backupManager,
            sessionStateHolder = stateHolder,
            serviceController = controller,
            diagnosticsInteractor = diagnostics,
            ioDispatcher = testDispatcher
        )

        val effects = mutableListOf<MainUiEffect>()
        val uiJob = launch { vm.uiState.collect {} }
        val effectJob = launch { vm.effects.collect { effects.add(it) } }
        advanceUntilIdle()

        smsRepo.setMessages(
            listOf(
                SmsMessageEntity(1L, "+447700900123", false, "Hi", 1000L, SmsRepository.STATUS_RECEIVED, -1, false)
            )
        )
        advanceUntilIdle()
        assertEquals(1, vm.uiState.value.totalUnread)
        assertEquals(1, vm.uiState.value.conversations.size)

        vm.onOpenChat("+44 7700-900123")
        advanceUntilIdle()
        assertEquals("+447700900123", vm.uiState.value.activeChatPeer)
        assertEquals(0, vm.uiState.value.totalUnread)
        assertTrue(smsRepo.markedReadPeers.contains("+447700900123"))

        vm.onCloseChat()
        advanceUntilIdle()
        assertNull(vm.uiState.value.activeChatPeer)

        // 在线时禁止切换 SIM 卡
        stateHolder.updateConnection(VoWiFiForegroundService.ConnState.ONLINE, "在线", "+44")
        advanceUntilIdle()
        vm.onSelectSimSlot(VoWiFiConfig.SIM_SLOT_2)
        advanceUntilIdle()
        assertEquals(VoWiFiConfig.SIM_SLOT_1, configRepo.getConfig().normalizedSimSlot)
        assertTrue(effects.any { it is MainUiEffect.ShowToast && it.message.contains("请先断开") })

        // 服务事件触发通话结束 Toast
        stateHolder.emitCallEnded("对方挂断")
        advanceUntilIdle()
        assertTrue(effects.any { it is MainUiEffect.ShowToast && it.message.contains("通话结束：对方挂断") })

        uiJob.cancel()
        effectJob.cancel()
    }
}
