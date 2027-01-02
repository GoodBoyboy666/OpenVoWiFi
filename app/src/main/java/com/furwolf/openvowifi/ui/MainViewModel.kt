package com.furwolf.openvowifi.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.furwolf.openvowifi.data.CallLogRepository
import com.furwolf.openvowifi.data.ConfigRepository
import com.furwolf.openvowifi.data.PeerNormalizer
import com.furwolf.openvowifi.data.SmsRepository
import com.furwolf.openvowifi.data.VoWiFiConfig
import com.furwolf.openvowifi.data.backup.BackupException
import com.furwolf.openvowifi.data.backup.BackupImportMode
import com.furwolf.openvowifi.data.backup.BackupPayload
import com.furwolf.openvowifi.data.backup.DataBackupManager
import com.furwolf.openvowifi.data.local.DatabaseMigrationCoordinator
import com.furwolf.openvowifi.data.local.DatabaseMigrationState
import com.furwolf.openvowifi.di.IoDispatcher
import com.furwolf.openvowifi.ims.ImsSipClient
import com.furwolf.openvowifi.service.VoWiFiForegroundService
import com.furwolf.openvowifi.service.VoWiFiServiceController
import com.furwolf.openvowifi.service.VoWiFiServiceEvent
import com.furwolf.openvowifi.service.VoWiFiSessionStateHolder
import com.furwolf.openvowifi.sim.SimDiagnosticsInteractor
import com.furwolf.openvowifi.ui.screens.BackupUiState
import com.furwolf.openvowifi.ui.screens.ImportPasswordPrompt
import com.furwolf.openvowifi.ui.screens.ImportPreviewPrompt
import com.furwolf.openvowifi.ui.screens.OpenVoWiFiActions
import com.furwolf.openvowifi.ui.screens.OpenVoWiFiUiState
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.filter
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Arrays
import java.util.concurrent.atomic.AtomicLong
import javax.inject.Inject

sealed interface MainUiEffect {
    data class ShowToast(val message: String, val longDuration: Boolean = false) : MainUiEffect
    data class CopyToClipboard(val label: String, val text: String) : MainUiEffect
    data object RequestNotifPermission : MainUiEffect
    data object RequestMicPermission : MainUiEffect
    data class LaunchExportDocument(val suggestedFileName: String) : MainUiEffect
    data object LaunchImportDocument : MainUiEffect
}

@OptIn(ExperimentalCoroutinesApi::class)
@HiltViewModel
class MainViewModel @Inject constructor(
    private val migrationCoordinator: DatabaseMigrationCoordinator,
    private val smsRepo: SmsRepository,
    private val callLogRepo: CallLogRepository,
    private val configRepo: ConfigRepository,
    private val backupManager: DataBackupManager,
    private val sessionStateHolder: VoWiFiSessionStateHolder,
    private val serviceController: VoWiFiServiceController,
    private val diagnosticsInteractor: SimDiagnosticsInteractor,
    @IoDispatcher private val ioDispatcher: CoroutineDispatcher
) : ViewModel(), OpenVoWiFiActions {

    private data class LocalUiState(
        val currentTab: Int = 0,
        val activeChatPeer: String? = null,
        val callMinimized: Boolean = false,
        val lastTrackedCallId: String? = null,
        val cardInfoText: String = "点击下方「读取当前卡」查看当前激活的 SIM / eSIM 信息",
        val defaultEpdgHint: String = "",
        val cardLearnedSmsc: String? = null,
        val hasNotifPermission: Boolean = true,
        val hasMicPermission: Boolean = true,
        val backup: BackupUiState = BackupUiState()
    )

    private class PendingExportRequest(
        val password: CharArray,
        val includeSms: Boolean,
        val includeCallLogs: Boolean,
        val includeConfig: Boolean
    ) {
        fun clearPassword() {
            Arrays.fill(password, '\u0000')
        }
    }

    val migrationState: StateFlow<DatabaseMigrationState> = migrationCoordinator.state

    private val localState = MutableStateFlow(LocalUiState())
    private val _effects = MutableSharedFlow<MainUiEffect>(extraBufferCapacity = 32)
    val effects: SharedFlow<MainUiEffect> = _effects.asSharedFlow()

    private var pendingExportRequest: PendingExportRequest? = null
    private var pendingImportDisplayName: String = ""
    private var pendingImportRawBytes: ByteArray? = null
    private var pendingImportPayload: BackupPayload? = null

    private var pendingDialNumber: String? = null
    private var pendingAnswerCallId: String? = null
    private var micRequestInFlight: Boolean = false
    private val readProfileGen = AtomicLong(0)

    private val conversationsFlow = migrationState.flatMapLatest { state ->
        if (state is DatabaseMigrationState.Ready) smsRepo.observeConversations() else flowOf(emptyList())
    }

    private val activePeerFlow = localState.map { it.activeChatPeer }.distinctUntilChanged()

    private val chatMessagesFlow = combine(migrationState, activePeerFlow) { state, peer ->
        state to peer
    }.flatMapLatest { (state, peer) ->
        if (state is DatabaseMigrationState.Ready && peer != null) {
            smsRepo.observeMessages(peer)
        } else {
            flowOf(emptyList())
        }
    }

    private val totalUnreadFlow = migrationState.flatMapLatest { state ->
        if (state is DatabaseMigrationState.Ready) smsRepo.observeTotalUnreadCount() else flowOf(0)
    }

    private val callLogsFlow = migrationState.flatMapLatest { state ->
        if (state is DatabaseMigrationState.Ready) callLogRepo.observeCallLogs() else flowOf(emptyList())
    }

    private val dataSnapshotFlow = combine(
        conversationsFlow,
        chatMessagesFlow,
        totalUnreadFlow,
        callLogsFlow,
        configRepo.configFlow
    ) { conversations, chatMessages, totalUnread, callLogs, config ->
        DataSnapshot(
            conversations = conversations,
            chatMessages = chatMessages,
            totalUnread = totalUnread,
            callLogs = callLogs,
            config = config
        )
    }

    private data class DataSnapshot(
        val conversations: List<com.furwolf.openvowifi.data.ConversationSummary>,
        val chatMessages: List<com.furwolf.openvowifi.data.SmsMessageEntity>,
        val totalUnread: Int,
        val callLogs: List<com.furwolf.openvowifi.data.CallLogEntity>,
        val config: VoWiFiConfig
    )

    val uiState: StateFlow<OpenVoWiFiUiState> = combine(
        dataSnapshotFlow,
        sessionStateHolder.sessionState,
        sessionStateHolder.logLines,
        localState
    ) { data, session, logs, local ->
        val liveCall = session.activeCall?.takeUnless { it.state == ImsSipClient.CallState.IDLE }
        val minimized = liveCall != null &&
            liveCall.callId == local.lastTrackedCallId &&
            local.callMinimized
        OpenVoWiFiUiState(
            connState = session.connState,
            statusText = session.statusText,
            phoneLabel = session.phoneLabel,
            serviceSimSlot = session.serviceSimSlot,
            learnedSmsc = session.learnedSmsc ?: local.cardLearnedSmsc,
            currentTab = local.currentTab,
            activeChatPeer = local.activeChatPeer,
            conversations = data.conversations,
            chatMessages = data.chatMessages,
            totalUnread = data.totalUnread,
            callLogs = data.callLogs,
            activeCall = liveCall,
            callMinimized = minimized,
            isMuted = liveCall != null && session.isMuted,
            isSpeakerOn = liveCall != null && session.isSpeakerOn,
            cardInfoText = local.cardInfoText,
            defaultEpdgHint = local.defaultEpdgHint,
            config = data.config,
            hasNotifPermission = local.hasNotifPermission,
            hasMicPermission = local.hasMicPermission,
            logLines = logs,
            backup = local.backup
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000L),
        initialValue = OpenVoWiFiUiState(config = configRepo.getConfig())
    )

    init {
        viewModelScope.launch {
            migrationCoordinator.initializeIfNeeded()
        }

        // 首次进入 Ready 且离线时自动读卡，迁移完成前绝不提前读卡
        viewModelScope.launch {
            migrationState
                .filter { it is DatabaseMigrationState.Ready }
                .take(1)
                .collect {
                    if (sessionStateHolder.sessionState.value.connState == VoWiFiForegroundService.ConnState.OFFLINE) {
                        runReadProfile()
                    }
                }
        }

        // 监听通话状态变化以自动维护最小化与待接听/待拨号状态
        viewModelScope.launch {
            sessionStateHolder.sessionState
                .map { it.activeCall?.takeUnless { c -> c.state == ImsSipClient.CallState.IDLE } }
                .distinctUntilChanged()
                .collect { call ->
                    if (call != null) pendingDialNumber = null
                    if (pendingAnswerCallId != null &&
                        (call?.state != ImsSipClient.CallState.INCOMING_RINGING || call.callId != pendingAnswerCallId)
                    ) {
                        pendingAnswerCallId = null
                    }
                    localState.update { cur ->
                        val sameCall = call != null && call.callId == cur.lastTrackedCallId
                        cur.copy(
                            lastTrackedCallId = call?.callId,
                            callMinimized = sameCall && cur.callMinimized
                        )
                    }
                }
        }

        // 服务事件（如通话结束提示）
        viewModelScope.launch {
            sessionStateHolder.events.collect { event ->
                when (event) {
                    is VoWiFiServiceEvent.CallEnded -> {
                        emitToast("通话结束：${event.reason}")
                    }
                }
            }
        }

        // 正在浏览某聊天会话时收到该联系人未读消息，自动标记已读
        viewModelScope.launch {
            combine(activePeerFlow, chatMessagesFlow) { peer, msgs -> peer to msgs }
                .collect { (peer, msgs) ->
                    if (peer != null && msgs.any { !it.isRead }) {
                        withContext(ioDispatcher) {
                            smsRepo.markConversationRead(peer)
                        }
                        serviceController.refreshNotification()
                    }
                }
        }
    }

    override fun onCleared() {
        super.onCleared()
        pendingExportRequest?.clearPassword()
        pendingExportRequest = null
        pendingImportRawBytes = null
        pendingImportPayload = null
    }

    // =========================================================================
    // 数据库显式升级（方案 A）
    // =========================================================================

    fun onStartDatabaseMigration() {
        viewModelScope.launch {
            migrationCoordinator.runMigration()
        }
    }

    fun onCompleteDatabaseMigration() {
        migrationCoordinator.acknowledgeCompleted()
    }

    // =========================================================================
    // 权限与外部 Intent 桥接
    // =========================================================================

    fun updatePermissions(hasNotifPermission: Boolean, hasMicPermission: Boolean) {
        localState.update {
            it.copy(
                hasNotifPermission = hasNotifPermission,
                hasMicPermission = hasMicPermission
            )
        }
    }

    fun onNotifPermissionResult(granted: Boolean) {
        localState.update { it.copy(hasNotifPermission = granted) }
        if (granted) serviceController.refreshNotification()
    }

    fun onMicPermissionResult(granted: Boolean) {
        micRequestInFlight = false
        val dialNumber = pendingDialNumber
        val answerCallId = pendingAnswerCallId
        pendingDialNumber = null
        pendingAnswerCallId = null
        localState.update { it.copy(hasMicPermission = granted) }

        if (!granted) {
            emitToast("未授予麦克风权限，无法进行语音通话", longDuration = true)
        } else if (answerCallId != null && isRinging(answerCallId)) {
            serviceController.answerCall(answerCallId)
        } else if (!dialNumber.isNullOrBlank()) {
            executePlaceCall(dialNumber)
        }
    }

    fun expandCallOverlay(callId: String) {
        if (liveCall()?.callId != callId) return
        localState.update { it.copy(lastTrackedCallId = callId, callMinimized = false) }
    }

    fun consumeIncomingAnswerToken(callId: String, token: String?): Boolean =
        serviceController.consumeIncomingAnswerToken(callId, token)

    fun answerCallWithPermissionCheck(callId: String) {
        if (micRequestInFlight || !isRinging(callId)) return
        if (localState.value.hasMicPermission) {
            serviceController.answerCall(callId)
        } else {
            requestMic(answerId = callId)
        }
    }

    // =========================================================================
    // OpenVoWiFiActions
    // =========================================================================

    override fun onSelectTab(tab: Int) {
        localState.update { it.copy(currentTab = tab) }
    }

    override fun onToggleOnline() {
        if (migrationState.value !is DatabaseMigrationState.Ready) return
        when (sessionStateHolder.sessionState.value.connState) {
            VoWiFiForegroundService.ConnState.OFFLINE -> {
                configRepo.saveConfig(configRepo.getConfig())
                serviceController.startOnline()
            }
            VoWiFiForegroundService.ConnState.ONLINE,
            VoWiFiForegroundService.ConnState.CONNECTING -> {
                serviceController.stopOnline()
            }
        }
    }

    override fun onOpenChat(peer: String) {
        val normalized = PeerNormalizer.normalize(peer)
        localState.update { it.copy(currentTab = 0, activeChatPeer = normalized) }
        if (migrationState.value is DatabaseMigrationState.Ready) {
            viewModelScope.launch(ioDispatcher) {
                smsRepo.markConversationRead(normalized)
                serviceController.refreshNotification()
            }
        }
    }

    override fun onCloseChat() {
        localState.update { it.copy(activeChatPeer = null) }
    }

    override fun onSendSms(peer: String, text: String) {
        if (sessionStateHolder.sessionState.value.connState != VoWiFiForegroundService.ConnState.ONLINE) {
            emitToast("请先点击右上角「上线」")
            return
        }
        val cfg = configRepo.getConfig()
        configRepo.saveConfig(cfg)
        serviceController.sendSms(peer, text, cfg.smscOverride)
    }

    override fun onDeleteConversation(peer: String) {
        val normalized = PeerNormalizer.normalize(peer)
        localState.update { cur ->
            if (cur.activeChatPeer == normalized) cur.copy(activeChatPeer = null) else cur
        }
        viewModelScope.launch(ioDispatcher) {
            smsRepo.deleteConversation(normalized)
            serviceController.refreshNotification()
        }
    }

    override fun onPlaceCall(destNumber: String) {
        if (destNumber.isBlank() || micRequestInFlight || liveCall() != null) return
        if (sessionStateHolder.sessionState.value.connState != VoWiFiForegroundService.ConnState.ONLINE) {
            emitToast("请先点击右上角「上线」")
            return
        }
        if (!localState.value.hasMicPermission) {
            requestMic(dialNumber = destNumber)
            return
        }
        executePlaceCall(destNumber)
    }

    override fun onDeleteCallLog(id: Long) {
        viewModelScope.launch(ioDispatcher) {
            callLogRepo.deleteCallLog(id)
        }
    }

    override fun onClearCallLogs() {
        viewModelScope.launch(ioDispatcher) {
            callLogRepo.clearCallLogs()
        }
    }

    override fun onAnswerCall(callId: String) {
        if (liveCall()?.callId == callId) {
            answerCallWithPermissionCheck(callId)
        }
    }

    override fun onHangupCall(callId: String) {
        val call = liveCall()?.takeIf { it.callId == callId } ?: return
        pendingAnswerCallId = null
        if (call.state == ImsSipClient.CallState.INCOMING_RINGING) {
            serviceController.rejectIncomingCall(callId)
        } else {
            serviceController.hangupCall(callId)
        }
    }

    override fun onToggleMute() {
        serviceController.toggleMute()
    }

    override fun onToggleSpeaker() {
        serviceController.toggleSpeaker()
    }

    override fun onSendDtmf(digit: Char) {
        serviceController.sendDtmf(digit)
    }

    override fun onMinimizeCall(minimized: Boolean) {
        val callId = liveCall()?.callId
        localState.update { it.copy(lastTrackedCallId = callId, callMinimized = minimized) }
    }

    override fun onUpdateConfig(config: VoWiFiConfig, showToast: Boolean) {
        val normalized = config.copy(simSlot = config.normalizedSimSlot)
        configRepo.saveConfig(normalized)
        if (showToast) {
            emitToast("配置已保存")
        }
    }

    override fun onSelectSimSlot(slot: Int) {
        val targetSlot = VoWiFiConfig.normalizeSimSlot(slot)
        if (sessionStateHolder.sessionState.value.connState != VoWiFiForegroundService.ConnState.OFFLINE) {
            emitToast("服务在线中，请先断开再切换 SIM 卡")
            return
        }
        val current = configRepo.getConfig()
        if (current.normalizedSimSlot == targetSlot) return
        configRepo.saveConfig(current.copy(simSlot = targetSlot))
        localState.update {
            it.copy(
                defaultEpdgHint = "",
                cardLearnedSmsc = null
            )
        }
        runReadProfile()
    }

    override fun onReadCard() {
        runReadProfile()
    }

    override fun onTestEpdg() {
        if (sessionStateHolder.sessionState.value.connState != VoWiFiForegroundService.ConnState.OFFLINE) {
            emitToast("请先断开在线服务再测试 ePDG")
            return
        }
        val cfg = configRepo.getConfig()
        configRepo.saveConfig(cfg)
        sessionStateHolder.clearLogs()
        localState.update { it.copy(currentTab = 3) }
        viewModelScope.launch {
            diagnosticsInteractor.testEpdg(cfg)
        }
    }

    override fun onRunSimProbe() {
        if (sessionStateHolder.sessionState.value.connState != VoWiFiForegroundService.ConnState.OFFLINE) {
            emitToast("请先断开在线服务再执行诊断")
            return
        }
        val simSlot = configRepo.getConfig().normalizedSimSlot
        sessionStateHolder.clearLogs()
        localState.update { it.copy(currentTab = 3) }
        viewModelScope.launch {
            diagnosticsInteractor.runFullProbe(simSlot)
        }
    }

    override fun onTestEnvelope(plmn: String) {
        if (sessionStateHolder.sessionState.value.connState != VoWiFiForegroundService.ConnState.OFFLINE) {
            emitToast("请先断开在线服务再测试 ENVELOPE")
            return
        }
        val simSlot = configRepo.getConfig().normalizedSimSlot
        val gen = readProfileGen.incrementAndGet()
        sessionStateHolder.clearLogs()
        localState.update { it.copy(currentTab = 3) }
        viewModelScope.launch {
            val result = diagnosticsInteractor.testEnvelope(simSlot, plmn) ?: return@launch
            if (gen == readProfileGen.get()) {
                localState.update { cur ->
                    cur.copy(
                        cardInfoText = result.summaryText,
                        defaultEpdgHint = result.defaultEpdgHint,
                        cardLearnedSmsc = result.learnedSmsc ?: cur.cardLearnedSmsc
                    )
                }
            }
        }
    }

    override fun onRequestNotifPermission() {
        _effects.tryEmit(MainUiEffect.RequestNotifPermission)
    }

    override fun onRequestMicPermission() {
        requestMic()
    }

    override fun onClearLogs() {
        sessionStateHolder.clearLogs()
    }

    override fun onCopyText(label: String, text: String) {
        _effects.tryEmit(MainUiEffect.CopyToClipboard(label, text))
    }

    // =========================================================================
    // 加密备份与恢复状态机
    // =========================================================================

    override fun onOpenExportBackup() {
        if (localState.value.backup.busyMessage != null) return
        localState.update { it.copy(backup = it.backup.copy(showExportDialog = true)) }
    }

    override fun onDismissExportBackup() {
        localState.update { it.copy(backup = it.backup.copy(showExportDialog = false)) }
    }

    override fun onConfirmExportBackup(
        password: CharArray,
        includeSms: Boolean,
        includeCallLogs: Boolean,
        includeConfig: Boolean
    ) {
        localState.update { it.copy(backup = it.backup.copy(showExportDialog = false)) }
        pendingExportRequest?.clearPassword()
        pendingExportRequest = PendingExportRequest(
            password = password,
            includeSms = includeSms,
            includeCallLogs = includeCallLogs,
            includeConfig = includeConfig
        )
        configRepo.saveConfig(configRepo.getConfig())
        _effects.tryEmit(MainUiEffect.LaunchExportDocument(DataBackupManager.defaultBackupFileName()))
    }

    fun onExportDocumentCancelled() {
        pendingExportRequest?.clearPassword()
        pendingExportRequest = null
    }

    fun onExportDocumentSelected(
        appVersion: String,
        writeBytes: suspend (ByteArray) -> Unit
    ) {
        val req = pendingExportRequest ?: return
        pendingExportRequest = null
        localState.update { it.copy(backup = it.backup.copy(busyMessage = "正在加密导出...")) }
        viewModelScope.launch {
            try {
                val bundle = withContext(ioDispatcher) {
                    val b = backupManager.exportEncrypted(
                        includeSms = req.includeSms,
                        includeCallLogs = req.includeCallLogs,
                        includeConfig = req.includeConfig,
                        password = req.password,
                        appVersion = appVersion
                    )
                    writeBytes(b.encryptedBytes)
                    b
                }
                val summaryParts = buildList {
                    if (req.includeSms) add("短信 ${bundle.smsCount} 条")
                    if (req.includeCallLogs) add("通话 ${bundle.callLogCount} 条")
                    if (bundle.configIncluded) add("配置")
                }
                localState.update { it.copy(backup = BackupUiState()) }
                emitToast("加密导出成功：${summaryParts.joinToString("、")}", longDuration = true)
            } catch (e: Throwable) {
                val errMsg = if (e is BackupException) e.message else "导出失败：${e.message}"
                localState.update { it.copy(backup = BackupUiState()) }
                emitToast(errMsg, longDuration = true)
            } finally {
                req.clearPassword()
            }
        }
    }

    override fun onStartImportBackup() {
        if (localState.value.backup.busyMessage != null) return
        clearImportSession()
        _effects.tryEmit(MainUiEffect.LaunchImportDocument)
    }

    override fun onDismissImportBackup() {
        clearImportSession()
    }

    fun onImportDocumentSelected(
        readFile: suspend () -> Pair<String, ByteArray>
    ) {
        localState.update { it.copy(backup = it.backup.copy(busyMessage = "正在读取并校验备份文件...")) }
        viewModelScope.launch {
            try {
                val (displayName, rawBytes) = withContext(ioDispatcher) {
                    val result = readFile()
                    backupManager.inspectEncryptedHeader(result.second)
                    result
                }
                pendingImportDisplayName = displayName
                pendingImportRawBytes = rawBytes
                pendingImportPayload = null
                localState.update {
                    it.copy(
                        backup = BackupUiState(
                            importPasswordPrompt = ImportPasswordPrompt(
                                displayName = displayName,
                                fileSizeBytes = rawBytes.size.toLong()
                            )
                        )
                    )
                }
            } catch (e: Throwable) {
                val errMsg = if (e is BackupException) e.message else "读取备份文件失败：${e.message}"
                clearImportSession()
                localState.update { it.copy(backup = BackupUiState()) }
                emitToast(errMsg, longDuration = true)
            }
        }
    }

    override fun onDecryptImportBackup(password: CharArray) {
        val rawBytes = pendingImportRawBytes
        val displayName = pendingImportDisplayName
        if (rawBytes == null) {
            Arrays.fill(password, '\u0000')
            clearImportSession()
            return
        }
        localState.update {
            it.copy(
                backup = it.backup.copy(
                    busyMessage = "正在解密...",
                    importPasswordPrompt = null
                )
            )
        }
        viewModelScope.launch {
            try {
                val payload = withContext(ioDispatcher) {
                    backupManager.decryptBackup(rawBytes, password)
                }
                val configPreview = payload.config?.let { cfg ->
                    "SIM${cfg.normalizedSimSlot} · APN: ${cfg.apn.ifBlank { "ims" }}"
                }
                pendingImportPayload = payload
                pendingImportRawBytes = null
                localState.update {
                    it.copy(
                        backup = BackupUiState(
                            importPreviewPrompt = ImportPreviewPrompt(
                                displayName = displayName,
                                exportedAtMs = payload.exportedAtMs,
                                appVersion = payload.appVersion,
                                smsCount = payload.smsMessages?.size,
                                callLogCount = payload.callLogs?.size,
                                configPreview = configPreview
                            )
                        )
                    )
                }
            } catch (e: BackupException) {
                if (e.code == BackupException.ErrorCode.WRONG_PASSWORD_OR_CORRUPTED) {
                    localState.update {
                        it.copy(
                            backup = BackupUiState(
                                importPasswordPrompt = ImportPasswordPrompt(
                                    displayName = displayName,
                                    fileSizeBytes = rawBytes.size.toLong(),
                                    errorMessage = e.message
                                )
                            )
                        )
                    }
                } else {
                    clearImportSession()
                    localState.update { it.copy(backup = BackupUiState()) }
                    emitToast(e.message, longDuration = true)
                }
            } catch (e: Throwable) {
                clearImportSession()
                localState.update { it.copy(backup = BackupUiState()) }
                emitToast("解密失败：${e.message}", longDuration = true)
            } finally {
                Arrays.fill(password, '\u0000')
            }
        }
    }

    override fun onConfirmImportBackup(
        includeSms: Boolean,
        includeCallLogs: Boolean,
        includeConfig: Boolean,
        mode: BackupImportMode
    ) {
        val payload = pendingImportPayload ?: return
        val prevSimSlot = configRepo.getConfig().normalizedSimSlot
        localState.update {
            it.copy(backup = BackupUiState(busyMessage = "正在导入数据到本地数据库..."))
        }
        viewModelScope.launch {
            try {
                val result = withContext(ioDispatcher) {
                    backupManager.applyBackup(
                        payload = payload,
                        includeSms = includeSms,
                        includeCallLogs = includeCallLogs,
                        includeConfig = includeConfig,
                        mode = mode
                    )
                }
                val latestConfig = configRepo.getConfig()
                val summaryParts = buildList {
                    result.smsStats?.let { st ->
                        if (mode == BackupImportMode.MERGE && st.skipped > 0) {
                            add("短信新增 ${st.inserted} 条（跳过重复 ${st.skipped} 条）")
                        } else {
                            add("短信 ${st.inserted} 条")
                        }
                    }
                    result.callLogStats?.let { st ->
                        if (mode == BackupImportMode.MERGE && st.skipped > 0) {
                            add("通话新增 ${st.inserted} 条（跳过重复 ${st.skipped} 条）")
                        } else {
                            add("通话 ${st.inserted} 条")
                        }
                    }
                    if (result.configImported) add("配置已更新")
                }
                val summaryText = if (summaryParts.isEmpty()) {
                    "未导入任何数据"
                } else {
                    "导入完成：${summaryParts.joinToString("、")}"
                }

                pendingImportPayload = null
                pendingImportRawBytes = null
                pendingImportDisplayName = ""

                val currentPeer = localState.value.activeChatPeer
                val keepActivePeer = if (currentPeer != null && mode == BackupImportMode.OVERWRITE && includeSms) {
                    withContext(ioDispatcher) {
                        smsRepo.getAllMessages().any { it.peer == currentPeer }
                    }
                } else {
                    currentPeer != null
                }
                val simSlotChanged = result.configImported && latestConfig.normalizedSimSlot != prevSimSlot

                localState.update { cur ->
                    cur.copy(
                        activeChatPeer = if (keepActivePeer) currentPeer else null,
                        defaultEpdgHint = if (simSlotChanged) "" else cur.defaultEpdgHint,
                        cardLearnedSmsc = if (simSlotChanged) null else cur.cardLearnedSmsc,
                        backup = BackupUiState()
                    )
                }
                serviceController.refreshNotification()
                if (simSlotChanged &&
                    sessionStateHolder.sessionState.value.connState == VoWiFiForegroundService.ConnState.OFFLINE
                ) {
                    runReadProfile()
                }
                emitToast(summaryText, longDuration = true)
            } catch (e: Throwable) {
                clearImportSession()
                localState.update { it.copy(backup = BackupUiState()) }
                emitToast("导入失败：${e.message}", longDuration = true)
            }
        }
    }

    // =========================================================================
    // 内部辅助方法
    // =========================================================================

    private fun clearImportSession() {
        pendingImportRawBytes = null
        pendingImportPayload = null
        pendingImportDisplayName = ""
        localState.update {
            it.copy(
                backup = it.backup.copy(
                    importPasswordPrompt = null,
                    importPreviewPrompt = null
                )
            )
        }
    }

    private fun liveCall(): ImsSipClient.ActiveCallInfo? =
        sessionStateHolder.sessionState.value.activeCall?.takeUnless {
            it.state == ImsSipClient.CallState.IDLE
        }

    private fun isRinging(callId: String): Boolean {
        val call = liveCall() ?: return false
        return call.callId == callId && !call.isOutgoing && call.state == ImsSipClient.CallState.INCOMING_RINGING
    }

    private fun requestMic(dialNumber: String? = null, answerId: String? = null) {
        if (micRequestInFlight) return
        micRequestInFlight = true
        pendingDialNumber = dialNumber
        pendingAnswerCallId = answerId
        _effects.tryEmit(MainUiEffect.RequestMicPermission)
    }

    private fun executePlaceCall(destNumber: String) {
        if (sessionStateHolder.sessionState.value.connState != VoWiFiForegroundService.ConnState.ONLINE ||
            liveCall() != null
        ) return
        localState.update { it.copy(callMinimized = false) }
        serviceController.placeCall(destNumber)
    }

    private fun runReadProfile() {
        if (sessionStateHolder.sessionState.value.connState != VoWiFiForegroundService.ConnState.OFFLINE) {
            emitToast("服务在线中，请先断开再单独读卡")
            return
        }
        val simSlot = configRepo.getConfig().normalizedSimSlot
        val gen = readProfileGen.incrementAndGet()
        localState.update {
            it.copy(cardInfoText = "正在通过 OMAPI 读取 SIM$simSlot Profile...")
        }
        viewModelScope.launch {
            val result = diagnosticsInteractor.readProfile(simSlot)
            if (gen == readProfileGen.get()) {
                localState.update { cur ->
                    cur.copy(
                        cardInfoText = result.summaryText,
                        defaultEpdgHint = result.defaultEpdgHint,
                        cardLearnedSmsc = result.learnedSmsc ?: cur.cardLearnedSmsc
                    )
                }
            }
        }
    }

    private fun emitToast(message: String, longDuration: Boolean = false) {
        _effects.tryEmit(MainUiEffect.ShowToast(message, longDuration))
    }
}
