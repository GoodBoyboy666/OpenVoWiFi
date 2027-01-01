package com.furwolf.openvowifi.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.furwolf.openvowifi.data.CallLogRepository
import com.furwolf.openvowifi.data.SmsRepository
import com.furwolf.openvowifi.data.VoWiFiConfig
import com.furwolf.openvowifi.data.backup.BackupCrypto
import com.furwolf.openvowifi.data.backup.BackupException
import com.furwolf.openvowifi.data.backup.BackupImportMode
import com.furwolf.openvowifi.data.backup.BackupPayload
import com.furwolf.openvowifi.data.backup.DataBackupManager
import com.furwolf.openvowifi.ike.IkeV2EpdgClient
import com.furwolf.openvowifi.ims.ImsSipClient
import com.furwolf.openvowifi.service.VoWiFiForegroundService
import com.furwolf.openvowifi.sim.OmapiUsimClient
import com.furwolf.openvowifi.sim.SimProbeEngine
import com.furwolf.openvowifi.ui.screens.BackupUiState
import com.furwolf.openvowifi.ui.screens.ImportPasswordPrompt
import com.furwolf.openvowifi.ui.screens.ImportPreviewPrompt
import com.furwolf.openvowifi.ui.screens.OpenVoWiFiActions
import com.furwolf.openvowifi.ui.screens.OpenVoWiFiApp
import com.furwolf.openvowifi.ui.screens.OpenVoWiFiUiState
import com.furwolf.openvowifi.ui.theme.OpenVoWiFiTheme
import java.io.ByteArrayOutputStream
import java.util.Arrays
import java.util.concurrent.atomic.AtomicLong

class MainActivity : ComponentActivity(), VoWiFiForegroundService.Listener {

    private lateinit var repo: SmsRepository
    private lateinit var callLogRepo: CallLogRepository
    private lateinit var backupManager: DataBackupManager
    private var uiState by mutableStateOf(OpenVoWiFiUiState())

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

    private var pendingExportRequest: PendingExportRequest? = null
    private var pendingImportDisplayName: String = ""
    private var pendingImportRawBytes: ByteArray? = null
    private var pendingImportPayload: BackupPayload? = null

    private var pendingDialNumber: String? = null
    private var pendingAnswerCallId: String? = null
    private val pendingAnswerCall: Boolean get() = pendingAnswerCallId != null
    private var micRequestInFlight = false
    private var notificationAnswerId: String? = null
    private val readProfileGen = AtomicLong(0)

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        refreshPermissions()
        if (granted) VoWiFiForegroundService.instance?.refreshForegroundNotification()
    }

    private val exportBackupLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val req = pendingExportRequest
        pendingExportRequest = null
        if (req == null) return@registerForActivityResult
        if (uri == null) {
            req.clearPassword()
            return@registerForActivityResult
        }
        executeExportBackup(uri, req)
    }

    private val importBackupLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        loadImportBackupFile(uri)
    }

    private val micPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        micRequestInFlight = false
        val dialNumber = pendingDialNumber
        val answerCallId = pendingAnswerCallId
        pendingDialNumber = null
        pendingAnswerCallId = null
        refreshPermissions()
        if (!granted || !uiState.hasMicPermission) {
            Toast.makeText(this, "未授予麦克风权限，无法进行语音通话", Toast.LENGTH_LONG).show()
        } else if (answerCallId != null && isRinging(answerCallId)) {
            VoWiFiForegroundService.instance?.answerCall(answerCallId)
        } else if (!dialNumber.isNullOrBlank()) {
            executePlaceCall(dialNumber)
        }
    }

    private val actions = object : OpenVoWiFiActions {
        override fun onSelectTab(tab: Int) {
            uiState = uiState.copy(currentTab = tab)
            if (tab == 0) refreshSmsData()
            if (tab == 1) refreshCallLogs()
            if (tab == 3) refreshLogs()
        }

        override fun onToggleOnline() {
            when (VoWiFiForegroundService.currentState) {
                VoWiFiForegroundService.ConnState.OFFLINE -> {
                    repo.saveConfig(uiState.config)
                    VoWiFiForegroundService.startOnline(this@MainActivity)
                }
                VoWiFiForegroundService.ConnState.ONLINE -> {
                    VoWiFiForegroundService.stopOnline(this@MainActivity)
                }
                VoWiFiForegroundService.ConnState.CONNECTING -> VoWiFiForegroundService.stopOnline(this@MainActivity)
            }
        }

        override fun onOpenChat(peer: String) {
            val normalized = SmsRepository.normalizePeer(peer)
            repo.markConversationRead(normalized)
            VoWiFiForegroundService.instance?.refreshForegroundNotification()
            uiState = uiState.copy(
                currentTab = 0,
                activeChatPeer = normalized,
                chatMessages = repo.getMessages(normalized),
                conversations = repo.getConversations(),
                totalUnread = repo.getTotalUnreadCount()
            )
        }

        override fun onCloseChat() {
            uiState = uiState.copy(
                activeChatPeer = null,
                conversations = repo.getConversations(),
                totalUnread = repo.getTotalUnreadCount()
            )
        }

        override fun onSendSms(peer: String, text: String) {
            val svc = VoWiFiForegroundService.instance
            if (svc == null || VoWiFiForegroundService.currentState != VoWiFiForegroundService.ConnState.ONLINE) {
                Toast.makeText(this@MainActivity, "请先点击右上角「上线」", Toast.LENGTH_SHORT).show()
                return
            }
            repo.saveConfig(uiState.config)
            svc.sendSmsAsync(peer, text, uiState.config.smscOverride)
        }

        override fun onDeleteConversation(peer: String) {
            repo.deleteConversation(peer)
            val closedChat = uiState.activeChatPeer == peer
            uiState = uiState.copy(
                activeChatPeer = if (closedChat) null else uiState.activeChatPeer,
                conversations = repo.getConversations(),
                chatMessages = if (closedChat) emptyList() else uiState.activeChatPeer?.let { repo.getMessages(it) } ?: emptyList(),
                totalUnread = repo.getTotalUnreadCount()
            )
            VoWiFiForegroundService.instance?.refreshForegroundNotification()
        }

        override fun onPlaceCall(destNumber: String) {
            if (destNumber.isBlank() || micRequestInFlight || liveCall() != null) return
            if (VoWiFiForegroundService.currentState != VoWiFiForegroundService.ConnState.ONLINE) {
                Toast.makeText(this@MainActivity, "请先点击右上角「上线」", Toast.LENGTH_SHORT).show()
                return
            }
            if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
                requestMic(dialNumber = destNumber)
                return
            }
            executePlaceCall(destNumber)
        }

        override fun onDeleteCallLog(id: Long) {
            callLogRepo.deleteCallLog(id)
            refreshCallLogs()
        }

        override fun onClearCallLogs() {
            callLogRepo.clearCallLogs()
            refreshCallLogs()
        }

        override fun onAnswerCall(callId: String) {
            if (uiState.activeCall?.callId == callId) answerCallWithPermissionCheck(callId)
        }

        override fun onHangupCall(callId: String) {
            val call = liveCall()?.takeIf { it.callId == callId } ?: return
            pendingAnswerCallId = null
            val service = VoWiFiForegroundService.instance ?: return
            if (call.state == ImsSipClient.CallState.INCOMING_RINGING) {
                service.rejectIncomingCallById(callId)
            } else {
                service.hangupCall(callId)
            }
        }

        override fun onToggleMute() {
            val muted = VoWiFiForegroundService.instance?.toggleMute() ?: false
            uiState = uiState.copy(isMuted = muted)
        }

        override fun onToggleSpeaker() {
            val spk = VoWiFiForegroundService.instance?.toggleSpeaker() ?: false
            uiState = uiState.copy(isSpeakerOn = spk)
        }

        override fun onSendDtmf(digit: Char) {
            VoWiFiForegroundService.instance?.sendDtmf(digit)
        }

        override fun onMinimizeCall(minimized: Boolean) {
            uiState = uiState.copy(callMinimized = minimized)
        }

        override fun onUpdateConfig(config: VoWiFiConfig, showToast: Boolean) {
            val normalized = config.copy(simSlot = config.normalizedSimSlot)
            uiState = uiState.copy(config = normalized)
            repo.saveConfig(normalized)
            if (showToast) {
                Toast.makeText(this@MainActivity, "配置已保存", Toast.LENGTH_SHORT).show()
            }
        }

        override fun onSelectSimSlot(slot: Int) {
            val targetSlot = VoWiFiConfig.normalizeSimSlot(slot)
            if (VoWiFiForegroundService.currentState != VoWiFiForegroundService.ConnState.OFFLINE) {
                Toast.makeText(this@MainActivity, "服务在线中，请先断开再切换 SIM 卡", Toast.LENGTH_SHORT).show()
                return
            }
            if (uiState.config.normalizedSimSlot == targetSlot) return
            val updated = uiState.config.copy(simSlot = targetSlot)
            repo.saveConfig(updated)
            uiState = uiState.copy(
                config = updated,
                defaultEpdgHint = "",
                learnedSmsc = null
            )
            runReadProfile()
        }

        override fun onReadCard() {
            runReadProfile()
        }

        override fun onTestEpdg() {
            runTestEpdg()
        }

        override fun onRunSimProbe() {
            runFullProbe()
        }

        override fun onTestEnvelope(plmn: String) {
            runTestEnvelope(plmn)
        }

        override fun onRequestNotifPermission() {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        override fun onRequestMicPermission() {
            requestMic()
        }

        override fun onClearLogs() {
            VoWiFiForegroundService.clearLogs()
            uiState = uiState.copy(logLines = emptyList())
        }

        override fun onCopyText(label: String, text: String) {
            val cm = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText(label, text))
            Toast.makeText(this@MainActivity, "已复制$label", Toast.LENGTH_SHORT).show()
        }

        override fun onOpenExportBackup() {
            if (uiState.backup.busyMessage != null) return
            uiState = uiState.copy(backup = uiState.backup.copy(showExportDialog = true))
        }

        override fun onDismissExportBackup() {
            uiState = uiState.copy(backup = uiState.backup.copy(showExportDialog = false))
        }

        override fun onConfirmExportBackup(
            password: CharArray,
            includeSms: Boolean,
            includeCallLogs: Boolean,
            includeConfig: Boolean
        ) {
            uiState = uiState.copy(backup = uiState.backup.copy(showExportDialog = false))
            pendingExportRequest?.clearPassword()
            pendingExportRequest = PendingExportRequest(
                password = password,
                includeSms = includeSms,
                includeCallLogs = includeCallLogs,
                includeConfig = includeConfig
            )
            repo.saveConfig(uiState.config)
            exportBackupLauncher.launch(DataBackupManager.defaultBackupFileName())
        }

        override fun onStartImportBackup() {
            if (uiState.backup.busyMessage != null) return
            clearImportSession()
            importBackupLauncher.launch(arrayOf("*/*"))
        }

        override fun onDismissImportBackup() {
            clearImportSession()
        }

        override fun onDecryptImportBackup(password: CharArray) {
            executeDecryptImportBackup(password)
        }

        override fun onConfirmImportBackup(
            includeSms: Boolean,
            includeCallLogs: Boolean,
            includeConfig: Boolean,
            mode: BackupImportMode
        ) {
            executeApplyImportBackup(includeSms, includeCallLogs, includeConfig, mode)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        repo = SmsRepository(this)
        callLogRepo = CallLogRepository(this)
        backupManager = DataBackupManager(repo, callLogRepo)
        uiState = uiState.copy(config = repo.loadConfig())
        micRequestInFlight = savedInstanceState?.getBoolean("micRequestInFlight") == true
        pendingDialNumber = savedInstanceState?.getString("pendingDialNumber")
        pendingAnswerCallId = savedInstanceState?.getString("pendingAnswerCallId")

        setContent {
            OpenVoWiFiTheme {
                val hasVisibleCall = uiState.activeCall != null &&
                    uiState.activeCall?.state != ImsSipClient.CallState.IDLE &&
                    !uiState.callMinimized

                BackHandler(enabled = hasVisibleCall || (uiState.currentTab == 0 && uiState.activeChatPeer != null)) {
                    if (hasVisibleCall) {
                        actions.onMinimizeCall(true)
                    } else {
                        actions.onCloseChat()
                    }
                }

                OpenVoWiFiApp(state = uiState, actions = actions)
            }
        }

        syncAllFromService()
        refreshPermissions()
        val fromCall = intent.getBooleanExtra(VoWiFiForegroundService.EXTRA_OPEN_CALL, false) ||
            intent.getBooleanExtra(VoWiFiForegroundService.EXTRA_ANSWER_CALL, false)
        if (!fromCall || savedInstanceState == null) handleIncomingIntent(intent)

        if (savedInstanceState == null && !fromCall && uiState.activeCall == null &&
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        if (VoWiFiForegroundService.currentState == VoWiFiForegroundService.ConnState.OFFLINE) {
            runReadProfile()
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean("micRequestInFlight", micRequestInFlight)
        outState.putString("pendingDialNumber", pendingDialNumber)
        outState.putString("pendingAnswerCallId", pendingAnswerCallId)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        this.intent = intent
        handleIncomingIntent(intent)
    }

    override fun onStart() {
        super.onStart()
        VoWiFiForegroundService.addListener(this)
        syncAllFromService()
        refreshPermissions()
    }

    override fun onStop() {
        super.onStop()
        VoWiFiForegroundService.removeListener(this)
    }

    override fun onDestroy() {
        super.onDestroy()
        pendingExportRequest?.clearPassword()
        pendingExportRequest = null
        pendingImportRawBytes = null
        pendingImportPayload = null
    }

    override fun onPostResume() {
        super.onPostResume()
        refreshPermissions()
        val callId = notificationAnswerId ?: return
        notificationAnswerId = null
        answerCallWithPermissionCheck(callId)
    }

    // =========================================================================
    // VoWiFiForegroundService.Listener
    // =========================================================================

    override fun onStateChanged(
        state: VoWiFiForegroundService.ConnState,
        statusText: String,
        phoneLabel: String
    ) {
        runOnUiThread {
            uiState = uiState.copy(
                connState = VoWiFiForegroundService.currentState,
                statusText = VoWiFiForegroundService.currentStatusText,
                phoneLabel = VoWiFiForegroundService.currentPhoneLabel,
                serviceSimSlot = VoWiFiForegroundService.currentSimSlot,
                learnedSmsc = VoWiFiForegroundService.currentLearnedSmsc
            )
        }
    }

    override fun onLogAppended(line: String) {
        runOnUiThread {
            uiState = uiState.copy(logLines = VoWiFiForegroundService.getLogLinesSnapshot())
        }
    }

    override fun onSmsDataChanged() {
        runOnUiThread {
            uiState.activeChatPeer?.let { peer ->
                repo.markConversationRead(peer)
                VoWiFiForegroundService.instance?.refreshForegroundNotification()
            }
            refreshSmsData()
        }
    }

    override fun onCallLogsChanged() {
        runOnUiThread {
            refreshCallLogs()
        }
    }

    override fun onCallStateChanged(call: ImsSipClient.ActiveCallInfo?) {
        runOnUiThread { syncCall() }
    }

    override fun onCallEnded(reason: String) {
        runOnUiThread {
            syncCall()
            Toast.makeText(this, "通话结束：$reason", Toast.LENGTH_SHORT).show()
        }
    }

    // =========================================================================
    // 内部辅助方法
    // =========================================================================

    private fun handleIncomingIntent(intent: Intent) {
        val answer = intent.getBooleanExtra(VoWiFiForegroundService.EXTRA_ANSWER_CALL, false)
        val token = intent.getStringExtra(VoWiFiForegroundService.EXTRA_ANSWER_TOKEN)
        intent.removeExtra(VoWiFiForegroundService.EXTRA_ANSWER_TOKEN)
        if (answer || intent.getBooleanExtra(VoWiFiForegroundService.EXTRA_OPEN_CALL, false)) {
            val callId = intent.getStringExtra(VoWiFiForegroundService.EXTRA_CALL_ID)
            intent.removeExtra(VoWiFiForegroundService.EXTRA_OPEN_CALL)
            intent.removeExtra(VoWiFiForegroundService.EXTRA_ANSWER_CALL)
            intent.removeExtra(VoWiFiForegroundService.EXTRA_CALL_ID)
            if (callId.isNullOrBlank() || liveCall()?.callId != callId) return
            syncCall(expandId = callId)
            if (answer && VoWiFiForegroundService.instance?.consumeIncomingAnswerToken(callId, token) == true) {
                if (hasWindowFocus()) answerCallWithPermissionCheck(callId)
                else notificationAnswerId = callId
            }
            return
        }
        val openPeer = intent.getStringExtra(VoWiFiForegroundService.EXTRA_OPEN_PEER)
        if (!openPeer.isNullOrBlank()) {
            intent.removeExtra(VoWiFiForegroundService.EXTRA_OPEN_PEER)
            actions.onOpenChat(openPeer)
        }
    }

    private fun liveCall() = VoWiFiForegroundService.currentCall?.takeUnless {
        it.state == ImsSipClient.CallState.IDLE
    }

    private fun isRinging(callId: String): Boolean {
        val call = liveCall() ?: return false
        return call.callId == callId && !call.isOutgoing && call.state == ImsSipClient.CallState.INCOMING_RINGING
    }

    private fun answerCallWithPermissionCheck(callId: String) {
        if (micRequestInFlight || !isRinging(callId)) return
        if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
            VoWiFiForegroundService.instance?.answerCall(callId)
        } else {
            requestMic(answerId = callId)
        }
    }

    private fun requestMic(dialNumber: String? = null, answerId: String? = null) {
        if (micRequestInFlight) return
        micRequestInFlight = true
        pendingDialNumber = dialNumber
        pendingAnswerCallId = answerId
        micPermLauncher.launch(Manifest.permission.RECORD_AUDIO)
    }

    private fun executePlaceCall(destNumber: String) {
        if (VoWiFiForegroundService.currentState != VoWiFiForegroundService.ConnState.ONLINE || liveCall() != null) return
        uiState = uiState.copy(callMinimized = false)
        VoWiFiForegroundService.instance?.placeCall(destNumber)
    }

    private fun syncCall(expandId: String? = null) {
        val call = liveCall()
        val svc = VoWiFiForegroundService.instance
        if (call != null) pendingDialNumber = null
        if (pendingAnswerCall && (call?.state != ImsSipClient.CallState.INCOMING_RINGING || call.callId != pendingAnswerCallId)) {
            pendingAnswerCallId = null
        }
        uiState = uiState.copy(
            activeCall = call,
            callMinimized = call != null && call.callId != expandId &&
                call.callId == uiState.activeCall?.callId && uiState.callMinimized,
            isMuted = call != null && svc?.isMuted() == true,
            isSpeakerOn = call != null && svc?.isSpeakerOn() == true
        )
    }

    private fun syncAllFromService() {
        syncCall()
        val peer = uiState.activeChatPeer
        uiState = uiState.copy(
            connState = VoWiFiForegroundService.currentState,
            statusText = VoWiFiForegroundService.currentStatusText,
            phoneLabel = VoWiFiForegroundService.currentPhoneLabel,
            serviceSimSlot = VoWiFiForegroundService.currentSimSlot,
            learnedSmsc = VoWiFiForegroundService.currentLearnedSmsc,
            conversations = repo.getConversations(),
            chatMessages = if (peer != null) repo.getMessages(peer) else emptyList(),
            totalUnread = repo.getTotalUnreadCount(),
            callLogs = callLogRepo.getCallLogs(),
            logLines = VoWiFiForegroundService.getLogLinesSnapshot()
        )
    }

    private fun refreshCallLogs() {
        uiState = uiState.copy(callLogs = callLogRepo.getCallLogs())
    }

    private fun refreshSmsData() {
        val peer = uiState.activeChatPeer
        uiState = uiState.copy(
            conversations = repo.getConversations(),
            chatMessages = if (peer != null) repo.getMessages(peer) else emptyList(),
            totalUnread = repo.getTotalUnreadCount(),
            learnedSmsc = VoWiFiForegroundService.currentLearnedSmsc
        )
    }

    private fun refreshLogs() {
        uiState = uiState.copy(logLines = VoWiFiForegroundService.getLogLinesSnapshot())
    }

    private fun refreshPermissions() {
        val notifOk = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        val micOk = checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
        uiState = uiState.copy(hasNotifPermission = notifOk, hasMicPermission = micOk)
    }

    // =========================================================================
    // 加密备份与恢复辅助方法
    // =========================================================================

    private fun clearImportSession() {
        pendingImportRawBytes = null
        pendingImportPayload = null
        pendingImportDisplayName = ""
        uiState = uiState.copy(
            backup = uiState.backup.copy(
                importPasswordPrompt = null,
                importPreviewPrompt = null
            )
        )
    }

    private fun currentAppVersionName(): String = try {
        packageManager.getPackageInfo(packageName, 0).versionName ?: ""
    } catch (_: Throwable) {
        ""
    }

    private fun resolveDisplayName(uri: Uri): String {
        try {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) {
                        val name = c.getString(idx)
                        if (!name.isNullOrBlank()) return name
                    }
                }
            }
        } catch (_: Throwable) {
        }
        return uri.lastPathSegment?.substringAfterLast('/')?.ifBlank { null } ?: "backup.ovwbak"
    }

    private fun readUriBytesBounded(uri: Uri, maxBytes: Int): ByteArray {
        val input = contentResolver.openInputStream(uri)
            ?: throw BackupException(BackupException.ErrorCode.IO_ERROR, "无法打开所选备份文件")
        return input.use { stream ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            var total = 0
            while (true) {
                val n = stream.read(buf)
                if (n < 0) break
                total += n
                if (total > maxBytes) {
                    throw BackupException(
                        BackupException.ErrorCode.PAYLOAD_TOO_LARGE,
                        "备份文件体积超过 50 MB 限制"
                    )
                }
                out.write(buf, 0, n)
            }
            out.toByteArray()
        }
    }

    private fun executeExportBackup(uri: Uri, req: PendingExportRequest) {
        val appVer = currentAppVersionName()
        uiState = uiState.copy(
            backup = uiState.backup.copy(busyMessage = "正在加密导出...")
        )
        Thread({
            try {
                val bundle = backupManager.exportEncrypted(
                    includeSms = req.includeSms,
                    includeCallLogs = req.includeCallLogs,
                    includeConfig = req.includeConfig,
                    password = req.password,
                    appVersion = appVer
                )
                val outStream = contentResolver.openOutputStream(uri, "wt")
                    ?: throw BackupException(BackupException.ErrorCode.IO_ERROR, "无法写入目标文件")
                outStream.use { os ->
                    os.write(bundle.encryptedBytes)
                    os.flush()
                }
                val summaryParts = buildList {
                    if (req.includeSms) add("短信 ${bundle.smsCount} 条")
                    if (req.includeCallLogs) add("通话 ${bundle.callLogCount} 条")
                    if (bundle.configIncluded) add("配置")
                }
                val msg = "加密导出成功：${summaryParts.joinToString("、")}"
                runOnUiThread {
                    uiState = uiState.copy(backup = BackupUiState())
                    Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                }
            } catch (e: Throwable) {
                val errMsg = if (e is BackupException) e.message else "导出失败：${e.message}"
                runOnUiThread {
                    uiState = uiState.copy(backup = BackupUiState())
                    Toast.makeText(this, errMsg, Toast.LENGTH_LONG).show()
                }
            } finally {
                req.clearPassword()
            }
        }, "VoWiFi-ExportBackup").start()
    }

    private fun loadImportBackupFile(uri: Uri) {
        uiState = uiState.copy(
            backup = uiState.backup.copy(busyMessage = "正在读取并校验备份文件...")
        )
        Thread({
            try {
                val displayName = resolveDisplayName(uri)
                val rawBytes = readUriBytesBounded(uri, BackupCrypto.MAX_BACKUP_FILE_BYTES)
                backupManager.inspectEncryptedHeader(rawBytes)
                runOnUiThread {
                    pendingImportDisplayName = displayName
                    pendingImportRawBytes = rawBytes
                    pendingImportPayload = null
                    uiState = uiState.copy(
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
                runOnUiThread {
                    clearImportSession()
                    uiState = uiState.copy(backup = BackupUiState())
                    Toast.makeText(this, errMsg, Toast.LENGTH_LONG).show()
                }
            }
        }, "VoWiFi-LoadBackup").start()
    }

    private fun executeDecryptImportBackup(password: CharArray) {
        val rawBytes = pendingImportRawBytes
        val displayName = pendingImportDisplayName
        if (rawBytes == null) {
            Arrays.fill(password, '\u0000')
            clearImportSession()
            return
        }
        uiState = uiState.copy(
            backup = uiState.backup.copy(
                busyMessage = "正在解密...",
                importPasswordPrompt = null
            )
        )
        Thread({
            try {
                val payload = backupManager.decryptBackup(rawBytes, password)
                val configPreview = payload.config?.let { cfg ->
                    "SIM${cfg.normalizedSimSlot} · APN: ${cfg.apn.ifBlank { "ims" }}"
                }
                runOnUiThread {
                    pendingImportPayload = payload
                    pendingImportRawBytes = null
                    uiState = uiState.copy(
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
                runOnUiThread {
                    if (e.code == BackupException.ErrorCode.WRONG_PASSWORD_OR_CORRUPTED) {
                        uiState = uiState.copy(
                            backup = BackupUiState(
                                importPasswordPrompt = ImportPasswordPrompt(
                                    displayName = displayName,
                                    fileSizeBytes = rawBytes.size.toLong(),
                                    errorMessage = e.message
                                )
                            )
                        )
                    } else {
                        clearImportSession()
                        uiState = uiState.copy(backup = BackupUiState())
                        Toast.makeText(this, e.message, Toast.LENGTH_LONG).show()
                    }
                }
            } catch (e: Throwable) {
                runOnUiThread {
                    clearImportSession()
                    uiState = uiState.copy(backup = BackupUiState())
                    Toast.makeText(this, "解密失败：${e.message}", Toast.LENGTH_LONG).show()
                }
            } finally {
                Arrays.fill(password, '\u0000')
            }
        }, "VoWiFi-DecryptBackup").start()
    }

    private fun executeApplyImportBackup(
        includeSms: Boolean,
        includeCallLogs: Boolean,
        includeConfig: Boolean,
        mode: BackupImportMode
    ) {
        val payload = pendingImportPayload ?: return
        val prevSimSlot = uiState.config.normalizedSimSlot
        uiState = uiState.copy(
            backup = BackupUiState(busyMessage = "正在导入数据到本地数据库...")
        )
        Thread({
            try {
                val result = backupManager.applyBackup(
                    payload = payload,
                    includeSms = includeSms,
                    includeCallLogs = includeCallLogs,
                    includeConfig = includeConfig,
                    mode = mode
                )
                val latestConfig = repo.loadConfig()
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

                runOnUiThread {
                    pendingImportPayload = null
                    pendingImportRawBytes = null
                    pendingImportDisplayName = ""

                    val currentPeer = uiState.activeChatPeer
                    val updatedPeerMessages = if (currentPeer != null) repo.getMessages(currentPeer) else emptyList()
                    val keepActivePeer = currentPeer != null && updatedPeerMessages.isNotEmpty()
                    val simSlotChanged = result.configImported && latestConfig.normalizedSimSlot != prevSimSlot

                    uiState = uiState.copy(
                        config = latestConfig,
                        activeChatPeer = if (keepActivePeer) currentPeer else null,
                        chatMessages = if (keepActivePeer) updatedPeerMessages else emptyList(),
                        conversations = repo.getConversations(),
                        totalUnread = repo.getTotalUnreadCount(),
                        callLogs = callLogRepo.getCallLogs(),
                        defaultEpdgHint = if (simSlotChanged) "" else uiState.defaultEpdgHint,
                        learnedSmsc = if (simSlotChanged) null else uiState.learnedSmsc,
                        backup = BackupUiState()
                    )
                    VoWiFiForegroundService.instance?.refreshForegroundNotification()
                    if (simSlotChanged && VoWiFiForegroundService.currentState == VoWiFiForegroundService.ConnState.OFFLINE) {
                        runReadProfile()
                    }
                    Toast.makeText(this, summaryText, Toast.LENGTH_LONG).show()
                }
            } catch (e: Throwable) {
                runOnUiThread {
                    clearImportSession()
                    uiState = uiState.copy(backup = BackupUiState())
                    Toast.makeText(this, "导入失败：${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }, "VoWiFi-ApplyBackup").start()
    }

    private fun runReadProfile() {
        if (VoWiFiForegroundService.currentState != VoWiFiForegroundService.ConnState.OFFLINE) {
            Toast.makeText(this, "服务在线中，请先断开再单独读卡", Toast.LENGTH_SHORT).show()
            return
        }
        val simSlot = uiState.config.normalizedSimSlot
        val gen = readProfileGen.incrementAndGet()
        uiState = uiState.copy(cardInfoText = "正在通过 OMAPI 读取 SIM$simSlot Profile...")
        Thread {
            try {
                OmapiUsimClient(applicationContext).use { usim ->
                    if (!usim.connect(simSlot = simSlot, log = VoWiFiForegroundService::appendGlobalLog)) {
                        runOnUiThread {
                            if (gen == readProfileGen.get()) {
                                uiState = uiState.copy(
                                    cardInfoText = "❌ SIM$simSlot OMAPI 连接失败（请确认该卡槽已插卡/启用 eSIM 且应用签名已获卡片 ARA-M 授权）",
                                    defaultEpdgHint = ""
                                )
                            }
                        }
                        return@Thread
                    }
                    val profile = usim.readProfileInfo(VoWiFiForegroundService::appendGlobalLog)
                    if (profile == null) {
                        runOnUiThread {
                            if (gen == readProfileGen.get()) {
                                uiState = uiState.copy(
                                    cardInfoText = "❌ 读取 SIM$simSlot EF_IMSI 失败",
                                    defaultEpdgHint = ""
                                )
                            }
                        }
                        return@Thread
                    }
                    val masked = if (profile.imsi.length > 8) "${profile.imsi.take(6)}******${profile.imsi.takeLast(3)}" else profile.imsi
                    val summary = buildString {
                        append("Reader     : ${profile.readerName}\n")
                        append("MCC / MNC  : ${profile.mcc}-${profile.mnc} (MNC3=${profile.mnc3})\n")
                        append("IMSI       : $masked\n")
                        append("默认 ePDG  : ${profile.defaultEpdgFqdn}\n")
                        append("IMS Domain : ${profile.imsDomain} (ISIM=${profile.hasIsim})\n")
                        append("卡内 SMSC  : ${profile.smscNumber ?: "(未读到，收信时自动学习)"}")
                    }
                    runOnUiThread {
                        if (gen == readProfileGen.get()) {
                            uiState = uiState.copy(
                                cardInfoText = summary,
                                defaultEpdgHint = profile.defaultEpdgFqdn,
                                learnedSmsc = profile.smscNumber ?: uiState.learnedSmsc
                            )
                        }
                    }
                }
            } catch (e: Throwable) {
                runOnUiThread {
                    if (gen == readProfileGen.get()) {
                        uiState = uiState.copy(cardInfoText = "SIM$simSlot 读卡异常: ${e.message}")
                    }
                }
            }
        }.start()
    }

    private fun runTestEpdg() {
        if (VoWiFiForegroundService.currentState != VoWiFiForegroundService.ConnState.OFFLINE) {
            Toast.makeText(this, "请先断开在线服务再测试 ePDG", Toast.LENGTH_SHORT).show()
            return
        }
        val cfg = uiState.config
        val simSlot = cfg.normalizedSimSlot
        repo.saveConfig(cfg)
        VoWiFiForegroundService.clearLogs()
        uiState = uiState.copy(currentTab = 3, logLines = emptyList())
        Thread {
            try {
                VoWiFiForegroundService.appendGlobalLog("目标卡槽 : SIM$simSlot")
                OmapiUsimClient(applicationContext).use { usim ->
                    if (!usim.connect(simSlot = simSlot, log = VoWiFiForegroundService::appendGlobalLog)) return@Thread
                    val profile = usim.readProfileInfo(VoWiFiForegroundService::appendGlobalLog) ?: return@Thread
                    IkeV2EpdgClient().connectAndAcquireImsConfig(
                        usimClient = usim,
                        profile = profile,
                        epdgHostOverride = cfg.epdgOverride,
                        apn = cfg.apn,
                        naiOverride = cfg.naiOverride,
                        keepAlive = false,
                        log = VoWiFiForegroundService::appendGlobalLog
                    )
                }
            } catch (e: Throwable) {
                VoWiFiForegroundService.appendGlobalLog("[异常] ${e.javaClass.name}: ${e.message}")
            }
        }.start()
    }

    private fun runFullProbe() {
        if (VoWiFiForegroundService.currentState != VoWiFiForegroundService.ConnState.OFFLINE) {
            Toast.makeText(this, "请先断开在线服务再执行诊断", Toast.LENGTH_SHORT).show()
            return
        }
        val simSlot = uiState.config.normalizedSimSlot
        VoWiFiForegroundService.clearLogs()
        uiState = uiState.copy(currentTab = 3, logLines = emptyList())
        Thread {
            try {
                VoWiFiForegroundService.appendGlobalLog("当前配置卡槽 : SIM$simSlot")
                SimProbeEngine(applicationContext).runAllProbes(VoWiFiForegroundService::appendGlobalLog)
            } catch (e: Throwable) {
                VoWiFiForegroundService.appendGlobalLog("[异常] ${e.javaClass.name}: ${e.message}")
            }
        }.start()
    }

    private fun runTestEnvelope(plmn: String) {
        if (VoWiFiForegroundService.currentState != VoWiFiForegroundService.ConnState.OFFLINE) {
            Toast.makeText(this, "请先断开在线服务再测试 ENVELOPE", Toast.LENGTH_SHORT).show()
            return
        }
        val simSlot = uiState.config.normalizedSimSlot
        val gen = readProfileGen.incrementAndGet()
        VoWiFiForegroundService.clearLogs()
        uiState = uiState.copy(currentTab = 3, logLines = emptyList())
        Thread {
            try {
                VoWiFiForegroundService.appendGlobalLog("目标卡槽 : SIM$simSlot")
                OmapiUsimClient(applicationContext).use { usim ->
                    if (!usim.connect(simSlot = simSlot, log = VoWiFiForegroundService::appendGlobalLog)) return@Thread
                    usim.testSendLocationEnvelope(plmn, VoWiFiForegroundService::appendGlobalLog)
                    val profile = usim.readProfileInfo { }
                    if (profile != null) {
                        val masked = if (profile.imsi.length > 8) "${profile.imsi.take(6)}******${profile.imsi.takeLast(3)}" else profile.imsi
                        val summary = buildString {
                            append("Reader     : ${profile.readerName}\n")
                            append("MCC / MNC  : ${profile.mcc}-${profile.mnc} (MNC3=${profile.mnc3})\n")
                            append("IMSI       : $masked\n")
                            append("默认 ePDG  : ${profile.defaultEpdgFqdn}\n")
                            append("IMS Domain : ${profile.imsDomain} (ISIM=${profile.hasIsim})\n")
                            append("卡内 SMSC  : ${profile.smscNumber ?: "(未读到，收信时自动学习)"}")
                        }
                        runOnUiThread {
                            if (gen == readProfileGen.get()) {
                                uiState = uiState.copy(
                                    cardInfoText = summary,
                                    defaultEpdgHint = profile.defaultEpdgFqdn,
                                    learnedSmsc = profile.smscNumber ?: uiState.learnedSmsc
                                )
                            }
                        }
                    }
                }
            } catch (e: Throwable) {
                VoWiFiForegroundService.appendGlobalLog("[异常] ${e.javaClass.name}: ${e.message}")
            }
        }.start()
    }
}
