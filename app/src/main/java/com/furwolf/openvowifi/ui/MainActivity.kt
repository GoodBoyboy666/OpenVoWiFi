package com.furwolf.openvowifi.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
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
import com.furwolf.openvowifi.ike.IkeV2EpdgClient
import com.furwolf.openvowifi.ims.ImsSipClient
import com.furwolf.openvowifi.service.VoWiFiForegroundService
import com.furwolf.openvowifi.sim.OmapiUsimClient
import com.furwolf.openvowifi.sim.SimProbeEngine
import com.furwolf.openvowifi.ui.screens.OpenVoWiFiActions
import com.furwolf.openvowifi.ui.screens.OpenVoWiFiApp
import com.furwolf.openvowifi.ui.screens.OpenVoWiFiUiState
import com.furwolf.openvowifi.ui.theme.OpenVoWiFiTheme
import java.util.concurrent.atomic.AtomicLong

class MainActivity : ComponentActivity(), VoWiFiForegroundService.Listener {

    private lateinit var repo: SmsRepository
    private lateinit var callLogRepo: CallLogRepository
    private var uiState by mutableStateOf(OpenVoWiFiUiState())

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
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText(label, text))
            Toast.makeText(this@MainActivity, "已复制$label", Toast.LENGTH_SHORT).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        repo = SmsRepository(this)
        callLogRepo = CallLogRepository(this)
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
        setIntent(intent)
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
        val notifOk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        } else true
        val micOk = checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
        uiState = uiState.copy(hasNotifPermission = notifOk, hasMicPermission = micOk)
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
