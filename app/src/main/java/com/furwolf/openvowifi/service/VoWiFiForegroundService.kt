package com.furwolf.openvowifi.service

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.media.AudioManager
import android.media.Ringtone
import android.media.RingtoneManager
import android.media.ToneGenerator
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.widget.Toast
import androidx.core.net.toUri
import com.furwolf.openvowifi.R
import com.furwolf.openvowifi.data.CallLogRepository
import com.furwolf.openvowifi.data.ConfigRepository
import com.furwolf.openvowifi.data.PeerNormalizer
import com.furwolf.openvowifi.data.SmsRepository
import com.furwolf.openvowifi.data.local.DatabaseMigrationCoordinator
import com.furwolf.openvowifi.ims.ImsSipClient
import com.furwolf.openvowifi.ims.Sms3gppCodec
import com.furwolf.openvowifi.media.RtpAudioEngine
import com.furwolf.openvowifi.sim.IkeV2EpdgClientFactory
import com.furwolf.openvowifi.sim.OmapiUsimClient
import com.furwolf.openvowifi.sim.UsimClientFactory
import com.furwolf.openvowifi.tunnel.EspTunnel
import com.furwolf.openvowifi.ui.MainActivity
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.DatagramSocket
import java.util.TreeMap
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.inject.Inject

/**
 * VoWiFi 短信与通话前台保活服务：
 * - 将 OMAPI / EspTunnel / ImsSipClient 生命周期独立于 Activity，锁屏/切后台持续在线
 * - 自动拼接长短信 (Multipart SMS UDH 0x00 / 0x08，含 15 秒残片兜底防丢信)
 * - 通过 Hilt 注入 Room Repository 与状态流仓库，实现线程安全持久化与响应式状态同步
 */
@AndroidEntryPoint
class VoWiFiForegroundService : Service(), VoWiFiServiceRuntime {

    enum class ConnState { OFFLINE, CONNECTING, ONLINE }

    companion object {
        @Volatile private var lastCleanup: Thread? = null
        const val ACTION_START = "com.furwolf.openvowifi.ACTION_START"
        const val ACTION_STOP = "com.furwolf.openvowifi.ACTION_STOP"
        const val ACTION_COPY_OTP = "com.furwolf.openvowifi.ACTION_COPY_OTP"
        const val ACTION_ANSWER_CALL = "com.furwolf.openvowifi.ACTION_ANSWER_CALL"
        const val ACTION_HANGUP_CALL = "com.furwolf.openvowifi.ACTION_HANGUP_CALL"

        const val EXTRA_OTP = "extra_otp"
        const val EXTRA_OPEN_PEER = "extra_open_peer"
        const val EXTRA_OPEN_CALL = "extra_open_call"
        const val EXTRA_ANSWER_CALL = "extra_answer_call"
        const val EXTRA_ANSWER_TOKEN = "extra_answer_token"
        const val EXTRA_CALL_ID = "extra_call_id"
        const val EXTRA_NOTIF_ID = "extra_notif_id"

        private const val CHANNEL_STATUS = "vowifi_status"
        private const val CHANNEL_SMS = "vowifi_sms"
        private const val CHANNEL_CALL = "vowifi_call"
        private const val NOTIF_ID_FG = 1001
        private const val NOTIF_ID_INCOMING_CALL = 1002

        private val smsNotifIdCounter = AtomicInteger(2000)
        private val callNotifReqCounter = AtomicInteger(5100)

        internal fun computeReconnectBackoffSec(attempt: Int): Long =
            minOf(30L, 3L shl (attempt - 1).coerceIn(0, 4))

        internal fun isIncomingCallActionValid(
            activeCall: ImsSipClient.ActiveCallInfo?,
            expectedCallId: String?
        ): Boolean {
            if (activeCall == null || activeCall.state != ImsSipClient.CallState.INCOMING_RINGING) return false
            if (!expectedCallId.isNullOrBlank() && activeCall.callId != expectedCallId) return false
            return true
        }
    }

    @Inject lateinit var smsRepo: SmsRepository
    @Inject lateinit var callLogRepo: CallLogRepository
    @Inject lateinit var configRepo: ConfigRepository
    @Inject lateinit var migrationCoordinator: DatabaseMigrationCoordinator
    @Inject lateinit var stateHolder: VoWiFiSessionStateHolder
    @Inject lateinit var serviceBridge: ServiceRuntimeBridge
    @Inject lateinit var usimClientFactory: UsimClientFactory
    @Inject lateinit var ikeClientFactory: IkeV2EpdgClientFactory

    private lateinit var notifManager: NotificationManager
    private val mainHandler = Handler(Looper.getMainLooper())
    private val scheduler = Executors.newSingleThreadScheduledExecutor()
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var unreadObserverJob: Job? = null
    @Volatile private var cachedUnreadCount: Int = 0

    private val sessionLock = Any()
    private val sessionGen = AtomicLong(0)
    @Volatile private var userStopped = false
    @Volatile private var reconnectFuture: ScheduledFuture<*>? = null
    private var reconnectAttempt = 0

    @Volatile private var activeUsim: OmapiUsimClient? = null
    @Volatile private var activeTunnel: EspTunnel? = null
    @Volatile private var activeSip: ImsSipClient? = null
    private var pendingUsim: OmapiUsimClient? = null
    private var pendingIkeSocket: DatagramSocket? = null
    private var pendingTunnel: EspTunnel? = null
    private var pendingSip: ImsSipClient? = null
    private var connectingThread: Thread? = null
    @Volatile private var activeAnswerTokenCallId: String? = null
    @Volatile private var activeAnswerToken: String? = null

    @Volatile private var activeRingtone: Ringtone? = null
    @Volatile private var activeRingbackTone: ToneGenerator? = null

    // 长短信分片拼接缓存
    private data class MultipartBuffer(
        val sender: String,
        val totalParts: Int,
        val parts: TreeMap<Int, String> = TreeMap(),
        var flushFuture: ScheduledFuture<*>? = null
    )
    private val multipartMap = HashMap<String, MultipartBuffer>()

    private val currentState: ConnState get() = stateHolder.sessionState.value.connState
    private val currentStatusText: String get() = stateHolder.sessionState.value.statusText
    private val currentSimSlot: Int get() = stateHolder.sessionState.value.serviceSimSlot
    private val currentCall: ImsSipClient.ActiveCallInfo? get() = stateHolder.sessionState.value.activeCall

    override fun onCreate() {
        super.onCreate()
        serviceBridge.attach(this)
        notifManager = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        ensureNotificationChannels()
        ensureUnreadObserverStarted()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return when (intent?.action) {
            ACTION_COPY_OTP -> {
                val otp = intent.getStringExtra(EXTRA_OTP)
                val notifId = intent.getIntExtra(EXTRA_NOTIF_ID, -1)
                if (!otp.isNullOrBlank()) {
                    val cm = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
                    cm.setPrimaryClip(ClipData.newPlainText("OTP", otp))
                    mainHandler.post {
                        Toast.makeText(applicationContext, "已复制验证码: $otp", Toast.LENGTH_SHORT).show()
                    }
                    if (notifId > 0) notifManager.cancel(notifId)
                }
                if (currentState == ConnState.OFFLINE) stopSelf()
                START_NOT_STICKY
            }

            ACTION_STOP -> {
                teardownAsync(stopServiceAfter = true)
                START_NOT_STICKY
            }

            ACTION_ANSWER_CALL -> {
                answerCall(intent.getStringExtra(EXTRA_CALL_ID))
                START_STICKY
            }

            ACTION_HANGUP_CALL -> {
                val callId = intent.getStringExtra(EXTRA_CALL_ID)
                if (!callId.isNullOrBlank()) rejectIncomingCallById(callId) else hangupCall()
                START_STICKY
            }

            ACTION_START -> {
                if (migrationCoordinator.isMigrationPending()) {
                    mainHandler.post {
                        Toast.makeText(applicationContext, "请先打开应用完成数据库升级", Toast.LENGTH_LONG).show()
                    }
                    stopSelf()
                    return START_NOT_STICKY
                }
                ensureUnreadObserverStarted()
                synchronized(sessionLock) {
                    if (currentState != ConnState.OFFLINE) return@synchronized START_STICKY
                    userStopped = false
                    reconnectAttempt = 0
                    reconnectFuture?.cancel(false)
                    reconnectFuture = null
                    stateHolder.updateServiceSimSlot(configRepo.getConfig().normalizedSimSlot)
                    val gen = sessionGen.incrementAndGet()
                    enterForeground()
                    connectAsync(gen, isReconnect = false)
                    START_STICKY
                }
            }

            else -> START_NOT_STICKY
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        serviceBridge.detach(this)
        teardownAsync(stopServiceAfter = false)
        unreadObserverJob?.cancel()
        unreadObserverJob = null
        scheduler.shutdownNow()
        serviceScope.cancel()
    }

    private fun ensureUnreadObserverStarted() {
        if (unreadObserverJob != null || migrationCoordinator.isMigrationPending()) return
        unreadObserverJob = serviceScope.launch {
            smsRepo.observeTotalUnreadCount().collectLatest { unread ->
                cachedUnreadCount = unread
                refreshForegroundNotification()
            }
        }
    }

    override fun sendSmsAsync(destNumber: String, text: String, smscOverride: String) {
        val sip = activeSip
        if (sip == null || !sip.isRegistered) {
            mainHandler.post { Toast.makeText(applicationContext, "VoWiFi 尚未上线", Toast.LENGTH_SHORT).show() }
            return
        }

        val normalizedPeer = PeerNormalizer.normalize(destNumber)
        serviceScope.launch {
            val wl = acquireShortWakeLock("VoWiFiSendSms", 15_000L)
            var msgId = -1L
            try {
                msgId = smsRepo.insertOutgoing(normalizedPeer, text)
                val cfg = configRepo.getConfig()
                val smsc = smscOverride.trim()
                    .ifEmpty { cfg.smscOverride }
                    .ifEmpty { stateHolder.sessionState.value.learnedSmsc ?: "" }
                val res = sip.sendSms(normalizedPeer, text, smsc)
                smsRepo.updateOutgoingSubmitted(msgId, res.lastRpMr, res.accepted)
                if (!res.accepted && res.error.isNotBlank()) {
                    mainHandler.post {
                        Toast.makeText(applicationContext, "发送失败: ${res.error}", Toast.LENGTH_LONG).show()
                    }
                }
            } catch (e: Throwable) {
                stateHolder.appendLog("❌ 发送短信异常: ${e.message}")
                if (msgId > 0L) {
                    try {
                        smsRepo.updateOutgoingSubmitted(msgId, -1, false)
                    } catch (_: Throwable) {
                    }
                }
            } finally {
                releaseWakeLock(wl)
            }
        }
    }

    override fun placeCall(destNumber: String): Unit = synchronized(sessionLock) {
        val sip = activeSip
        val tunnel = activeTunnel
        if (sip == null || tunnel == null || !sip.isRegistered) {
            mainHandler.post { Toast.makeText(applicationContext, "VoWiFi 尚未上线", Toast.LENGTH_SHORT).show() }
            return
        }
        if (!upgradeForegroundForCall(inCall = true)) {
            promptMicrophoneRetry()
            return
        }
        Thread({
            try {
                if (sip !== activeSip) return@Thread
                val ok = sip.placeCall(destNumber) { localRtpPort ->
                    RtpAudioEngine(applicationContext, tunnel, localRtpPort, stateHolder::appendLog)
                }
                if (!ok) handleCallFailure(sip, "拨号")
            } catch (error: Throwable) {
                handleCallFailure(sip, "拨号", error)
            }
        }, "VoWiFi-CallOut").start()
    }

    override fun answerCall(expectedCallId: String?): Boolean = synchronized(sessionLock) {
        val call = currentCall ?: return false
        if (call.state != ImsSipClient.CallState.INCOMING_RINGING ||
            (expectedCallId != null && call.callId != expectedCallId)
        ) return false
        val sip = activeSip ?: return false
        val tunnel = activeTunnel ?: return false
        if (!upgradeForegroundForCall(inCall = true)) {
            promptMicrophoneRetry()
            return false
        }
        stopAllTones()
        cancelIncomingCallNotification()
        Thread({
            try {
                if (sip !== activeSip) return@Thread
                val ok = sip.answerIncomingCall(expectedCallId ?: call.callId) { localRtpPort ->
                    RtpAudioEngine(applicationContext, tunnel, localRtpPort, stateHolder::appendLog)
                }
                if (!ok) handleCallFailure(sip, "接听")
            } catch (error: Throwable) {
                handleCallFailure(sip, "接听", error)
            }
        }, "VoWiFi-CallAnswer").start()
        true
    }

    private fun handleCallFailure(sip: ImsSipClient, action: String, error: Throwable? = null) {
        val message = "${action}失败：${error ?: "SIP 客户端返回 false"}"
        ignoreErrors { stateHolder.appendLog(message) }
        synchronized(sessionLock) {
            if (sip !== activeSip) return
            if (currentCall == null) ignoreErrors { upgradeForegroundForCall(inCall = false) }
        }
        if (error != null) ignoreErrors {
            mainHandler.post { Toast.makeText(applicationContext, message, Toast.LENGTH_SHORT).show() }
        }
    }

    override fun rejectIncomingCallById(callId: String) = endCall(callId, rejectOnly = true)

    override fun hangupCall(expectedCallId: String?) = endCall(expectedCallId, rejectOnly = false)

    private fun endCall(expectedCallId: String?, rejectOnly: Boolean) {
        synchronized(sessionLock) {
            val call = currentCall ?: return
            if (expectedCallId != null && call.callId != expectedCallId) return
            if (call.state == ImsSipClient.CallState.IDLE) return
            if (rejectOnly && call.state != ImsSipClient.CallState.INCOMING_RINGING) return
            val sip = activeSip ?: return
            stopAllTones()
            cancelIncomingCallNotification()
            Thread({
                if (sip !== activeSip) return@Thread
                if (rejectOnly) sip.rejectIncomingCall(call.callId)
                else sip.hangupOrRejectCall(expectedCallId ?: call.callId)
            }, "VoWiFi-CallHangup").start()
        }
    }

    private fun promptMicrophoneRetry() {
        val message = "无法启动麦克风前台服务，请打开应用授予麦克风权限后重试"
        stateHolder.appendLog(message)
        mainHandler.post { Toast.makeText(applicationContext, message, Toast.LENGTH_LONG).show() }
    }

    override fun sendDtmf(digit: Char) {
        activeSip?.sendDtmf(digit)
    }

    override fun toggleMute(): Boolean {
        val sip = activeSip ?: return false
        val next = !sip.isCallMuted()
        sip.setCallMuted(next)
        stateHolder.updateAudioState(isMuted = next, isSpeakerOn = isSpeakerOn())
        return next
    }

    fun isMuted(): Boolean = activeSip?.isCallMuted() == true

    override fun toggleSpeaker(): Boolean {
        val sip = activeSip ?: return false
        val next = !sip.isCallSpeakerOn()
        sip.setCallSpeaker(next)
        stateHolder.updateAudioState(isMuted = isMuted(), isSpeakerOn = next)
        return next
    }

    fun isSpeakerOn(): Boolean = activeSip?.isCallSpeakerOn() == true

    override fun refreshForegroundNotification() = synchronized(sessionLock) {
        if (currentState != ConnState.OFFLINE) {
            notifManager.notify(NOTIF_ID_FG, buildStatusNotification(currentStatusText))
        }
    }

    private fun isCurrent(gen: Long) = !userStopped && gen == sessionGen.get()

    private fun connectAsync(gen: Long, isReconnect: Boolean) {
        if (!isCurrent(gen)) return
        if (!isReconnect) stateHolder.clearLogs()
        updateState(ConnState.CONNECTING, "正在连接 ePDG...", "")
        if (isReconnect) refreshForegroundNotification()

        val cleanup = lastCleanup
        connectingThread = Thread({
            cleanup?.join()
            if (!isCurrent(gen)) return@Thread
            val wl = acquireShortWakeLock("VoWiFiConnect", 30_000L)
            var usim: OmapiUsimClient? = null
            var tunnel: EspTunnel? = null
            var sip: ImsSipClient? = null
            var published = false
            var canRetry = false
            fun failed(reason: String) {
                if (canRetry) scheduleAutoReconnect(gen, reason) else failAndStop(gen, reason)
            }
            val log: (String) -> Unit = { if (isCurrent(gen)) stateHolder.appendLog(it) }
            try {
                val cfg = configRepo.getConfig()
                val simSlot = cfg.normalizedSimSlot
                stateHolder.updateServiceSimSlot(simSlot)
                log("========================================")
                log("VoWiFi 前台服务启动 (SIM$simSlot)")
                log("========================================")

                usim = usimClientFactory.create()
                synchronized(sessionLock) {
                    if (!isCurrent(gen)) return@Thread
                    pendingUsim = usim
                }
                if (!usim.connect(simSlot = simSlot, log = log)) {
                    log("❌ 无法通过 OMAPI 打开 SIM$simSlot USIM（请确认该卡槽已插卡/启用 eSIM 且应用签名已获卡片 ARA-M 授权）")
                    failAndStop(gen, "OMAPI 连接失败")
                    return@Thread
                }
                if (!isCurrent(gen)) return@Thread
                val profile = usim.readProfileInfo(log)
                if (!isCurrent(gen)) return@Thread
                if (profile == null) {
                    log("❌ 读取当前激活 Profile IMSI 失败")
                    failAndStop(gen, "读卡失败")
                    return@Thread
                }
                canRetry = isReconnect
                val epdgRes = ikeClientFactory.create().connectAndAcquireImsConfig(
                    usimClient = usim,
                    profile = profile,
                    epdgHostOverride = cfg.epdgOverride,
                    apn = cfg.apn,
                    naiOverride = cfg.naiOverride,
                    keepAlive = true,
                    log = log,
                    onSocketCreated = { sock ->
                        synchronized(sessionLock) {
                            if (isCurrent(gen)) pendingIkeSocket = sock
                            else ignoreErrors { sock.close() }
                        }
                    }
                )
                synchronized(sessionLock) {
                    if (isCurrent(gen)) pendingIkeSocket = null
                }
                val live = epdgRes.liveTunnel
                if (!isCurrent(gen) || !epdgRes.success || live == null) {
                    live?.socket?.close()
                    if (isCurrent(gen)) {
                        log("❌ ePDG 建链失败: ${epdgRes.failureReason}")
                        failed("ePDG 建链失败")
                    }
                    return@Thread
                }
                tunnel = try {
                    EspTunnel(live, log)
                } catch (error: Throwable) {
                    live.socket.close()
                    throw error
                }
                tunnel.onTunnelBroken = { reason -> scheduleAutoReconnect(gen, reason) }
                synchronized(sessionLock) {
                    if (!isCurrent(gen)) return@Thread
                    pendingTunnel = tunnel
                    updateState(ConnState.CONNECTING, "ePDG 已连通，正在注册 IMS...", "")
                }
                tunnel.start()
                if (!isCurrent(gen)) return@Thread
                sip = ImsSipClient(
                    tunnel = tunnel,
                    usimClient = usim,
                    profile = profile,
                    log = log,
                    onSmsReceived = { mtSms -> if (isCurrent(gen)) handleIncomingMtSms(mtSms) },
                    onRpDeliveryReport = { rpMr, ok, _ ->
                        if (isCurrent(gen)) {
                            serviceScope.launch {
                                try {
                                    smsRepo.updateDeliveryByRpMr(rpMr, ok)
                                } catch (_: Throwable) {
                                }
                            }
                        }
                    },
                    callListener = object : ImsSipClient.CallEventListener {
                        override fun onCallStateChanged(info: ImsSipClient.ActiveCallInfo?) {
                            synchronized(sessionLock) {
                                if (isCurrent(gen)) handleCallStateChanged(info)
                            }
                        }

                        override fun onCallEnded(reason: String) {
                            synchronized(sessionLock) {
                                if (!isCurrent(gen)) return
                                recordEndedCall(reason)
                                stopAllTones()
                                cancelIncomingCallNotification()
                                upgradeForegroundForCall(inCall = false)
                                stateHolder.emitCallEnded(reason)
                            }
                        }

                        override fun onEarlyMediaStarted() {
                            synchronized(sessionLock) {
                                if (isCurrent(gen)) stopRingbackTone()
                            }
                        }
                    },
                    onRegistrationLost = { reason -> scheduleAutoReconnect(gen, reason) }
                )
                synchronized(sessionLock) {
                    if (!isCurrent(gen)) return@Thread
                    pendingSip = sip
                }
                val ok = sip.register()
                if (!isCurrent(gen)) return@Thread
                if (!ok) {
                    log("❌ IMS SIP REGISTER 注册失败")
                    failed("IMS 注册失败")
                    return@Thread
                }
                val phoneLabel = sip.associatedTelUri?.removePrefix("tel:")
                    ?: sip.associatedSipUri?.removePrefix("sip:")?.substringBefore("@")
                    ?: "${profile.mcc}-${profile.mnc}"
                synchronized(sessionLock) {
                    if (!isCurrent(gen)) return@Thread
                    activeUsim = usim
                    activeTunnel = tunnel
                    activeSip = sip
                    clearPendingResources()
                    published = true
                    stateHolder.updateLearnedSmsc(
                        sip.learnedSmsc?.takeIf { it.isNotBlank() } ?: profile.smscNumber
                    )
                    reconnectAttempt = 0
                    updateState(ConnState.ONLINE, "IMS 已在线 ($phoneLabel)", phoneLabel)
                    notifManager.notify(NOTIF_ID_FG, buildStatusNotification("在线 · $phoneLabel"))
                }
            } catch (error: Throwable) {
                log("[服务异常] ${error.javaClass.name}: ${error.message}")
                if (error is SecurityException) canRetry = false
                failed("连接异常: ${error.message}")
            } finally {
                if (!published) {
                    val socket = synchronized(sessionLock) {
                        if (isCurrent(gen)) pendingIkeSocket.also { clearPendingResources() } else null
                    }
                    ignoreErrors { socket?.close() }
                    closeResources(sip, tunnel, usim)
                }
                releaseWakeLock(wl)
            }
        }, "VoWiFi-Connect").also { it.start() }
    }

    private fun handleIncomingMtSms(mtSms: Sms3gppCodec.DecodedRpMessage.MtSms) {
        if (mtSms.smsc.isNotBlank()) {
            stateHolder.updateLearnedSmsc(mtSms.smsc)
        }
        val concat = mtSms.concat
        if (concat == null || concat.totalParts <= 1) {
            commitIncomingSms(mtSms.sender, mtSms.text)
            return
        }

        // 长短信分片重组
        val key = "${mtSms.sender}|${concat.refNum}|${concat.totalParts}"
        var completedText: String? = null
        synchronized(multipartMap) {
            val buf = multipartMap.getOrPut(key) {
                MultipartBuffer(mtSms.sender, concat.totalParts)
            }
            buf.parts[concat.partSeq] = mtSms.text
            stateHolder.appendLog("🧩 收到长短信分片 [${concat.partSeq}/${concat.totalParts}] (ref=${concat.refNum}, from=${mtSms.sender})")

            if (buf.parts.size >= buf.totalParts) {
                buf.flushFuture?.cancel(false)
                multipartMap.remove(key)
                completedText = (1..buf.totalParts).joinToString("") { buf.parts[it] ?: "" }
            } else {
                // 15 秒兜底：如果个别分片丢失，仍把已收到的拼起来，避免整条短信消失
                buf.flushFuture?.cancel(false)
                buf.flushFuture = scheduler.schedule({
                    var partial: String? = null
                    synchronized(multipartMap) {
                        val b = multipartMap.remove(key)
                        if (b != null && b.parts.isNotEmpty()) {
                            partial = b.parts.values.joinToString("")
                        }
                    }
                    partial?.let {
                        stateHolder.appendLog("⚠️ 长短信分片超时未收齐，已兜底入库现有分片 (from=${mtSms.sender})")
                        commitIncomingSms(mtSms.sender, it)
                    }
                }, 15, TimeUnit.SECONDS)
            }
        }

        completedText?.let { fullText ->
            stateHolder.appendLog("✅ 长短信拼接完成 (${concat.totalParts} 片, 共 ${fullText.length} 字)")
            commitIncomingSms(mtSms.sender, fullText)
        }
    }

    private fun commitIncomingSms(rawSender: String, body: String) {
        serviceScope.launch {
            val wl = acquireShortWakeLock("VoWiFiIncomingSms", 5_000L)
            try {
                val sender = PeerNormalizer.normalize(rawSender)
                smsRepo.insertIncoming(sender, body)
                postIncomingSmsNotification(sender, body)
            } catch (e: Throwable) {
                stateHolder.appendLog("❌ 新短信入库失败: ${e.message}")
            } finally {
                releaseWakeLock(wl)
            }
        }
    }

    private fun postIncomingSmsNotification(sender: String, body: String) {
        val notifId = smsNotifIdCounter.getAndIncrement()
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra(EXTRA_OPEN_PEER, sender)
        }
        val openPi = PendingIntent.getActivity(
            this,
            notifId,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val builder = Notification.Builder(this, CHANNEL_SMS)
            .setSmallIcon(android.R.drawable.sym_action_chat)
            .setContentTitle(sender)
            .setContentText(body)
            .setStyle(Notification.BigTextStyle().bigText(body))
            .setAutoCancel(true)
            .setContentIntent(openPi)
            .setCategory(Notification.CATEGORY_MESSAGE)

        // 若检测到验证码，直接在通知栏提供「复制验证码」快捷按钮
        val otp = Sms3gppCodec.extractOtpCode(body)
        if (!otp.isNullOrBlank()) {
            val copyIntent = Intent(this, VoWiFiForegroundService::class.java).apply {
                action = ACTION_COPY_OTP
                putExtra(EXTRA_OTP, otp)
                putExtra(EXTRA_NOTIF_ID, notifId)
            }
            val copyPi = PendingIntent.getService(
                this,
                notifId + 10000,
                copyIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            val action = Notification.Action.Builder(
                Icon.createWithResource(this, android.R.drawable.ic_menu_edit),
                "复制验证码 $otp",
                copyPi
            ).build()
            builder.addAction(action)
        }

        notifManager.notify(notifId, builder.build())
    }

    private fun enterForeground() {
        val notif = buildStatusNotification("正在连接 ePDG 并注册 IMS...")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID_FG, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING)
        } else {
            startForeground(NOTIF_ID_FG, notif)
        }
    }

    private fun buildStatusNotification(statusText: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        val openPi = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, VoWiFiForegroundService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPi = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val unread = cachedUnreadCount
        val detail = if (unread > 0) "$statusText · $unread 条未读短信" else statusText

        return Notification.Builder(this, CHANNEL_STATUS)
            .setSmallIcon(R.drawable.ic_stat_vowifi_call)
            .setContentTitle("OpenVoWiFi · SIM$currentSimSlot")
            .setContentText(detail)
            .setOngoing(true)
            .setContentIntent(openPi)
            .addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, android.R.drawable.ic_menu_close_clear_cancel),
                    "断开",
                    stopPi
                ).build()
            )
            .build()
    }

    private val callTrackLock = Any()
    private var trackedCallSnapshot: ImsSipClient.ActiveCallInfo? = null
    private var trackedCallCreatedAtMs: Long = 0L

    private fun handleCallStateChanged(info: ImsSipClient.ActiveCallInfo?) {
        stateHolder.updateActiveCall(info, isMuted = isMuted(), isSpeakerOn = isSpeakerOn())
        if (info?.state != ImsSipClient.CallState.INCOMING_RINGING) clearAnswerToken()
        if (info != null && info.state != ImsSipClient.CallState.IDLE) {
            synchronized(callTrackLock) {
                if (trackedCallSnapshot?.callId != info.callId) {
                    trackedCallCreatedAtMs = System.currentTimeMillis()
                }
                trackedCallSnapshot = info
            }
        }
        when (info?.state) {
            ImsSipClient.CallState.INCOMING_RINGING -> {
                startIncomingRingtone()
                postIncomingCallNotification(info.callId, info.peerDisplay)
            }
            ImsSipClient.CallState.OUTGOING_RINGING -> {
                startRingbackTone()
            }
            ImsSipClient.CallState.ACTIVE -> {
                stopAllTones()
                cancelIncomingCallNotification()
                upgradeForegroundForCall(inCall = true)
            }
            null, ImsSipClient.CallState.IDLE -> {
                stopAllTones()
                cancelIncomingCallNotification()
                upgradeForegroundForCall(inCall = false)
            }
            else -> {}
        }
    }

    private fun startIncomingRingtone() {
        stopAllTones()
        try {
            val uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
            val r = RingtoneManager.getRingtone(applicationContext, uri)
            r?.isLooping = true
            r?.play()
            activeRingtone = r
        } catch (_: Throwable) {
        }
    }

    private fun startRingbackTone() {
        stopRingbackTone()
        try {
            val tg = ToneGenerator(AudioManager.STREAM_VOICE_CALL, 50)
            tg.startTone(ToneGenerator.TONE_SUP_RINGTONE)
            activeRingbackTone = tg
        } catch (_: Throwable) {
        }
    }

    private fun stopRingbackTone() {
        try {
            activeRingbackTone?.stopTone()
            activeRingbackTone?.release()
        } catch (_: Throwable) {
        }
        activeRingbackTone = null
    }

    private fun stopAllTones() {
        try { activeRingtone?.stop() } catch (_: Throwable) {}
        activeRingtone = null
        stopRingbackTone()
    }

    private fun clearAnswerToken() {
        activeAnswerTokenCallId = null
        activeAnswerToken = null
    }

    private fun cancelIncomingCallNotification() {
        clearAnswerToken()
        notifManager.cancel(NOTIF_ID_INCOMING_CALL)
    }

    override fun consumeIncomingAnswerToken(callId: String, token: String?): Boolean = synchronized(sessionLock) {
        val call = currentCall ?: return false
        if (token == null || activeAnswerTokenCallId != callId || activeAnswerToken != token ||
            call.callId != callId || call.state != ImsSipClient.CallState.INCOMING_RINGING
        ) return false
        clearAnswerToken()
        true
    }

    private fun postIncomingCallNotification(callId: String, caller: String) {
        val token = UUID.randomUUID().toString()
        activeAnswerTokenCallId = callId
        activeAnswerToken = token
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
            data = "openvowifi://call/open/${Uri.encode(callId)}".toUri()
            putExtra(EXTRA_OPEN_CALL, true)
            putExtra(EXTRA_CALL_ID, callId)
        }
        val ansIntent = Intent(openIntent).apply {
            data = "openvowifi://call/answer/${Uri.encode(callId)}".toUri()
            putExtra(EXTRA_ANSWER_CALL, true)
            putExtra(EXTRA_ANSWER_TOKEN, token)
        }
        val rejIntent = Intent(this, VoWiFiForegroundService::class.java).apply {
            action = ACTION_HANGUP_CALL
            data = "openvowifi://call/reject/${Uri.encode(callId)}".toUri()
            putExtra(EXTRA_CALL_ID, callId)
        }
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val openPi = PendingIntent.getActivity(this, callNotifReqCounter.incrementAndGet(), openIntent, flags)
        val ansPi = PendingIntent.getActivity(this, callNotifReqCounter.incrementAndGet(), ansIntent, flags)
        val rejPi = PendingIntent.getService(this, callNotifReqCounter.incrementAndGet(), rejIntent, flags)

        val notif = Notification.Builder(this, CHANNEL_CALL)
            .setSmallIcon(R.drawable.ic_stat_vowifi_call)
            .setContentTitle("VoWiFi 语音来电")
            .setContentText("主叫：$caller")
            .setOngoing(true)
            .setCategory(Notification.CATEGORY_CALL)
            .setContentIntent(openPi)
            .addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, android.R.drawable.ic_menu_call),
                    "接听",
                    ansPi
                ).build()
            )
            .addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, android.R.drawable.ic_menu_close_clear_cancel),
                    "拒接",
                    rejPi
                ).build()
            )
            .build()

        notifManager.notify(NOTIF_ID_INCOMING_CALL, notif)
    }

    private fun upgradeForegroundForCall(inCall: Boolean): Boolean {
        if (currentState == ConnState.OFFLINE) return false
        if (inCall && checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
            stateHolder.appendLog("缺少 RECORD_AUDIO 权限，无法启动通话")
            return false
        }
        val notif = buildStatusNotification(currentStatusText)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val fgType = if (inCall) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING or ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
            } else {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING
            }
            try {
                startForeground(NOTIF_ID_FG, notif, fgType)
                return true
            } catch (error: Exception) {
                stateHolder.appendLog("前台服务类型切换失败 (inCall=$inCall): ${error.javaClass.name}: ${error.message}")
                if (inCall) return false
            }
        }
        notifManager.notify(NOTIF_ID_FG, notif)
        return true
    }

    private fun ensureNotificationChannels() {
        val statusChannel = NotificationChannel(
            CHANNEL_STATUS,
            "VoWiFi 在线状态保活",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "用于保持 VoWiFi 短信/电话后台在线的常驻通知"
            setShowBadge(false)
        }
        val smsChannel = NotificationChannel(
            CHANNEL_SMS,
            "VoWiFi 新短信提醒",
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = "收到新的 VoWiFi 短信时弹窗与响铃提醒"
            enableVibration(true)
        }
        val callChannel = NotificationChannel(
            CHANNEL_CALL,
            "VoWiFi 语音来电提醒",
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = "收到新的 VoWiFi 语音来电时弹窗提醒"
            enableVibration(true)
        }
        notifManager.createNotificationChannel(statusChannel)
        notifManager.createNotificationChannel(smsChannel)
        notifManager.createNotificationChannel(callChannel)
    }

    private fun scheduleAutoReconnect(fromGen: Long, reason: String) {
        synchronized(sessionLock) {
            if (!isCurrent(fromGen)) return
            val nextGen = sessionGen.incrementAndGet()
            reconnectAttempt++
            val delaySec = computeReconnectBackoffSec(reconnectAttempt)
            val status = "连接断开，${delaySec}s 后重连 (#$reconnectAttempt)"
            detachResources()
            updateState(ConnState.CONNECTING, status, "")
            stateHolder.appendLog("$reason · $status")
            mainHandler.post {
                synchronized(sessionLock) {
                    if (isCurrent(nextGen) && currentState == ConnState.CONNECTING) {
                        resetCallUi()
                        upgradeForegroundForCall(inCall = false)
                    }
                }
            }
            reconnectFuture = scheduler.schedule({
                synchronized(sessionLock) {
                    if (isCurrent(nextGen)) {
                        reconnectFuture = null
                        connectAsync(nextGen, isReconnect = true)
                    }
                }
            }, delaySec, TimeUnit.SECONDS)
        }
    }

    private fun failAndStop(gen: Long, reason: String) {
        synchronized(sessionLock) {
            if (!isCurrent(gen)) return
            teardownAsync(stopServiceAfter = true, reason = reason)
        }
    }

    private fun teardownAsync(stopServiceAfter: Boolean, reason: String = "未上线") {
        synchronized(sessionLock) {
            userStopped = true
            sessionGen.incrementAndGet()
            reconnectFuture?.cancel(false)
            reconnectFuture = null
            detachResources()
            if (currentState != ConnState.OFFLINE) updateState(ConnState.OFFLINE, reason, "")
            resetCallUi()
            if (stopServiceAfter) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    private fun clearPendingResources() {
        pendingIkeSocket = null
        pendingSip = null
        pendingTunnel = null
        pendingUsim = null
    }

    private fun detachResources() {
        val socket = pendingIkeSocket
        val connectingSip = pendingSip
        val connectingTunnel = pendingTunnel
        val connectingUsim = pendingUsim
        val connecting = connectingThread
        connectingThread = null
        clearPendingResources()
        clearAnswerToken()
        val sip = activeSip
        val tunnel = activeTunnel
        val usim = activeUsim
        activeSip = null
        activeTunnel = null
        activeUsim = null
        stateHolder.updateLearnedSmsc(null)
        stateHolder.updateActiveCall(null, isMuted = false, isSpeakerOn = false)
        if (connecting != null || sip != null || tunnel != null || usim != null) {
            lastCleanup = Thread({
                if (connectingUsim != null) connecting?.interrupt()
                ignoreErrors { socket?.close() }
                closeResources(connectingSip, connectingTunnel, connectingUsim)
                closeResources(sip, tunnel, usim)
                connecting?.join()
            }, "VoWiFi-Stop").also { it.start() }
        }
    }

    private fun resetCallUi() {
        stopAllTones()
        cancelIncomingCallNotification()
        recordEndedCall("连接断开")
    }

    private fun closeResources(sip: ImsSipClient?, tunnel: EspTunnel?, usim: OmapiUsimClient?) {
        try { sip?.close() } catch (_: Throwable) {}
        try { tunnel?.close() } catch (_: Throwable) {}
        if (usim != null) synchronized(usim) {
            try { usim.close() } catch (_: Throwable) {}
        }
    }

    private fun updateState(state: ConnState, statusText: String, phoneLabel: String) {
        stateHolder.updateConnection(state, statusText, phoneLabel)
    }

    private fun recordEndedCall(reason: String) {
        val snap: ImsSipClient.ActiveCallInfo?
        val createdAt: Long
        synchronized(callTrackLock) {
            snap = trackedCallSnapshot
            createdAt = trackedCallCreatedAtMs
            trackedCallSnapshot = null
            trackedCallCreatedAtMs = 0L
        }
        if (snap == null) return
        val endMs = System.currentTimeMillis()
        val wasConnected = snap.state == ImsSipClient.CallState.ACTIVE && snap.startedAtMs > 0L
        val durationSec = if (wasConnected) {
            ((endMs - snap.startedAtMs) / 1000L).coerceAtLeast(1L).toInt()
        } else 0
        val status = when {
            wasConnected -> CallLogRepository.STATUS_CONNECTED
            !snap.isOutgoing -> {
                if (reason.contains("挂断")) CallLogRepository.STATUS_REJECTED
                else CallLogRepository.STATUS_MISSED
            }
            else -> {
                if (reason == "已挂断") CallLogRepository.STATUS_CANCELLED
                else CallLogRepository.STATUS_FAILED
            }
        }
        val ts = if (createdAt > 0L) createdAt else endMs
        serviceScope.launch {
            withContext(NonCancellable) {
                try {
                    callLogRepo.insertCallLog(
                        rawPeer = snap.peerDisplay,
                        isOutgoing = snap.isOutgoing,
                        status = status,
                        durationSec = durationSec,
                        reason = reason,
                        timestampMs = ts
                    )
                } catch (_: Throwable) {
                }
            }
        }
    }

    private fun acquireShortWakeLock(tag: String, timeoutMs: Long): PowerManager.WakeLock? {
        return try {
            val pm = getSystemService(POWER_SERVICE) as PowerManager
            pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "OpenVoWiFi:$tag").apply {
                acquire(timeoutMs)
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun releaseWakeLock(wl: PowerManager.WakeLock?) {
        try {
            if (wl != null && wl.isHeld) wl.release()
        } catch (_: Throwable) {
        }
    }

    private inline fun ignoreErrors(block: () -> Unit) {
        try {
            block()
        } catch (_: Throwable) {
        }
    }
}
