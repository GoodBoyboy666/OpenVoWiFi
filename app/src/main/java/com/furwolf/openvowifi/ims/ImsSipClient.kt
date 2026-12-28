package com.furwolf.openvowifi.ims

import android.os.SystemClock
import com.furwolf.openvowifi.ike.IkeCrypto
import com.furwolf.openvowifi.media.RtpAudioEngine
import com.furwolf.openvowifi.media.SdpCodec
import com.furwolf.openvowifi.sim.AkaAuthResult
import com.furwolf.openvowifi.sim.OmapiUsimClient
import com.furwolf.openvowifi.sim.SimProfileInfo
import com.furwolf.openvowifi.tunnel.EspTunnel
import com.furwolf.openvowifi.util.HexUtils

import android.util.Base64
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * IMS SIP 客户端：支持 IMS 注册、SMS over IMS 短信收发与 VoWiFi 语音通话（自动适配 TCP / UDP + 多 P-CSCF + 内层 SIP IPsec）
 */
class ImsSipClient(
    private val tunnel: EspTunnel,
    private val usimClient: OmapiUsimClient?,
    private val profile: SimProfileInfo,
    private val log: (String) -> Unit,
    private val onSmsReceived: (Sms3gppCodec.DecodedRpMessage.MtSms) -> Unit,
    private val onRpDeliveryReport: ((rpMr: Int, ok: Boolean, cause: Int) -> Unit)? = null,
    private val callListener: CallEventListener? = null,
    private val onRegistrationLost: ((reason: String) -> Unit)? = null
) : Closeable {

    private companion object {
        private const val REGISTER_DIGEST_NC = "00000001"
    }

    enum class CallState { IDLE, OUTGOING_DIALING, OUTGOING_RINGING, INCOMING_RINGING, ACTIVE }

    data class ActiveCallInfo(
        val callId: String,
        val peerDisplay: String,
        val isOutgoing: Boolean,
        val state: CallState,
        val codecName: String = "",
        val startedAtMs: Long = 0L
    )

    interface CallEventListener {
        fun onCallStateChanged(info: ActiveCallInfo?)
        fun onCallEnded(reason: String)
        fun onEarlyMediaStarted()
    }

    private class CallDialog(
        val callId: String,
        val peerDisplay: String,
        val isOutgoing: Boolean,
        val localTag: String,
        var remoteTag: String = "",
        val localUri: String,
        val remoteUri: String,
        var remoteTarget: String,
        var routeSet: List<String>,
        val inviteRoutes: List<String> = routeSet,
        val inviteCseq: Int,
        val inviteBranch: String,
        val localRtpPort: Int,
        var state: CallState,
        var codecName: String = "",
        var startedAtMs: Long = 0L,
        var rtpEngine: RtpAudioEngine? = null,
        var incomingInviteMsg: SipMessage? = null,
        var incomingTcpConn: EspTunnel.TcpConn? = null,
        var incomingUdpSrcPort: Int = 5060,
        var incomingUdpDstPort: Int = 5060,
        var incomingViaInnerIpsec: Boolean = false,
        var parsedRemoteOffer: SdpCodec.ParsedSdp? = null,
        var lastAnswerSdp: String? = null,
        var lastInviteResponse: ByteArray? = null,
        var incomingAckReceived: Boolean = false,
        var okRetransmitFuture: ScheduledFuture<*>? = null,
        var provisionalReceived: Boolean = false,
        var cancelling: Boolean = false,
        var cancelSent: Boolean = false,
        var earlyMediaStarted: Boolean = false
    ) {
        fun toInfo(): ActiveCallInfo = ActiveCallInfo(callId, peerDisplay, isOutgoing, state, codecName, startedAtMs)
    }

    data class SipMessage(
        val startLine: String,
        val isResponse: Boolean,
        val statusCode: Int,
        val method: String,
        val headers: LinkedHashMap<String, MutableList<String>>,
        val body: ByteArray
    ) {
        fun header(name: String): String? =
            headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value?.firstOrNull()

        fun allHeaders(name: String): List<String> =
            headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value ?: emptyList()

        fun cseqNum(): Int = header("CSeq")?.trim()?.substringBefore(" ")?.toIntOrNull() ?: -1
        fun cseqMethod(): String = header("CSeq")?.trim()?.substringAfter(" ")?.trim()?.uppercase() ?: ""

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is SipMessage) return false
            return startLine == other.startLine &&
                isResponse == other.isResponse &&
                statusCode == other.statusCode &&
                method == other.method &&
                headers == other.headers &&
                body.contentEquals(other.body)
        }

        override fun hashCode(): Int {
            var result = startLine.hashCode()
            result = 31 * result + isResponse.hashCode()
            result = 31 * result + statusCode
            result = 31 * result + method.hashCode()
            result = 31 * result + headers.hashCode()
            result = 31 * result + body.contentHashCode()
            return result
        }
    }

    private data class PendingWaiter(
        val latch: CountDownLatch = CountDownLatch(1),
        @Volatile var response: SipMessage? = null
    )

    private val localHost = tunnel.formatHostForSip(tunnel.localIpText)
    private val pcscfHost: String get() = tunnel.formatHostForSip(tunnel.pcscfIpText)
    private val imsDomain = profile.imsDomain
    private val impi = profile.imsImpi
    private val impu = profile.imsImpu
    private val sipUser = impu.removePrefix("sip:").substringBefore("@")

    private val clientPortC: Int
    private val clientPortS: Int
    @Volatile private var clientSpiC: Long
    @Volatile private var clientSpiS: Long

    private val regCallId = "${UUID.randomUUID().toString().replace("-", "").take(16)}@${tunnel.localIpText}"
    private val regFromTag = UUID.randomUUID().toString().replace("-", "").take(10)
    private val sipInstanceUuid = UUID.randomUUID().toString()
    private val wlanNodeId: String = generateLocallyAdministeredUnicastMac()
    private val paniCountryIso: String? = MccCountryMap.resolveIsoCountry(profile.mcc)
    @Volatile private var includePaniCountry: Boolean = paniCountryIso != null
    private val cseqCounter = AtomicInteger(0)
    private val rpMrCounter = AtomicInteger(1)
    private val tpMrCounter = AtomicInteger(1)
    private val concatRefCounter = AtomicInteger(IkeCrypto.random.nextInt(250) + 1)

    @Volatile private var useTcp: Boolean = false
    @Volatile private var activeTcpConn: EspTunnel.TcpConn? = null
    @Volatile private var targetPort: Int = 5060
    @Volatile private var useInnerIpsec: Boolean = false
    @Volatile private var securityVerifyHeader: String? = null
    @Volatile private var lastAuthHeader: String? = null
    @Volatile private var useSecAgree: Boolean = true

    @Volatile var isRegistered: Boolean = false
        private set
    @Volatile var associatedSipUri: String? = null
        private set
    @Volatile var associatedTelUri: String? = null
        private set
    @Volatile var learnedSmsc: String? = profile.smscNumber
        private set
    @Volatile private var serviceRoutes: List<String> = emptyList()
    @Volatile private var regExpiresSec: Int = 3600
    @Volatile private var lastRegSuccessAtMs = 0L
    private val regLostNotified = AtomicBoolean(false)

    private val pendingResponses = ConcurrentHashMap<Int, PendingWaiter>()
    private val tcpRxBuffers = ConcurrentHashMap<EspTunnel.TcpConn, ByteArrayOutputStream>()
    private val closed = AtomicBoolean(false)
    @Volatile private var reRegThread: Thread? = null
    private var tcpKeepaliveThread: Thread? = null

    private val callLock = Any()
    private val cancellingDialogs = ConcurrentHashMap<String, CallDialog>()
    private val sipTxExecutor = Executors.newSingleThreadExecutor { task ->
        Thread(task, "ImsSip-Tx").apply { isDaemon = true }
    }
    private val scheduler = Executors.newSingleThreadScheduledExecutor { task ->
        Thread(task, "ImsSip-CallTimer").apply { isDaemon = true }
    }
    @Volatile private var activeDialog: CallDialog? = null

    internal var clockMs: () -> Long = {
        try {
            SystemClock.elapsedRealtime()
        } catch (_: Throwable) {
            System.nanoTime() / 1_000_000L
        }
    }
    internal var sipTimerT1Ms: Long = 500L
    internal var sipTimerT2Ms: Long = 4000L
    internal var incomingAckTimeoutMs: Long = 32_000L

    fun getActiveCallInfo(): ActiveCallInfo? = activeDialog?.toInfo()

    internal fun markRegisteredForTest(registered: Boolean = true) {
        isRegistered = registered
    }

    init {
        val basePort = 31000 + (IkeCrypto.random.nextInt(4000) * 2)
        clientPortC = basePort
        clientPortS = basePort + 1
        val baseSpi = (IkeCrypto.random.nextInt(0x3FFFFFFF) + 0x10000).toLong()
        clientSpiC = baseSpi
        clientSpiS = baseSpi + 1

        tunnel.onUdpReceived = { srcPort, dstPort, payload, viaInnerIpsec ->
            handleSipPacket(payload, fromTcpConn = null, udpSrcPort = srcPort, udpDstPort = dstPort, viaInnerIpsec = viaInnerIpsec)
        }
        tunnel.onTcpStreamData = { conn, chunk ->
            handleTcpChunk(conn, chunk)
        }
        tunnel.onTcpClosed = { conn -> tcpRxBuffers.remove(conn) }
    }

    /**
     * 先探测外层 ESP 连通性（ICMP Ping + TCP 5060 探测），再自动选 TCP 或 UDP 完成 IMS REGISTER
     */
    fun register(): Boolean {
        log("\n========================================")
        log("开始探测 P-CSCF 连通性 & 发起 IMS SIP REGISTER")
        log("========================================")
        log("IMS 通道   : ${if (tunnel.isIpv6) "IPv6" else "IPv4"} ($localHost -> 候选 P-CSCF=${tunnel.pcscfIps.map { it.hostAddress }})")
        log("IMS Domain : $imsDomain")
        log("IMPI (脱敏): ${maskSipId(impi)}")
        log("IMPU (脱敏): ${maskSipId(impu)}")
        log("本地端口/SPI: port-c=$clientPortC, port-s=$clientPortS, spi-c=$clientSpiC, spi-s=$clientSpiS")
        log("P-Access-Network-Info: ${buildPaniHeaderValue()}")

        // 0. 连通性探测：依次检查候选 P-CSCF 的 ICMP 与 TCP 5060
        var chosenPcscfIdx = 0
        var tcp5060Conn: EspTunnel.TcpConn? = null
        for (idx in tunnel.pcscfIps.indices) {
            tunnel.selectPcscf(idx)
            log("\n>>> [连通性探测] 目标 P-CSCF#${idx + 1}: $pcscfHost")
            val pingRes = tunnel.pingPcscf(1500)
            if (pingRes != null) {
                log("    ✅ ICMP Ping 通! ($pingRes) -> 外层 ESP 隧道 100% 畅通")
            } else {
                log("    ℹ️ ICMP Ping 无回包（运营商 P-CSCF 常禁 Ping，继续测 TCP 5060）")
            }

            log("    尝试 TCP SYN -> $pcscfHost:5060 (本地端口 $clientPortC)...")
            val conn = tunnel.openTcp(clientPortC, 5060, useInnerIpsec = false, timeoutMs = 3000)
            if (conn != null && conn.connected) {
                log("    ✅ TCP 5060 握手成功 (SYN-ACK)！外层 ESP 畅通且 P-CSCF 支持 SIP/TCP！")
                chosenPcscfIdx = idx
                tcp5060Conn = conn
                break
            } else {
                log("    ⚠️ TCP 5060 未连上（可能被拒或仅开放 UDP）")
            }
        }

        tunnel.selectPcscf(chosenPcscfIdx)
        if (tcp5060Conn != null) {
            useTcp = true
            activeTcpConn = tcp5060Conn
            log("👉 自动选用传输协议: SIP over TCP ($pcscfHost:5060)")
        } else {
            useTcp = false
            log("👉 自动选用传输协议: SIP over UDP ($pcscfHost:5060)")
        }

        return runRegisterLoop()
    }

    internal fun runRegisterLoop(deadlineMs: Long = Long.MAX_VALUE): Boolean {
        val currentSa = tunnel.innerSipSa
        if (currentSa != null || !useInnerIpsec) {
            val reserved = setOf(clientSpiC, clientSpiS, currentSa?.clientSpiC, currentSa?.clientSpiS)
            var baseSpi: Long
            do {
                baseSpi = (IkeCrypto.random.nextInt(0x3FFFFFFF) + 0x10000).toLong()
            } while (baseSpi in reserved || baseSpi + 1 in reserved)
            clientSpiC = baseSpi
            clientSpiS = baseSpi + 1
        }
        var authHeader = "Digest username=\"$impi\", realm=\"$imsDomain\", nonce=\"\", uri=\"sip:$imsDomain\", response=\"\""

        for (attempt in 1..8) {
            if (closed.get() || monotonicMs() >= deadlineMs) return false
            val cseq = cseqCounter.incrementAndGet()
            val req = buildRegisterRequest(cseq, authHeader, regExpiresSec)
            val transportStr = if (useTcp) "TCP" else "UDP"
            log("\n>>> [SIP #$attempt] 发送 REGISTER ($transportStr, CSeq=$cseq, dst=$pcscfHost:$targetPort, innerIPsec=$useInnerIpsec, secAgree=$useSecAgree, ${req.size}B)...")

            val resp = sendSipAndWait(cseq, req, deadlineMs)
            if (resp == null) {
                // 如果 TCP 超时，尝试回退 UDP；或者如果 UDP 超时且还有备用 P-CSCF，提示用户
                if (useTcp && !useInnerIpsec) {
                    log("⚠️ TCP 5060 未收到 SIP 响应，自动回退尝试 UDP 5060...")
                    closeActiveTcp()
                    useTcp = false
                    continue
                }
                log("❌ REGISTER (CSeq=$cseq) 超时未收到 P-CSCF 响应")
                return false
            }

            log("<<< 收到 SIP 响应: ${resp.startLine}")

            when (resp.statusCode) {
                200 -> {
                    onRegisterSuccess(resp)
                    return true
                }

                400 -> {
                    if (includePaniCountry && !paniCountryIso.isNullOrBlank()) {
                        log("⚠️ P-CSCF 返回 400 Bad Request，自动去掉 P-Access-Network-Info 的 country=$paniCountryIso 后重试...")
                        includePaniCountry = false
                        continue
                    }
                    logRegisterError(resp)
                    return false
                }

                420 -> {
                    val unsup = resp.header("Unsupported") ?: ""
                    log("⚠️ P-CSCF 返回 420 Bad Extension (Unsupported: $unsup)，自动关闭内层 sec-agree 重试...")
                    if (useSecAgree) {
                        useSecAgree = false
                        useInnerIpsec = false
                        targetPort = 5060
                        securityVerifyHeader = null
                        tunnel.innerSipSa = null
                        continue
                    }
                    return false
                }

                401 -> {
                    val wwwAuth = resp.header("WWW-Authenticate")
                    if (wwwAuth.isNullOrBlank()) {
                        log("❌ 401 响应缺少 WWW-Authenticate 头")
                        return false
                    }
                    log("    WWW-Authenticate: ${wwwAuth.take(140)}")

                    val params = parseDigestParams(wwwAuth)
                    val realm = params["realm"] ?: imsDomain
                    val nonceB64 = params["nonce"] ?: run {
                        log("❌ WWW-Authenticate 缺少 nonce")
                        return false
                    }
                    val qop = params["qop"]
                    val opaque = params["opaque"]
                    val alg = params["algorithm"] ?: "AKAv1-MD5"
                    log("    解析参数: realm=$realm, alg=$alg, qop=${qop ?: "(none)"}")

                    val nonceBytes = Base64.decode(nonceB64, Base64.DEFAULT)
                    if (nonceBytes.size < 32) {
                        log("❌ 401 nonce 解码后不足 32 字节 (${nonceBytes.size}B)")
                        return false
                    }
                    val rand = nonceBytes.copyOfRange(0, 16)
                    val autn = nonceBytes.copyOfRange(16, 32)
                    log("    调用 OMAPI (${if (profile.hasIsim) "ISIM/USIM" else "USIM"}) 执行硬件 IMS-AKA...")

                    val usim = usimClient ?: run {
                        log("❌ 未提供 OMAPI USIM 客户端，无法执行 IMS-AKA")
                        return false
                    }
                    when (val aka = usim.authenticateImsAka(rand, autn, log)) {
                        is AkaAuthResult.SyncFailure -> {
                            val autsB64 = Base64.encodeToString(aka.auts, Base64.NO_WRAP)
                            log("↻ 发送带 auts 的 REGISTER 重新同步 SQN...")
                            authHeader = buildString {
                                append("Digest username=\"$impi\", realm=\"$realm\", nonce=\"$nonceB64\", ")
                                append("uri=\"sip:$imsDomain\", response=\"\", algorithm=$alg, auts=\"$autsB64\"")
                                if (!opaque.isNullOrBlank()) append(", opaque=\"$opaque\"")
                            }
                            continue
                        }

                        is AkaAuthResult.Error -> {
                            log("❌ OMAPI IMS-AKA 鉴权失败: ${aka.message}")
                            return false
                        }

                        is AkaAuthResult.Success -> {
                            val secServerHeaders = resp.allHeaders("Security-Server")
                            if (secServerHeaders.isNotEmpty() && useSecAgree) {
                                val combinedSecServer = secServerHeaders.joinToString(", ")
                                log("    收到 Security-Server: $combinedSecServer")
                                val sa = parseSecurityServerAndCreateSa(combinedSecServer, aka.ik, aka.ck)
                                if (sa != null) {
                                    tunnel.innerSipSa = sa
                                    targetPort = sa.serverPortS
                                    useInnerIpsec = true
                                    securityVerifyHeader = combinedSecServer
                                    log("    ✅ 已安装内层 SIP IPsec SA (alg=${sa.alg}, ealg=${sa.ealg}, server port-s=${sa.serverPortS}, spi-s=${sa.serverSpiS})")

                                    // 若当前是 TCP 模式，切换到内层 IPsec 保护的 TCP 连接 (clientPortC -> serverPortS)
                                    if (useTcp) {
                                        closeActiveTcp()
                                        log("    -> 建立内层 IPsec 保护的 TCP 连接 ($clientPortC -> $pcscfHost:${sa.serverPortS})...")
                                        val timeout = remainingBudget(deadlineMs, 4000)
                                        if (timeout == 0L) return false
                                        val protConn = tunnel.openTcp(clientPortC, sa.serverPortS, useInnerIpsec = true, timeoutMs = timeout)
                                        if (protConn != null && protConn.connected) {
                                            activeTcpConn = protConn
                                            log("    ✅ 内层 IPsec 保护的 TCP 连接建立成功!")
                                        } else {
                                            log("    ⚠️ 内层 IPsec TCP 建链未响应，自动切为内层 IPsec UDP ($clientPortC -> ${sa.serverPortS})")
                                            useTcp = false
                                        }
                                    }
                                } else {
                                    log("    ⚠️ 未能匹配 Security-Server 算法，继续明文传输")
                                }
                            } else {
                                log("    ℹ️ P-CSCF 未返回 Security-Server，继续当前外层 ePDG 隧道通道")
                            }

                            val cnonce = UUID.randomUUID().toString().replace("-", "").take(16)
                            val digestResp = computeAkav1Md5Response(
                                username = impi,
                                realm = realm,
                                resBytes = aka.res,
                                uri = "sip:$imsDomain",
                                nonce = nonceB64,
                                qop = qop,
                                cnonce = cnonce
                            )

                            authHeader = buildString {
                                append("Digest username=\"$impi\", realm=\"$realm\", nonce=\"$nonceB64\", ")
                                append("uri=\"sip:$imsDomain\", response=\"$digestResp\", algorithm=$alg")
                                if (!qop.isNullOrBlank() && qop.contains("auth")) {
                                    append(", qop=auth, nc=$REGISTER_DIGEST_NC, cnonce=\"$cnonce\"")
                                }
                                if (!opaque.isNullOrBlank()) {
                                    append(", opaque=\"$opaque\"")
                                }
                            }
                            lastAuthHeader = authHeader
                            continue
                        }
                    }
                }

                423 -> {
                    val minExp = resp.header("Min-Expires")?.trim()?.toIntOrNull()
                    if (minExp != null && minExp > regExpiresSec) {
                        log("↻ P-CSCF 要求 Min-Expires=$minExp，自动调整后重试...")
                        regExpiresSec = minExp
                        continue
                    }
                    return false
                }

                else -> {
                    logRegisterError(resp)
                    return false
                }
            }
        }
        return false
    }

    private fun logRegisterError(resp: SipMessage) {
        log("❌ REGISTER 返回错误状态: ${resp.startLine}")
        log("    --- 完整响应头 ---")
        for (name in resp.headers.keys) {
            for (value in resp.headers.getValue(name)) {
                log("    $name: ${maskImsiInText(value)}")
            }
        }
        if (resp.body.isNotEmpty()) {
            val bodyText = String(resp.body, Charsets.UTF_8).trim()
            log("    --- 响应正文 (${resp.body.size}B) ---")
            log("    ${maskImsiInText(bodyText)}")
        }
    }

    internal fun generateLocallyAdministeredUnicastMac(random: SecureRandom = IkeCrypto.random): String {
        val bytes = ByteArray(6)
        random.nextBytes(bytes)
        bytes[0] = ((bytes[0].toInt() and 0xFE) or 0x02).toByte()
        return HexUtils.bytesToHex(bytes).lowercase()
    }

    internal fun buildPaniHeaderValue(): String {
        val base = "IEEE-802.11;i-wlan-node-id=$wlanNodeId"
        return if (includePaniCountry && !paniCountryIso.isNullOrBlank()) {
            "$base;country=$paniCountryIso"
        } else {
            base
        }
    }
    data class SendSmsResult(
        val accepted: Boolean,
        val lastRpMr: Int = -1,
        val error: String = ""
    )

    fun sendSms(destNumber: String, text: String, smscOverride: String = ""): SendSmsResult {
        if (!isRegistered) {
            val err = "尚未完成 IMS 注册，无法发送短信"
            log("❌ $err")
            return SendSmsResult(false, error = err)
        }
        val smsc = smscOverride.trim().ifEmpty { learnedSmsc ?: "" }
        if (smsc.isBlank()) {
            val err = "缺少短信中心号码 (SMSC)，请先在配置页填写 SMSC，或先收一条短信自动学习"
            log("❌ $err")
            return SendSmsResult(false, error = err)
        }
        val cleanDest = destNumber.trim()
        if (cleanDest.isBlank() || text.isEmpty()) {
            val err = "目标号码或短信内容不能为空"
            log("❌ $err")
            return SendSmsResult(false, error = err)
        }

        val concatRef = concatRefCounter.getAndIncrement() and 0xFF
        val parts = Sms3gppCodec.encodeMoSmsParts(
            nextRpMr = { rpMrCounter.getAndIncrement() and 0xFF },
            nextTpMr = { tpMrCounter.getAndIncrement() and 0xFF },
            concatRef = concatRef,
            smscNumber = smsc,
            destNumber = cleanDest,
            text = text
        )

        val reqUri = "sip:${smsc.trim()}@$imsDomain;user=phone"
        val myUri = associatedSipUri ?: impu
        var lastRpMr = -1

        for (idx in parts.indices) {
            val rpMr = parts[idx].first
            val rpData = parts[idx].second
            lastRpMr = rpMr
            val cseq = cseqCounter.incrementAndGet()
            val msgBytes = buildSipMessageRequest(
                requestUri = reqUri,
                fromUri = myUri,
                toUri = reqUri,
                cseq = cseq,
                body = rpData
            )
            val partTag = if (parts.size > 1) " [${idx + 1}/${parts.size}]" else ""
            log("\n>>> [发短信$partTag] 目标=$cleanDest, SMSC=$smsc, RP-MR=$rpMr, body=${rpData.size}B")
            val resp = sendSipAndWait(cseq, msgBytes)
            if (resp == null) {
                val err = "发送短信$partTag 超时未收到 SIP 响应"
                log("❌ $err")
                return SendSmsResult(false, lastRpMr = lastRpMr, error = err)
            }
            log("<<< [发短信响应$partTag] ${resp.startLine}")
            if (resp.statusCode !in 200..299) {
                val err = "短信提交被拒: ${resp.startLine} (Reason=${resp.header("Reason")})"
                log("❌ $err")
                return SendSmsResult(false, lastRpMr = lastRpMr, error = err)
            }
            log("✅ 运营商已接收短信提交$partTag (${resp.statusCode})，等待 RP-ACK...")
        }
        return SendSmsResult(true, lastRpMr = lastRpMr)
    }

    private fun monotonicMs() = clockMs()

    private fun remainingBudget(deadlineMs: Long, limitMs: Long): Long =
        if (deadlineMs == Long.MAX_VALUE) limitMs else (deadlineMs - monotonicMs()).coerceIn(0L, limitMs)

    private fun updateLease(resp: SipMessage) {
        val contactExp = resp.header("Contact")?.let { c ->
            Regex("expires=(\\d+)", RegexOption.IGNORE_CASE).find(c)?.groupValues?.get(1)?.toIntOrNull()
        }
        val hdrExp = resp.header("Expires")?.trim()?.toIntOrNull()
        regExpiresSec = contactExp ?: hdrExp ?: regExpiresSec
        lastRegSuccessAtMs = monotonicMs()
    }

    private fun onRegisterSuccess(resp: SipMessage) {
        if (closed.get()) return
        updateLease(resp)
        regLostNotified.set(false)
        isRegistered = true
        val assocAll = resp.allHeaders("P-Associated-URI")
            .flatMap { it.split(",") }
            .map { it.trim().removePrefix("<").removeSuffix(">") }
            .filter { it.isNotBlank() }

        associatedSipUri = assocAll.firstOrNull { it.startsWith("sip:", ignoreCase = true) } ?: impu
        associatedTelUri = assocAll.firstOrNull { it.startsWith("tel:", ignoreCase = true) }

        serviceRoutes = resp.allHeaders("Service-Route")
            .flatMap { it.split(",") }
            .map { it.trim() }
            .filter { it.isNotBlank() }

        log("\n🎉🎉🎉 IMS SIP REGISTER 注册成功 (200 OK)！！")
        log("========================================")
        log("【IMS 已在线：支持收发短信与语音通话】")
        log("========================================")
        log("传输协议         : ${if (useTcp) "SIP/TCP" else "SIP/UDP"} (内层IPsec=${if (useInnerIpsec) "已启用" else "未启用"})")
        log("本机关联 SIP URI : ${associatedSipUri ?: "(无)"}")
        log("本机关联 TEL URI : ${associatedTelUri ?: "(无)"}")
        log("Service-Route    : ${serviceRoutes.ifEmpty { listOf("(无)") }.joinToString()}")
        log("注册有效期       : ${regExpiresSec}s")
        log("已知 SMSC        : ${learnedSmsc ?: "(暂未知，收到首条短信自动学习或手动填写)"}")
        log("📡 正在后台持续监听运营商下发的来信 (SIP MESSAGE)...")

        startPeriodicReRegister()
        startTcpKeepalive()
    }

    private fun startTcpKeepalive() {
        tcpKeepaliveThread?.interrupt()
        if (!useTcp) return
        tcpKeepaliveThread = Thread({
            while (!closed.get() && isRegistered && useTcp) {
                try {
                    Thread.sleep(45_000L)
                    if (closed.get() || !isRegistered || !useTcp) break
                    val conn = activeTcpConn
                    if (conn != null && conn.connected) {
                        // RFC 5626 TCP SIP CRLF keepalive
                        conn.sendData("\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    } else {
                        log("🔄 [TCP 保活] 检测到空闲 TCP 已断开，自动重连...")
                        activeTcpConn = tunnel.openTcp(clientPortC, targetPort, useInnerIpsec, timeoutMs = 4000)
                    }
                } catch (_: InterruptedException) {
                    break
                } catch (_: Throwable) {
                }
            }
        }, "ImsSip-TcpKA").apply { isDaemon = true; start() }
    }

    private fun startPeriodicReRegister() {
        reRegThread?.takeUnless { it === Thread.currentThread() }?.interrupt()
        val thread = Thread({
            val backoffSec = listOf(5L, 15L, 30L)
            var failures = 0
            var deadline = lastRegSuccessAtMs + regExpiresSec * 1000L
            while (!closed.get() && isRegistered && reRegThread === Thread.currentThread()) {
                try {
                    val now = monotonicMs()
                    val delay = if (failures == 0) {
                        val intervalSec = if (regExpiresSec <= 60) regExpiresSec / 2L else maxOf(60L, regExpiresSec / 2L)
                        lastRegSuccessAtMs + maxOf(500L, intervalSec * 1000L) - now
                    } else backoffSec[failures - 1] * 1000L
                    Thread.sleep(minOf(delay, deadline - now).coerceAtLeast(0L))
                    if (closed.get() || !isRegistered || reRegThread !== Thread.currentThread()) return@Thread
                    if (monotonicMs() >= deadline) break
                    val auth = lastAuthHeader
                    if (auth == null) {
                        if (runRegisterLoop(deadline)) return@Thread
                    } else {
                        val cseq = cseqCounter.incrementAndGet()
                        val req = buildRegisterRequest(cseq, auth, regExpiresSec)
                        log("🔄 [IMS 保活] 发送定期重注册 REGISTER (CSeq=$cseq)...")
                        val resp = sendSipAndWait(cseq, req, deadline)
                        when (resp?.statusCode) {
                            200 -> {
                                updateLease(resp)
                                deadline = lastRegSuccessAtMs + regExpiresSec * 1000L
                                failures = 0
                                log("✅ [IMS 保活] 重注册成功 (200 OK)")
                                continue
                            }
                            401 -> {
                                log("↻ [IMS 保活] 收到 401，重新完整鉴权...")
                                if (runRegisterLoop(deadline)) return@Thread
                            }
                            else -> log("⚠️ [IMS 保活] 重注册响应: ${resp?.startLine ?: "超时"}")
                        }
                    }
                } catch (_: InterruptedException) {
                    return@Thread
                } catch (e: Throwable) {
                    log("⚠️ [IMS 保活] 异常: ${e.message}")
                }
                if (++failures > backoffSec.size || monotonicMs() >= deadline) break
                log("⚠️ [IMS 保活] 第 $failures 次续租失败，${backoffSec[failures - 1]} 秒后重试（不超过剩余租约）")
            }
            if (closed.get() || !isRegistered || reRegThread !== Thread.currentThread()) return@Thread
            if (regLostNotified.compareAndSet(false, true)) {
                isRegistered = false
                val cause = if (monotonicMs() >= deadline) "租约到期" else "已达重试上限"
                val reason = "IMS 重注册连续失败 $failures 次，$cause，注册已失效"
                log("❌ $reason")
                if (!closed.get()) onRegistrationLost?.invoke(reason)
            }
        }, "ImsSip-ReReg").apply { isDaemon = true }
        reRegThread = thread
        thread.start()
    }

    /**
     * TCP SIP 流按 \r\n\r\n + Content-Length 精确拆帧
     */
    internal fun handleTcpChunk(conn: EspTunnel.TcpConn, chunk: ByteArray) {
        if (closed.get()) return
        val maxBytes = 256 * 1024
        val buf = tcpRxBuffers.getOrPut(conn) { ByteArrayOutputStream() }
        fun closeOversized() {
            log("⚠️ SIP TCP 接收缓存或报文超过 256KB，关闭连接")
            buf.reset()
            tcpRxBuffers.remove(conn)
            conn.close()
        }
        val completeMessages = mutableListOf<ByteArray>()
        synchronized(buf) {
            if (chunk.size > maxBytes - buf.size()) return closeOversized()
            buf.write(chunk)
            while (true) {
                var bytes = buf.toByteArray()
                // 跳过前导 CRLF 保活空行
                var skip = 0
                while (skip + 1 < bytes.size && bytes[skip] == 13.toByte() && bytes[skip + 1] == 10.toByte()) {
                    skip += 2
                }
                if (skip > 0) {
                    bytes = bytes.copyOfRange(skip, bytes.size)
                    buf.reset()
                    buf.write(bytes)
                }
                if (bytes.isEmpty()) break

                val sep = findHeaderEnd(bytes)
                if (sep < 0) break

                val hdrText = String(bytes, 0, sep, Charsets.UTF_8)
                val lengthText = Regex("""(?im)^(?:Content-Length|l)\s*:\s*(\d+)""").find(hdrText)?.groupValues?.get(1)
                val cl = if (lengthText == null) 0L else lengthText.toLongOrNull() ?: return closeOversized()
                if (cl > maxBytes) return closeOversized()
                val frameSize = sep.toLong() + 4L + cl
                if (frameSize > maxBytes) return closeOversized()
                val totalLen = frameSize.toInt()
                if (bytes.size < totalLen) break

                completeMessages.add(bytes.copyOfRange(0, totalLen))
                val rem = bytes.copyOfRange(totalLen, bytes.size)
                buf.reset()
                if (rem.isNotEmpty()) buf.write(rem)
            }
        }
        for (m in completeMessages) {
            handleSipPacket(m, fromTcpConn = conn, udpSrcPort = conn.remotePort, udpDstPort = conn.localPort, viaInnerIpsec = conn.useInnerIpsec)
        }
    }

    // =========================================================================
    // IMS VoWiFi 语音通话 (INVITE / 183 / PRACK / 180 / 200 / ACK / BYE / CANCEL)
    // =========================================================================

    fun placeCall(destNumber: String, rtpEngineFactory: (localRtpPort: Int) -> RtpAudioEngine?): Boolean {
        if (!isRegistered) {
            log("❌ IMS 尚未上线，无法拨打电话")
            return false
        }
        val cleanDest = destNumber.trim().replace(" ", "").replace("-", "")
        if (cleanDest.isEmpty()) return false

        synchronized(callLock) {
            if (closed.get()) return false
            if (activeDialog != null) {
                log("⚠️ 当前已有通话在进行中")
                return false
            }
            val localRtpPort = 40000 + (IkeCrypto.random.nextInt(4000) * 2)
            val callId = "call-${UUID.randomUUID().toString().replace("-", "").take(14)}@${tunnel.localIpText}"
            val localTag = UUID.randomUUID().toString().replace("-", "").take(10)
            val branch = "z9hG4bK${UUID.randomUUID().toString().replace("-", "").take(12)}"
            val invCseq = cseqCounter.incrementAndGet()
            val myUri = associatedSipUri ?: impu
            val targetUri = if (cleanDest.startsWith("+")) {
                "sip:$cleanDest@$imsDomain;user=phone"
            } else {
                // 3GPP TS 24.229 / RFC 3966: 非 + 国际格式本地号码/短号需携带 phone-context
                "sip:$cleanDest;phone-context=$imsDomain@$imsDomain;user=phone"
            }
            val transportParam = if (useTcp) ";transport=tcp" else ""
            val initialRoutes = mutableListOf("<sip:$pcscfHost:$targetPort$transportParam;lr>").apply {
                addAll(serviceRoutes)
            }

            val engine = rtpEngineFactory(localRtpPort)
            val dlg = CallDialog(
                callId = callId,
                peerDisplay = cleanDest,
                isOutgoing = true,
                localTag = localTag,
                localUri = myUri,
                remoteUri = targetUri,
                remoteTarget = targetUri,
                routeSet = initialRoutes,
                inviteCseq = invCseq,
                inviteBranch = branch,
                localRtpPort = localRtpPort,
                state = CallState.OUTGOING_DIALING,
                rtpEngine = engine
            )
            val offerSdp = SdpCodec.buildOffer(tunnel.localIpText, localRtpPort, tunnel.isIpv6)
            val inviteBytes = buildInviteRequest(dlg, offerSdp)
            if (closed.get()) {
                try { engine?.close() } catch (_: Throwable) {}
                return false
            }
            activeDialog = dlg
            log("\n📞 [呼出] 发送 INVITE -> $cleanDest (Call-ID=$callId, localRTP=$localRtpPort)")
            sendSipOneWay(inviteBytes)
            callListener?.onCallStateChanged(dlg.toInfo())
            return true
        }
    }

    fun answerIncomingCall(expectedCallId: String? = null, rtpEngineFactory: (localRtpPort: Int) -> RtpAudioEngine?): Boolean {
        synchronized(callLock) {
            val dlg = activeDialog ?: return false
            if (closed.get() || (expectedCallId != null && dlg.callId != expectedCallId)) return false
            if (dlg.isOutgoing || dlg.state != CallState.INCOMING_RINGING) return false
            val invMsg = dlg.incomingInviteMsg ?: return false
            val remoteOffer = dlg.parsedRemoteOffer

            val engine = rtpEngineFactory(dlg.localRtpPort)
            dlg.rtpEngine = engine

            val answerSdp = if (remoteOffer?.chosenCodec != null) {
                val chosen = remoteOffer.chosenCodec
                dlg.codecName = chosen.type.displayName
                try {
                    val mediaIp = SdpCodec.resolveMediaAddress(remoteOffer.remoteIp)
                    engine?.startOrUpdate(mediaIp, remoteOffer.remotePort, chosen)
                } catch (e: Throwable) {
                    log("⚠️ 启动来电 RTP 引擎失败: ${e.message}")
                }
                SdpCodec.buildAnswer(tunnel.localIpText, dlg.localRtpPort, tunnel.isIpv6, remoteOffer)
            } else {
                SdpCodec.buildOffer(tunnel.localIpText, dlg.localRtpPort, tunnel.isIpv6)
            }

            dlg.lastAnswerSdp = answerSdp
            dlg.state = CallState.ACTIVE
            dlg.startedAtMs = System.currentTimeMillis()

            log("📞 [接听] 回复来电 200 OK (localRTP=${dlg.localRtpPort}, codec=${dlg.codecName})")
            val ok = buildInviteResponseBytes(invMsg, 200, "OK", dlg.localTag, answerSdp, emptyList())
            dlg.lastInviteResponse = ok
            val deadline = monotonicMs() + incomingAckTimeoutMs
            sendDialogResponse(dlg, ok)
            scheduleOkRetransmit(dlg, ok, sipTimerT1Ms, deadline)
            callListener?.onCallStateChanged(dlg.toInfo())
            return true
        }
    }

    private fun sendDialogResponse(dlg: CallDialog, bytes: ByteArray) {
        sendRawSipResponse(bytes, dlg.incomingTcpConn, dlg.incomingUdpSrcPort, dlg.incomingUdpDstPort, dlg.incomingViaInnerIpsec)
    }

    private fun scheduleOkRetransmit(dlg: CallDialog, ok: ByteArray, delayMs: Long, deadline: Long) {
        if (closed.get() || dlg.incomingAckReceived || activeDialog !== dlg) return
        val nextDelay = minOf(delayMs, (deadline - monotonicMs()).coerceAtLeast(0L))
        dlg.okRetransmitFuture = scheduler.schedule({
            synchronized(callLock) {
                if (closed.get() || dlg.incomingAckReceived || activeDialog !== dlg ||
                    dlg.state != CallState.ACTIVE) return@synchronized
                if (monotonicMs() >= deadline) {
                    log("❌ 来电 200 OK 等待 ACK 超时 (${incomingAckTimeoutMs / 1000}s)，自动终止通话并释放麦克风")
                    endCallLocked(dlg, "对方未确认接听 (ACK超时)")
                    return@synchronized
                }
                try {
                    sendDialogResponse(dlg, ok)
                } catch (e: Exception) {
                    log("⚠️ 重传来电 200 OK 失败: ${e.message}")
                }
                scheduleOkRetransmit(dlg, ok, minOf(delayMs * 2, sipTimerT2Ms), deadline)
            }
        }, nextDelay, TimeUnit.MILLISECONDS)
    }

    private fun stopOkRetransmit(dlg: CallDialog) {
        dlg.okRetransmitFuture?.cancel(false)
        dlg.okRetransmitFuture = null
    }

    fun rejectIncomingCall(expectedCallId: String): Boolean = synchronized(callLock) {
        val dlg = activeDialog ?: return false
        if (dlg.callId != expectedCallId || dlg.isOutgoing || dlg.state != CallState.INCOMING_RINGING) return false
        hangupOrRejectCall(expectedCallId)
    }

    fun hangupOrRejectCall(expectedCallId: String? = null): Boolean = synchronized(callLock) {
        val dlg = activeDialog ?: return false
        if (expectedCallId != null && dlg.callId != expectedCallId) return false
        endCallLocked(dlg, "已挂断")
        true
    }

    private fun endCallLocked(dlg: CallDialog, reason: String, sendSync: Boolean = false) {
        activeDialog = null
        stopOkRetransmit(dlg)
        fun sendCleanup(bytes: ByteArray) {
            if (sendSync) sendSipOneWayDirect(bytes) else sendSipOneWay(bytes)
        }
        try {
            when {
                !dlg.isOutgoing && dlg.state == CallState.INCOMING_RINGING -> {
                    dlg.incomingInviteMsg?.let { inv ->
                        log("📞 [拒接] 回复来电 603 Decline")
                        sendInviteResponse(
                            req = inv,
                            code = 603,
                            reason = "Decline",
                            localTag = dlg.localTag,
                            sdpBody = null,
                            fromTcpConn = dlg.incomingTcpConn,
                            udpPeerSrcPort = dlg.incomingUdpSrcPort,
                            udpMyDstPort = dlg.incomingUdpDstPort,
                            viaInnerIpsec = dlg.incomingViaInnerIpsec
                        )
                    }
                }
                dlg.isOutgoing && (dlg.state == CallState.OUTGOING_DIALING || dlg.state == CallState.OUTGOING_RINGING) -> {
                    dlg.cancelling = true
                    if (!closed.get() && !sendSync) {
                        cancellingDialogs[dlg.callId] = dlg
                        scheduler.schedule({ cancellingDialogs.remove(dlg.callId, dlg) }, 15, TimeUnit.SECONDS)
                    }
                    if (dlg.provisionalReceived) {
                        if (!dlg.cancelSent) {
                            dlg.cancelSent = true
                            log("📞 [取消呼出] 发送 CANCEL -> ${dlg.peerDisplay}")
                            sendCleanup(buildCancelRequest(dlg))
                        }
                    } else {
                        log("📞 [取消呼出] 尚未收到 1xx，等待 1xx 后再发 CANCEL 或对迟到 200 OK 补发 ACK+BYE")
                    }
                }
                else -> {
                    log("📞 [挂断] 发送 BYE -> ${dlg.peerDisplay}")
                    sendCleanup(buildInDialogRequest(dlg, "BYE", cseqCounter.incrementAndGet()))
                }
            }
        } catch (e: Throwable) {
            log("⚠️ 挂断信令发送异常: ${e.message}")
        } finally {
            try { dlg.rtpEngine?.close() } catch (_: Throwable) {}
            callListener?.onCallStateChanged(null)
            callListener?.onCallEnded(reason)
        }
    }

    fun sendDtmf(digit: Char) {
        activeDialog?.rtpEngine?.sendDtmf(digit)
    }

    fun setCallMuted(mute: Boolean) {
        activeDialog?.rtpEngine?.setMuted(mute)
    }

    fun isCallMuted(): Boolean = activeDialog?.rtpEngine?.isMuted() == true

    fun setCallSpeaker(on: Boolean) {
        activeDialog?.rtpEngine?.setSpeakerphone(on)
    }

    fun isCallSpeakerOn(): Boolean = activeDialog?.rtpEngine?.isSpeakerphoneOn() == true

    private fun updateRemoteDialog(dlg: CallDialog, msg: SipMessage) {
        // 更新对话的 remoteTag、Contact 与 Record-Route
        msg.header("To")?.let { toVal ->
            Regex(""";\s*tag=([^;\s]+)""", RegexOption.IGNORE_CASE).find(toVal)?.groupValues?.get(1)?.let {
                dlg.remoteTag = it
            }
        }
        msg.header("Contact")?.let { c ->
            val uri = extractUri(c)
            if (uri.startsWith("sip:", ignoreCase = true) || uri.startsWith("sips:", ignoreCase = true)) {
                dlg.remoteTarget = uri
            }
        }
        val rrs = msg.allHeaders("Record-Route").flatMap { it.split(",") }.map { it.trim() }.filter { it.isNotBlank() }
        if (rrs.isNotEmpty()) {
            // RFC 3261: UAC 的 Route 集合是 Record-Route 的逆序
            dlg.routeSet = rrs.reversed()
        }
    }

    private fun sendPendingCancel(dlg: CallDialog) {
        if (!dlg.cancelling || dlg.cancelSent) return
        dlg.cancelSent = true
        log("📞 [取消呼出] 发送 CANCEL -> ${dlg.peerDisplay}")
        sendSipOneWay(buildCancelRequest(dlg))
    }

    private fun handleCancellingCallResponse(dlg: CallDialog, msg: SipMessage) {
        if (msg.cseqMethod() != "INVITE" || msg.cseqNum() != dlg.inviteCseq) return
        updateRemoteDialog(dlg, msg)
        when {
            msg.statusCode in 100..199 -> {
                dlg.provisionalReceived = true
                sendPendingCancel(dlg)
            }
            msg.statusCode == 200 -> {
                log("📞 [取消呼出] 收到迟到的 200 OK，补发 ACK+BYE")
                sendSipOneWay(buildAckRequest(dlg, sameBranchAsInvite = false))
                sendSipOneWay(buildInDialogRequest(dlg, "BYE", cseqCounter.incrementAndGet()))
                cancellingDialogs.remove(dlg.callId, dlg)
            }
            msg.statusCode >= 300 -> {
                sendSipOneWay(buildAckRequest(dlg, sameBranchAsInvite = true))
                cancellingDialogs.remove(dlg.callId, dlg)
            }
        }
    }

    private fun handleCallResponse(msg: SipMessage) {
        val dlg = activeDialog ?: return
        val method = msg.cseqMethod()
        val code = msg.statusCode
        log("<<< [通话响应] ${msg.startLine} (CSeq=${msg.cseqNum()} $method)")

        if (method != "INVITE") {
            return // PRACK / BYE / CANCEL 的 200 OK 仅记录即可
        }

        if (!dlg.isOutgoing || msg.cseqNum() != dlg.inviteCseq) return
        if (code in 100..199 && dlg.state == CallState.ACTIVE) return
        if (code in 100..199) dlg.provisionalReceived = true
        updateRemoteDialog(dlg, msg)

        // 若响应包含 SDP，尝试解析并启动/更新 RTP 引擎（支持 183 Early Media 彩铃与 200 OK 接通）
        val sdpText = if (msg.body.isNotEmpty() && (msg.header("Content-Type") ?: "").contains("sdp", ignoreCase = true)) {
            String(msg.body, Charsets.UTF_8)
        } else null

        if (code == 100) return

        if (code in 180..189) {
            // 若要求 100rel (含 RSeq 头)，必须回复 PRACK 否则运营商 IMS 会中断呼叫！
            val rseq = msg.header("RSeq")?.trim()
            if (!rseq.isNullOrBlank()) {
                val prackCseq = cseqCounter.incrementAndGet()
                val rack = "$rseq ${dlg.inviteCseq} INVITE"
                log("    -> 收到 100rel (RSeq=$rseq)，发送 PRACK (CSeq=$prackCseq, RAck=$rack)")
                sendSipOneWay(buildInDialogRequest(dlg, "PRACK", prackCseq, extraHeaders = listOf("RAck: $rack")))
            }

            if (sdpText != null) {
                startRtpFromRemoteSdp(dlg, sdpText, isEarlyMedia = true)
            }

            if (code == 180 || (code == 183 && dlg.state == CallState.OUTGOING_DIALING)) {
                dlg.state = CallState.OUTGOING_RINGING
                callListener?.onCallStateChanged(dlg.toInfo())
            }
            return
        }

        if (code == 200) {
            log("✅ 对方已接听 (200 OK)！发送 ACK 并进入通话...")
            sendSipOneWay(buildAckRequest(dlg, sameBranchAsInvite = false))
            if (sdpText != null) {
                startRtpFromRemoteSdp(dlg, sdpText, isEarlyMedia = false)
            }
            dlg.state = CallState.ACTIVE
            if (dlg.startedAtMs == 0L) dlg.startedAtMs = System.currentTimeMillis()
            callListener?.onCallStateChanged(dlg.toInfo())
            return
        }

        if (code >= 300) {
            // 3xx-6xx 必须用与原始 INVITE 相同的 branch 发 ACK
            sendSipOneWay(buildAckRequest(dlg, sameBranchAsInvite = true))
            val reason = msg.startLine.removePrefix("SIP/2.0 ").trim()
            val allReasons = msg.allHeaders("Reason").joinToString(" | ").ifEmpty { "(无)" }
            val warning = msg.header("Warning")
            log("❌ 呼叫未接通: $reason (Reason=$allReasons${if (warning != null) ", Warning=$warning" else ""})")
            if (msg.body.isNotEmpty()) {
                log("    响应正文: ${maskImsiInText(String(msg.body, Charsets.UTF_8).trim())}")
            }
            if (activeDialog === dlg) activeDialog = null
            try { dlg.rtpEngine?.close() } catch (_: Throwable) {}
            callListener?.onCallStateChanged(null)
            callListener?.onCallEnded(reason)
        }
    }

    private fun startRtpFromRemoteSdp(dlg: CallDialog, sdpText: String, isEarlyMedia: Boolean) {
        val parsed = SdpCodec.parseRemoteSdp(sdpText)
        if (parsed?.chosenCodec == null) {
            log("⚠️ 无法从远端 SDP 解析出支持的语音编码:\n${sdpText.take(300)}")
            return
        }
        dlg.codecName = parsed.chosenCodec.type.displayName
        try {
            val ip = SdpCodec.resolveMediaAddress(parsed.remoteIp)
            dlg.rtpEngine?.startOrUpdate(ip, parsed.remotePort, parsed.chosenCodec) {
                if (isEarlyMedia && !dlg.earlyMediaStarted) {
                    dlg.earlyMediaStarted = true
                    log("🔊 收到运营商早期媒体 RTP (彩铃/语音提示)")
                    callListener?.onEarlyMediaStarted()
                }
            }
        } catch (e: Throwable) {
            log("⚠️ 启动 RTP 失败: ${e.message}")
        }
    }

    private fun handleIncomingInvite(
        msg: SipMessage,
        fromTcpConn: EspTunnel.TcpConn?,
        udpSrcPort: Int,
        udpDstPort: Int,
        viaInnerIpsec: Boolean
    ) {
        synchronized(callLock) {
            if (closed.get()) return
            val callId = msg.header("Call-ID") ?: UUID.randomUUID().toString()
            val current = activeDialog
            if (current != null) {
                if (!current.isOutgoing && current.callId == callId && current.inviteCseq == msg.cseqNum()) {
                    val cached = current.lastInviteResponse ?: return
                    val status = if (current.state == CallState.INCOMING_RINGING) "180 Ringing" else "200 OK"
                    log("📞 收到重复 INVITE，重发 $status")
                    sendRawSipResponse(cached, fromTcpConn, udpSrcPort, udpDstPort, viaInnerIpsec)
                    return
                }
                log("📞 收到新来电但当前正忙，回复 486 Busy Here")
                sendSipResponse(msg, 486, "Busy Here", fromTcpConn, udpSrcPort, udpDstPort, viaInnerIpsec)
                return
            }

            val fromHdr = msg.header("From") ?: ""
            val paiHdr = msg.header("P-Asserted-Identity")
            val callerDisplay = extractCallerDisplay(paiHdr ?: fromHdr)
            val remoteTag = Regex(""";\s*tag=([^;\s]+)""", RegexOption.IGNORE_CASE).find(fromHdr)?.groupValues?.get(1) ?: ""
            val remoteUri = extractUri(fromHdr)
            val remoteTarget = msg.header("Contact")?.let { extractUri(it) }?.ifBlank { remoteUri } ?: remoteUri
            val rrs = msg.allHeaders("Record-Route").flatMap { it.split(",") }.map { it.trim() }.filter { it.isNotBlank() }
            val transportParam = if (useTcp) ";transport=tcp" else ""
            val effectiveRoutes = rrs.ifEmpty { listOf("<sip:$pcscfHost:$targetPort$transportParam;lr>") }

            val localTag = UUID.randomUUID().toString().replace("-", "").take(10)
            val localRtpPort = 40000 + (IkeCrypto.random.nextInt(4000) * 2)
            val parsedOffer = if (msg.body.isNotEmpty()) {
                SdpCodec.parseRemoteSdp(String(msg.body, Charsets.UTF_8))
            } else null

            val dlg = CallDialog(
                callId = callId,
                peerDisplay = callerDisplay,
                isOutgoing = false,
                localTag = localTag,
                remoteTag = remoteTag,
                localUri = associatedSipUri ?: impu,
                remoteUri = remoteUri,
                remoteTarget = remoteTarget,
                routeSet = effectiveRoutes,
                inviteCseq = msg.cseqNum(),
                inviteBranch = "",
                localRtpPort = localRtpPort,
                state = CallState.INCOMING_RINGING,
                codecName = parsedOffer?.chosenCodec?.type?.displayName ?: "",
                incomingInviteMsg = msg,
                incomingTcpConn = fromTcpConn,
                incomingUdpSrcPort = udpSrcPort,
                incomingUdpDstPort = udpDstPort,
                incomingViaInnerIpsec = viaInnerIpsec,
                parsedRemoteOffer = parsedOffer
            )
            activeDialog = dlg

            log("📞 【收到来电】主叫: $callerDisplay | 编码: ${dlg.codecName.ifEmpty { "待协商" }}")
            // 立即回 100 Trying + 180 Ringing
            sendSipResponse(msg, 100, "Trying", fromTcpConn, udpSrcPort, udpDstPort, viaInnerIpsec)
            val reqHdr = msg.header("Require") ?: ""
            val extra180 = if (reqHdr.contains("100rel", ignoreCase = true)) {
                listOf("Require: 100rel", "RSeq: 1")
            } else emptyList()
            val ringing = buildInviteResponseBytes(msg, 180, "Ringing", localTag, null, extra180)
            dlg.lastInviteResponse = ringing
            sendDialogResponse(dlg, ringing)
            callListener?.onCallStateChanged(dlg.toInfo())
        }
    }

    private fun handleIncomingCallControl(
        msg: SipMessage,
        fromTcpConn: EspTunnel.TcpConn?,
        udpSrcPort: Int,
        udpDstPort: Int,
        viaInnerIpsec: Boolean
    ): Unit = synchronized(callLock) {
        val method = msg.method.uppercase()
        val callId = msg.header("Call-ID")
        val dlg = activeDialog?.takeIf { it.callId == callId }

        when (method) {
            "ACK" -> {
                if (dlg == null || dlg.isOutgoing || dlg.state != CallState.ACTIVE || msg.cseqNum() != dlg.inviteCseq) return@synchronized
                dlg.incomingAckReceived = true
                stopOkRetransmit(dlg)
                log("    ✅ 收到对方 ACK，通话建立完成")
            }
            "PRACK" -> {
                sendSipResponse(msg, 200, "OK", fromTcpConn, udpSrcPort, udpDstPort, viaInnerIpsec)
                log("    -> 已回复 200 OK (PRACK)")
            }
            "UPDATE" -> {
                val answerSdp = dlg?.lastAnswerSdp
                if (msg.body.isNotEmpty() && answerSdp != null) {
                    sendInviteResponse(msg, 200, "OK", dlg.localTag, answerSdp, fromTcpConn, udpSrcPort, udpDstPort, viaInnerIpsec)
                } else {
                    sendSipResponse(msg, 200, "OK", fromTcpConn, udpSrcPort, udpDstPort, viaInnerIpsec)
                }
                log("    -> 已回复 200 OK (UPDATE)")
            }
            "CANCEL" -> {
                sendSipResponse(msg, 200, "OK", fromTcpConn, udpSrcPort, udpDstPort, viaInnerIpsec)
                if (dlg != null && !dlg.isOutgoing && dlg.inviteCseq == msg.cseqNum()) {
                    if (dlg.state != CallState.INCOMING_RINGING) return@synchronized
                    stopOkRetransmit(dlg)
                    dlg.incomingInviteMsg?.let { inv ->
                        sendInviteResponse(inv, 487, "Request Terminated", dlg.localTag, null, fromTcpConn, udpSrcPort, udpDstPort, viaInnerIpsec)
                    }
                    activeDialog = null
                    try { dlg.rtpEngine?.close() } catch (_: Throwable) {}
                    log("📞 对方已取消来电 (CANCEL)")
                    callListener?.onCallStateChanged(null)
                    callListener?.onCallEnded("对方已取消")
                }
            }
            "BYE" -> {
                sendSipResponse(msg, 200, "OK", fromTcpConn, udpSrcPort, udpDstPort, viaInnerIpsec)
                if (dlg != null) {
                    stopOkRetransmit(dlg)
                    activeDialog = null
                    try { dlg.rtpEngine?.close() } catch (_: Throwable) {}
                    log("📞 对方已挂断通话 (BYE)")
                    callListener?.onCallStateChanged(null)
                    callListener?.onCallEnded("对方已挂断")
                }
            }
        }
    }

    private fun buildInviteRequest(dlg: CallDialog, sdp: String): ByteArray {
        val protoUpper = if (useTcp) "TCP" else "UDP"
        val transportParam = if (useTcp) ";transport=tcp" else ""
        val contactPort = if (useSecAgree) clientPortS else clientPortC
        val sdpBytes = sdp.toByteArray(Charsets.UTF_8)

        val sb = StringBuilder()
        sb.append("INVITE ${dlg.remoteTarget} SIP/2.0\r\n")
        sb.append("Via: SIP/2.0/$protoUpper $localHost:$clientPortC;branch=${dlg.inviteBranch};rport\r\n")
        sb.append("Max-Forwards: 70\r\n")
        for (r in dlg.routeSet) sb.append("Route: $r\r\n")
        sb.append("From: <${dlg.localUri}>;tag=${dlg.localTag}\r\n")
        sb.append("To: <${dlg.remoteUri}>\r\n")
        sb.append("Call-ID: ${dlg.callId}\r\n")
        sb.append("CSeq: ${dlg.inviteCseq} INVITE\r\n")
        sb.append("Contact: <sip:$sipUser@$localHost:$contactPort$transportParam>;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\";+sip.instance=\"<urn:uuid:$sipInstanceUuid>\"\r\n")
        sb.append("P-Preferred-Identity: <${dlg.localUri}>\r\n")
        sb.append("P-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.mmtel\r\n")
        sb.append("Accept-Contact: *;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"\r\n")
        sb.append("Allow: INVITE, ACK, CANCEL, BYE, UPDATE, PRACK, MESSAGE, NOTIFY, OPTIONS\r\n")
        sb.append("Supported: 100rel, timer${if (useSecAgree) ", sec-agree" else ""}\r\n")
        if (useSecAgree && !securityVerifyHeader.isNullOrBlank()) {
            sb.append("Require: sec-agree\r\n")
            sb.append("Proxy-Require: sec-agree\r\n")
            sb.append("Security-Verify: $securityVerifyHeader\r\n")
        }
        sb.append("P-Access-Network-Info: ${buildPaniHeaderValue()}\r\n")
        sb.append("User-Agent: IM-client/OMA1.0 OpenVoWiFi/1.0\r\n")
        sb.append("Content-Type: application/sdp\r\n")
        sb.append("Content-Length: ${sdpBytes.size}\r\n\r\n")

        val hdr = sb.toString().toByteArray(Charsets.UTF_8)
        return ByteArray(hdr.size + sdpBytes.size).also {
            System.arraycopy(hdr, 0, it, 0, hdr.size)
            System.arraycopy(sdpBytes, 0, it, hdr.size, sdpBytes.size)
        }
    }

    private fun buildAckRequest(dlg: CallDialog, sameBranchAsInvite: Boolean): ByteArray {
        val protoUpper = if (useTcp) "TCP" else "UDP"
        val branch = if (sameBranchAsInvite) dlg.inviteBranch else "z9hG4bK${UUID.randomUUID().toString().replace("-", "").take(12)}"
        val sb = StringBuilder()
        val target = if (sameBranchAsInvite) dlg.remoteUri else dlg.remoteTarget
        val routes = if (sameBranchAsInvite) dlg.inviteRoutes else dlg.routeSet
        sb.append("ACK $target SIP/2.0\r\n")
        sb.append("Via: SIP/2.0/$protoUpper $localHost:$clientPortC;branch=$branch;rport\r\n")
        sb.append("Max-Forwards: 70\r\n")
        for (route in routes) sb.append("Route: $route\r\n")
        sb.append("From: <${dlg.localUri}>;tag=${dlg.localTag}\r\n")
        sb.append("To: <${dlg.remoteUri}>${if (dlg.remoteTag.isNotEmpty()) ";tag=${dlg.remoteTag}" else ""}\r\n")
        sb.append("Call-ID: ${dlg.callId}\r\n")
        sb.append("CSeq: ${dlg.inviteCseq} ACK\r\n")
        if (useSecAgree && !securityVerifyHeader.isNullOrBlank()) {
            sb.append("Security-Verify: $securityVerifyHeader\r\n")
        }
        sb.append("Content-Length: 0\r\n\r\n")
        return sb.toString().toByteArray(Charsets.UTF_8)
    }

    private fun buildCancelRequest(dlg: CallDialog): ByteArray {
        val protoUpper = if (useTcp) "TCP" else "UDP"
        val sb = StringBuilder()
        sb.append("CANCEL ${dlg.remoteUri} SIP/2.0\r\n")
        sb.append("Via: SIP/2.0/$protoUpper $localHost:$clientPortC;branch=${dlg.inviteBranch};rport\r\n")
        sb.append("Max-Forwards: 70\r\n")
        for (route in dlg.inviteRoutes) sb.append("Route: $route\r\n")
        sb.append("From: <${dlg.localUri}>;tag=${dlg.localTag}\r\n")
        sb.append("To: <${dlg.remoteUri}>\r\n")
        sb.append("Call-ID: ${dlg.callId}\r\n")
        sb.append("CSeq: ${dlg.inviteCseq} CANCEL\r\n")
        if (useSecAgree && !securityVerifyHeader.isNullOrBlank()) {
            sb.append("Security-Verify: $securityVerifyHeader\r\n")
        }
        sb.append("Content-Length: 0\r\n\r\n")
        return sb.toString().toByteArray(Charsets.UTF_8)
    }

    private fun buildInDialogRequest(
        dlg: CallDialog,
        method: String,
        cseq: Int,
        extraHeaders: List<String> = emptyList()
    ): ByteArray {
        val protoUpper = if (useTcp) "TCP" else "UDP"
        val branch = "z9hG4bK${UUID.randomUUID().toString().replace("-", "").take(12)}"
        val sb = StringBuilder()
        sb.append("$method ${dlg.remoteTarget} SIP/2.0\r\n")
        sb.append("Via: SIP/2.0/$protoUpper $localHost:$clientPortC;branch=$branch;rport\r\n")
        sb.append("Max-Forwards: 70\r\n")
        for (r in dlg.routeSet) sb.append("Route: $r\r\n")
        sb.append("From: <${dlg.localUri}>;tag=${dlg.localTag}\r\n")
        sb.append("To: <${dlg.remoteUri}>${if (dlg.remoteTag.isNotEmpty()) ";tag=${dlg.remoteTag}" else ""}\r\n")
        sb.append("Call-ID: ${dlg.callId}\r\n")
        sb.append("CSeq: $cseq $method\r\n")
        if (useSecAgree && !securityVerifyHeader.isNullOrBlank()) {
            sb.append("Require: sec-agree\r\n")
            sb.append("Proxy-Require: sec-agree\r\n")
            sb.append("Security-Verify: $securityVerifyHeader\r\n")
        }
        sb.append("P-Access-Network-Info: ${buildPaniHeaderValue()}\r\n")
        for (h in extraHeaders) sb.append("$h\r\n")
        sb.append("Content-Length: 0\r\n\r\n")
        return sb.toString().toByteArray(Charsets.UTF_8)
    }

    private fun sendInviteResponse(
        req: SipMessage,
        code: Int,
        reason: String,
        localTag: String,
        sdpBody: String?,
        fromTcpConn: EspTunnel.TcpConn?,
        udpPeerSrcPort: Int,
        udpMyDstPort: Int,
        viaInnerIpsec: Boolean
    ) {
        val bytes = buildInviteResponseBytes(req, code, reason, localTag, sdpBody, emptyList())
        sendRawSipResponse(bytes, fromTcpConn, udpPeerSrcPort, udpMyDstPort, viaInnerIpsec)
    }

    private fun buildInviteResponseBytes(
        req: SipMessage,
        code: Int,
        reason: String,
        localTag: String,
        sdpBody: String?,
        extraHeaders: List<String>
    ): ByteArray {
        val transportParam = if (useTcp) ";transport=tcp" else ""
        val contactPort = if (useSecAgree) clientPortS else clientPortC
        val bodyBytes = sdpBody?.toByteArray(Charsets.UTF_8) ?: ByteArray(0)

        val sb = StringBuilder()
        sb.append("SIP/2.0 $code $reason\r\n")
        for (v in req.allHeaders("Via")) sb.append("Via: $v\r\n")
        for (rr in req.allHeaders("Record-Route")) sb.append("Record-Route: $rr\r\n")
        req.header("From")?.let { sb.append("From: $it\r\n") }
        req.header("To")?.let { toVal ->
            val withTag = if (toVal.contains(";tag=", ignoreCase = true)) toVal else "$toVal;tag=$localTag"
            sb.append("To: $withTag\r\n")
        }
        req.header("Call-ID")?.let { sb.append("Call-ID: $it\r\n") }
        req.header("CSeq")?.let { sb.append("CSeq: $it\r\n") }
        sb.append("Contact: <sip:$sipUser@$localHost:$contactPort$transportParam>;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\";+sip.instance=\"<urn:uuid:$sipInstanceUuid>\"\r\n")
        sb.append("Allow: INVITE, ACK, CANCEL, BYE, UPDATE, PRACK, MESSAGE, NOTIFY, OPTIONS\r\n")
        for (h in extraHeaders) sb.append("$h\r\n")
        if (bodyBytes.isNotEmpty()) {
            sb.append("Content-Type: application/sdp\r\n")
        }
        sb.append("Content-Length: ${bodyBytes.size}\r\n\r\n")

        return sb.toString().toByteArray(Charsets.UTF_8) + bodyBytes
    }

    private fun sendRawSipResponse(
        bytes: ByteArray,
        fromTcpConn: EspTunnel.TcpConn?,
        udpPeerSrcPort: Int,
        udpMyDstPort: Int,
        viaInnerIpsec: Boolean
    ) {
        if (fromTcpConn != null && fromTcpConn.connected) {
            fromTcpConn.sendData(bytes)
        } else {
            val sendSrcPort = if (viaInnerIpsec) clientPortS else udpMyDstPort
            tunnel.sendUdp(sendSrcPort, udpPeerSrcPort, bytes, viaInnerIpsec)
        }
    }

    private fun sendSipOneWayDirect(sipBytes: ByteArray) {
        try {
            if (useTcp && activeTcpConn?.connected == true) {
                activeTcpConn?.sendData(sipBytes)
            } else if (!useTcp) {
                tunnel.sendUdp(clientPortC, targetPort, sipBytes, useInnerIpsec)
            }
        } catch (e: Exception) {
            log("⚠️ SIP 同步清理发送失败: ${e.message}")
        }
    }

    private fun sendSipOneWay(sipBytes: ByteArray) {
        if (closed.get()) return
        try {
            sipTxExecutor.execute {
                if (closed.get()) return@execute
                try {
                    if (useTcp) {
                        var conn = activeTcpConn
                        if (conn == null || !conn.connected) {
                            conn = tunnel.openTcp(clientPortC, targetPort, useInnerIpsec, timeoutMs = 4000)
                                ?: error("TCP 建连失败")
                            activeTcpConn = conn
                            if (closed.get()) {
                                conn.close()
                                return@execute
                            }
                        }
                        conn.sendData(sipBytes)
                    } else {
                        tunnel.sendUdp(clientPortC, targetPort, sipBytes, useInnerIpsec)
                    }
                } catch (e: Exception) {
                    log("⚠️ SIP 单向发送失败: ${e.message}")
                }
            }
        } catch (e: Exception) {
            log("⚠️ SIP 单向发送任务提交失败: ${e.message}")
        }
    }

    private fun extractCallerDisplay(hdr: String): String {
        val uri = extractUri(hdr)
        val cleaned = uri
            .removePrefix("sip:")
            .removePrefix("sips:")
            .removePrefix("tel:")
            .substringBefore("@")
            .substringBefore(";")
            .trim()
        return cleaned.ifEmpty { hdr.take(24) }
    }

    internal fun handleSipPacket(
        payload: ByteArray,
        fromTcpConn: EspTunnel.TcpConn?,
        udpSrcPort: Int,
        udpDstPort: Int,
        viaInnerIpsec: Boolean
    ) {
        val msg = parseSipMessage(payload) ?: return
        if (msg.isResponse) {
            // 优先匹配当前活跃通话对话的异步响应 (100/180/183/200/4xx-6xx)
            msg.header("Call-ID")?.let { callId ->
                synchronized(callLock) {
                    if (activeDialog?.callId == callId) {
                        handleCallResponse(msg)
                        return
                    }
                    cancellingDialogs[callId]?.let { dlg ->
                        handleCancellingCallResponse(dlg, msg)
                        return
                    }
                }
            }
            val cseq = msg.cseqNum()
            if (msg.statusCode in 100..199) {
                log("<<< 收到临时响应: ${msg.startLine} (CSeq=$cseq)")
                return
            }
            pendingResponses[cseq]?.let { waiter ->
                waiter.response = msg
                waiter.latch.countDown()
            }
            return
        }

        val mode = if (fromTcpConn != null) "TCP" else "UDP"
        log("\n📩 收到运营商主动请求 ($mode): ${msg.startLine} (srcPort=$udpSrcPort -> dstPort=$udpDstPort, innerIPsec=$viaInnerIpsec)")
        when (msg.method.uppercase()) {
            "MESSAGE" -> handleIncomingSipMessage(msg, fromTcpConn, udpSrcPort, udpDstPort, viaInnerIpsec)
            "INVITE" -> handleIncomingInvite(msg, fromTcpConn, udpSrcPort, udpDstPort, viaInnerIpsec)
            "ACK", "PRACK", "UPDATE", "CANCEL", "BYE" -> handleIncomingCallControl(msg, fromTcpConn, udpSrcPort, udpDstPort, viaInnerIpsec)
            "OPTIONS" -> {
                sendSipResponse(msg, 200, "OK", fromTcpConn, udpSrcPort, udpDstPort, viaInnerIpsec)
                log("    -> 已回复 200 OK (OPTIONS)")
            }
            "NOTIFY" -> {
                sendSipResponse(msg, 200, "OK", fromTcpConn, udpSrcPort, udpDstPort, viaInnerIpsec)
                log("    -> 已回复 200 OK (NOTIFY)")
            }
            else -> sendSipResponse(msg, 200, "OK", fromTcpConn, udpSrcPort, udpDstPort, viaInnerIpsec)
        }
    }

    private fun handleIncomingSipMessage(
        msg: SipMessage,
        fromTcpConn: EspTunnel.TcpConn?,
        udpSrcPort: Int,
        udpDstPort: Int,
        viaInnerIpsec: Boolean
    ) {
        sendSipResponse(msg, 200, "OK", fromTcpConn, udpSrcPort, udpDstPort, viaInnerIpsec)

        val contentType = msg.header("Content-Type") ?: ""
        if (!contentType.contains("vnd.3gpp.sms", ignoreCase = true)) {
            log("    收到非 3GPP SMS 消息 ($contentType): ${String(msg.body, Charsets.UTF_8)}")
            return
        }

        when (val decoded = Sms3gppCodec.decodeRpMessage(msg.body)) {
            is Sms3gppCodec.DecodedRpMessage.MtSms -> {
                if (decoded.smsc.isNotBlank() && learnedSmsc.isNullOrBlank()) {
                    learnedSmsc = decoded.smsc
                    log("    ✅ 已自动从收信学习到 SMSC: ${decoded.smsc}")
                }
                log("========================================")
                log("✉️ 【收到新短信 (MT SMS over IMS)】")
                log("  发件人 : ${decoded.sender}")
                log("  时间   : ${decoded.timestamp}")
                log("  SMSC   : ${decoded.smsc}")
                log("  内容   : ${decoded.text}")
                log("========================================")
                onSmsReceived(decoded)

                Thread({
                    try {
                        sendRpAckForIncomingSms(msg, decoded.rpMsgRef)
                    } catch (e: Throwable) {
                        log("⚠️ 发送 RP-ACK 异常: ${e.message}")
                    }
                }, "Sms-RpAck").start()
            }
            is Sms3gppCodec.DecodedRpMessage.RpAck -> {
                log("✅ 运营商确认短信已送达短信中心 (RP-ACK, RP-MR=${decoded.rpMsgRef})")
                onRpDeliveryReport?.invoke(decoded.rpMsgRef, true, 0)
            }
            is Sms3gppCodec.DecodedRpMessage.RpError -> {
                log("❌ 运营商短信发送失败回报 (RP-ERROR, RP-MR=${decoded.rpMsgRef}, cause=${decoded.cause})")
                onRpDeliveryReport?.invoke(decoded.rpMsgRef, false, decoded.cause)
            }
            is Sms3gppCodec.DecodedRpMessage.Malformed -> {
                log("❌ 收到损坏/截短的 SMS-DELIVER，拒收并回复 RP-ERROR (RP-MR=${decoded.rpMsgRef}, cause=${decoded.cause}): ${decoded.reason}")
                Thread({
                    try {
                        sendRpErrorForIncomingSms(msg, decoded.rpMsgRef, decoded.cause)
                    } catch (e: Throwable) {
                        log("⚠️ 发送 RP-ERROR 异常: ${e.message}")
                    }
                }, "Sms-RpError").start()
            }
            is Sms3gppCodec.DecodedRpMessage.Unknown -> {
                log("ℹ️ 收到未知 3GPP RP 报文 (mti=${decoded.mti}): ${decoded.rawHex}")
            }
        }
    }

    private fun sendRpAckForIncomingSms(incomingMsg: SipMessage, rpMsgRef: Int) {
        sendRpReply(incomingMsg, rpMsgRef, "RP-ACK", Sms3gppCodec.buildRpAck(rpMsgRef))
    }

    private fun sendRpErrorForIncomingSms(incomingMsg: SipMessage, rpMsgRef: Int, cause: Int) {
        sendRpReply(incomingMsg, rpMsgRef, "RP-ERROR", Sms3gppCodec.buildRpError(rpMsgRef, cause))
    }

    private fun sendRpReply(incomingMsg: SipMessage, rpMsgRef: Int, type: String, body: ByteArray) {
        val pai = incomingMsg.header("P-Asserted-Identity")
        val fromUri = extractUri(pai ?: incomingMsg.header("From") ?: "sip:$imsDomain")
        val myUri = associatedSipUri ?: impu
        val cseq = cseqCounter.incrementAndGet()
        val reply = buildSipMessageRequest(
            requestUri = fromUri,
            fromUri = myUri,
            toUri = fromUri,
            cseq = cseq,
            body = body,
            extraHeaders = listOf("In-Reply-To: ${incomingMsg.header("Call-ID") ?: ""}")
        )
        log("    -> 发送 $type (RP-MR=$rpMsgRef)...")
        val resp = sendSipAndWait(cseq, reply)
        log("    <- $type 响应: ${resp?.startLine ?: "超时"}")
    }

    private fun sendSipResponse(
        req: SipMessage,
        code: Int,
        reason: String,
        fromTcpConn: EspTunnel.TcpConn?,
        udpPeerSrcPort: Int,
        udpMyDstPort: Int,
        viaInnerIpsec: Boolean
    ) {
        val sb = StringBuilder()
        sb.append("SIP/2.0 $code $reason\r\n")
        for (v in req.allHeaders("Via")) sb.append("Via: $v\r\n")
        req.header("From")?.let { sb.append("From: $it\r\n") }
        req.header("To")?.let { toVal ->
            val withTag = if (toVal.contains(";tag=", ignoreCase = true)) toVal else "$toVal;tag=$regFromTag"
            sb.append("To: $withTag\r\n")
        }
        req.header("Call-ID")?.let { sb.append("Call-ID: $it\r\n") }
        req.header("CSeq")?.let { sb.append("CSeq: $it\r\n") }
        sb.append("Content-Length: 0\r\n\r\n")

        sendRawSipResponse(sb.toString().toByteArray(Charsets.UTF_8), fromTcpConn, udpPeerSrcPort, udpMyDstPort, viaInnerIpsec)
    }

    internal fun buildRegisterRequest(cseq: Int, authHeader: String, expires: Int): ByteArray {
        val branch = "z9hG4bK${UUID.randomUUID().toString().replace("-", "").take(12)}"
        val protoUpper = if (useTcp) "TCP" else "UDP"
        val transportParam = if (useTcp) ";transport=tcp" else ""
        val contactPort = if (useSecAgree) clientPortS else clientPortC

        val sb = StringBuilder()
        sb.append("REGISTER sip:$imsDomain SIP/2.0\r\n")
        sb.append("Via: SIP/2.0/$protoUpper $localHost:$clientPortC;branch=$branch;rport\r\n")
        sb.append("Max-Forwards: 70\r\n")
        sb.append("From: <$impu>;tag=$regFromTag\r\n")
        sb.append("To: <$impu>\r\n")
        sb.append("Call-ID: $regCallId\r\n")
        sb.append("CSeq: $cseq REGISTER\r\n")
        sb.append("Contact: <sip:$sipUser@$localHost:$contactPort$transportParam>;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\";+g.3gpp.smsip;+sip.instance=\"<urn:uuid:$sipInstanceUuid>\";expires=$expires\r\n")
        sb.append("Expires: $expires\r\n")
        sb.append("Allow: INVITE, ACK, CANCEL, BYE, UPDATE, PRACK, MESSAGE, NOTIFY, OPTIONS\r\n")
        if (useSecAgree) {
            sb.append("Supported: path, sec-agree\r\n")
            sb.append("Require: sec-agree\r\n")
            sb.append("Proxy-Require: sec-agree\r\n")
            sb.append("Security-Client: ")
            sb.append("ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; prot=esp; mod=trans; spi-c=$clientSpiC; spi-s=$clientSpiS; port-c=$clientPortC; port-s=$clientPortS, ")
            sb.append("ipsec-3gpp; alg=hmac-sha-1-96; ealg=null; prot=esp; mod=trans; spi-c=$clientSpiC; spi-s=$clientSpiS; port-c=$clientPortC; port-s=$clientPortS\r\n")
            securityVerifyHeader?.let { sb.append("Security-Verify: $it\r\n") }
        } else {
            sb.append("Supported: path\r\n")
        }
        sb.append("Authorization: $authHeader\r\n")
        sb.append("P-Access-Network-Info: ${buildPaniHeaderValue()}\r\n")
        sb.append("User-Agent: IM-client/OMA1.0 OpenVoWiFi/1.0\r\n")
        sb.append("Content-Length: 0\r\n\r\n")
        return sb.toString().toByteArray(Charsets.UTF_8)
    }

    private fun buildSipMessageRequest(
        requestUri: String,
        fromUri: String,
        toUri: String,
        cseq: Int,
        body: ByteArray,
        extraHeaders: List<String> = emptyList()
    ): ByteArray {
        val branch = "z9hG4bK${UUID.randomUUID().toString().replace("-", "").take(12)}"
        val callId = "${UUID.randomUUID().toString().replace("-", "").take(16)}@${tunnel.localIpText}"
        val tag = UUID.randomUUID().toString().replace("-", "").take(10)
        val protoUpper = if (useTcp) "TCP" else "UDP"
        val transportParam = if (useTcp) ";transport=tcp" else ""

        val sb = StringBuilder()
        sb.append("MESSAGE $requestUri SIP/2.0\r\n")
        sb.append("Via: SIP/2.0/$protoUpper $localHost:$clientPortC;branch=$branch;rport\r\n")
        sb.append("Max-Forwards: 70\r\n")
        sb.append("Route: <sip:$pcscfHost:$targetPort$transportParam;lr>\r\n")
        for (sr in serviceRoutes) sb.append("Route: $sr\r\n")
        sb.append("From: <$fromUri>;tag=$tag\r\n")
        sb.append("To: <$toUri>\r\n")
        sb.append("Call-ID: $callId\r\n")
        sb.append("CSeq: $cseq MESSAGE\r\n")
        sb.append("P-Preferred-Identity: <$fromUri>\r\n")
        sb.append("Accept-Contact: *;+g.3gpp.smsip\r\n")
        sb.append("P-Access-Network-Info: ${buildPaniHeaderValue()}\r\n")
        if (useSecAgree && !securityVerifyHeader.isNullOrBlank()) {
            sb.append("Require: sec-agree\r\n")
            sb.append("Proxy-Require: sec-agree\r\n")
            sb.append("Security-Verify: $securityVerifyHeader\r\n")
        }
        for (h in extraHeaders) {
            if (h.isNotBlank()) sb.append("$h\r\n")
        }
        sb.append("Content-Type: application/vnd.3gpp.sms\r\n")
        sb.append("Content-Length: ${body.size}\r\n\r\n")

        val headerBytes = sb.toString().toByteArray(Charsets.UTF_8)
        return ByteArray(headerBytes.size + body.size).also {
            System.arraycopy(headerBytes, 0, it, 0, headerBytes.size)
            System.arraycopy(body, 0, it, headerBytes.size, body.size)
        }
    }

    private fun sendSipAndWait(cseq: Int, sipBytes: ByteArray, deadlineMs: Long = Long.MAX_VALUE): SipMessage? {
        val waiter = PendingWaiter()
        pendingResponses[cseq] = waiter
        try {
            if (useTcp) {
                var conn = activeTcpConn
                if (conn == null || !conn.connected) {
                    val timeout = remainingBudget(deadlineMs, 4000)
                    if (timeout == 0L) return null
                    conn = tunnel.openTcp(clientPortC, targetPort, useInnerIpsec, timeoutMs = timeout)
                    activeTcpConn = conn
                }
                if (conn == null || !conn.connected) {
                    log("    ❌ TCP 连接 ($clientPortC -> $pcscfHost:$targetPort) 未建立")
                    return null
                }
                if (monotonicMs() >= deadlineMs) return null
                conn.sendData(sipBytes)
                if (waiter.latch.await(remainingBudget(deadlineMs, 7000), TimeUnit.MILLISECONDS)) {
                    return waiter.response
                }
                return null
            } else {
                for (retry in 1..3) {
                    if (monotonicMs() >= deadlineMs) return null
                    tunnel.sendUdp(clientPortC, targetPort, sipBytes, useInnerIpsec)
                    if (waiter.latch.await(remainingBudget(deadlineMs, 4000), TimeUnit.MILLISECONDS)) {
                        return waiter.response
                    }
                    if (retry < 3) log("    ↻ SIP/UDP (CSeq=$cseq) 等待超时，第 $retry 次重传...")
                }
                return null
            }
        } finally {
            pendingResponses.remove(cseq)
        }
    }

    private fun closeActiveTcp() {
        val c = activeTcpConn
        activeTcpConn = null
        if (c != null) {
            tcpRxBuffers.remove(c)
            try { c.close() } catch (_: Throwable) {}
        }
    }

    private fun parseSipMessage(raw: ByteArray): SipMessage? {
        val sepIdx = findHeaderEnd(raw)
        val headerBytes = if (sepIdx >= 0) raw.copyOfRange(0, sepIdx) else raw
        val bodyBytes = if (sepIdx >= 0 && sepIdx + 4 <= raw.size) raw.copyOfRange(sepIdx + 4, raw.size) else ByteArray(0)

        val headerText = String(headerBytes, Charsets.UTF_8)
        val lines = headerText.split("\r\n")
        if (lines.isEmpty() || lines[0].isBlank()) return null

        val startLine = lines[0].trim()
        val isResponse = startLine.startsWith("SIP/2.0 ", ignoreCase = true)
        val statusCode = if (isResponse) startLine.split(" ").getOrNull(1)?.toIntOrNull() ?: 0 else 0
        val method = if (!isResponse) startLine.substringBefore(" ") else ""

        val headers = LinkedHashMap<String, MutableList<String>>()
        var lastHeaderKey: String? = null
        for (i in 1 until lines.size) {
            val line = lines[i]
            // RFC 3261 Section 7.3.1: 多行折叠头（续行以空格或制表符开头）展开拼回上一行
            if ((line.startsWith(" ") || line.startsWith("\t")) && lastHeaderKey != null) {
                val list = headers[lastHeaderKey]
                if (!list.isNullOrEmpty()) {
                    val trimmed = line.trim()
                    if (trimmed.isNotEmpty()) {
                        list[list.lastIndex] = "${list[list.lastIndex]} $trimmed"
                    }
                }
                continue
            }
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val name = line.substring(0, colon).trim()
            val value = line.substring(colon + 1).trim()
            val existingKey = headers.keys.firstOrNull { it.equals(name, ignoreCase = true) } ?: name
            headers.getOrPut(existingKey) { mutableListOf() }.add(value)
            lastHeaderKey = existingKey
        }

        val contentLen = (headers.entries.firstOrNull { it.key.equals("Content-Length", ignoreCase = true) }
            ?: headers.entries.firstOrNull { it.key.equals("l", ignoreCase = true) })
            ?.value?.firstOrNull()?.toIntOrNull()
        val finalBody = if (contentLen != null && contentLen in 0..bodyBytes.size) {
            bodyBytes.copyOfRange(0, contentLen)
        } else {
            bodyBytes
        }

        return SipMessage(startLine, isResponse, statusCode, method, headers, finalBody)
    }

    private fun findHeaderEnd(raw: ByteArray): Int {
        for (i in 0..raw.size - 4) {
            if (raw[i] == 13.toByte() && raw[i + 1] == 10.toByte() && raw[i + 2] == 13.toByte() && raw[i + 3] == 10.toByte()) {
                return i
            }
        }
        return -1
    }

    private fun parseDigestParams(header: String): Map<String, String> {
        val cleaned = header.replaceFirst(Regex("^Digest\\s+", RegexOption.IGNORE_CASE), "").trim()
        val map = LinkedHashMap<String, String>()
        val regex = Regex("""(\w+)\s*=\s*(?:"([^"]*)"|([^,\s]+))""")
        for (m in regex.findAll(cleaned)) {
            val key = m.groupValues[1].lowercase()
            val value = m.groupValues[2].ifEmpty { m.groupValues[3] }
            map[key] = value
        }
        return map
    }

    private fun computeAkav1Md5Response(
        username: String,
        realm: String,
        resBytes: ByteArray,
        uri: String,
        nonce: String,
        qop: String?,
        cnonce: String
    ): String {
        val ha1Input = ByteArrayOutputStream().apply {
            write("$username:$realm:".toByteArray(Charsets.ISO_8859_1))
            write(resBytes)
        }.toByteArray()
        val ha1 = md5HexLower(ha1Input)
        val ha2 = md5HexLower("REGISTER:$uri".toByteArray(Charsets.ISO_8859_1))
        return if (!qop.isNullOrBlank() && qop.contains("auth")) {
            md5HexLower("$ha1:$nonce:$REGISTER_DIGEST_NC:$cnonce:auth:$ha2".toByteArray(Charsets.ISO_8859_1))
        } else {
            md5HexLower("$ha1:$nonce:$ha2".toByteArray(Charsets.ISO_8859_1))
        }
    }

    private fun md5HexLower(data: ByteArray): String {
        val digest = MessageDigest.getInstance("MD5").digest(data)
        val sb = StringBuilder(32)
        for (b in digest) sb.append(String.format("%02x", b))
        return sb.toString()
    }

    private fun parseSecurityServerAndCreateSa(
        secServer: String,
        ik: ByteArray,
        ck: ByteArray
    ): EspTunnel.InnerSipIpsecSa? {
        val entries = secServer.split(",").map { it.trim() }.filter { it.startsWith("ipsec-3gpp", ignoreCase = true) }
        if (entries.isEmpty()) return null

        data class Candidate(
            val q: Double,
            val alg: String,
            val ealg: String,
            val spiC: Long,
            val spiS: Long,
            val portC: Int,
            val portS: Int
        )

        val candidates = entries.mapNotNull { entry ->
            val params = entry.split(";").drop(1).associate { part ->
                val kv = part.split("=", limit = 2)
                kv[0].trim().lowercase() to (kv.getOrNull(1)?.trim()?.lowercase() ?: "")
            }
            val alg = params["alg"] ?: return@mapNotNull null
            val ealg = params["ealg"] ?: "null"
            if (alg !in setOf("hmac-sha-1-96", "hmac-md5-96")) return@mapNotNull null
            if (ealg !in setOf("aes-cbc", "null", "des-ede3-cbc")) return@mapNotNull null
            val spiC = params["spi-c"]?.toLongOrNull() ?: return@mapNotNull null
            val spiS = params["spi-s"]?.toLongOrNull() ?: return@mapNotNull null
            val portC = params["port-c"]?.toIntOrNull() ?: return@mapNotNull null
            val portS = params["port-s"]?.toIntOrNull() ?: return@mapNotNull null
            val q = params["q"]?.toDoubleOrNull() ?: 0.5
            Candidate(q, alg, ealg, spiC, spiS, portC, portS)
        }.sortedByDescending { it.q }

        val best = candidates.firstOrNull() ?: return null
        return EspTunnel.InnerSipIpsecSa(
            alg = best.alg,
            ealg = best.ealg,
            ik = ik,
            ck = ck,
            clientSpiC = clientSpiC,
            clientSpiS = clientSpiS,
            serverSpiC = best.spiC,
            serverSpiS = best.spiS,
            clientPortC = clientPortC,
            clientPortS = clientPortS,
            serverPortC = best.portC,
            serverPortS = best.portS
        )
    }

    private fun extractUri(headerVal: String): String {
        val lt = headerVal.indexOf('<')
        val gt = headerVal.indexOf('>')
        if (lt in 0 until gt) return headerVal.substring(lt + 1, gt).trim()
        return headerVal.substringBefore(';').trim()
    }

    private fun maskSipId(id: String): String {
        val at = id.indexOf('@')
        if (at <= 8) return id
        return "${id.take(6)}******${id.substring(at - 3, at)}${id.substring(at)}"
    }

    private fun maskImsiInText(text: String): String {
        val imsi = profile.imsi
        if (imsi.length < 9 || !text.contains(imsi)) return text
        val masked = "${imsi.take(6)}******${imsi.takeLast(3)}"
        return text.replace(imsi, masked)
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        synchronized(callLock) {
            scheduler.shutdownNow()
            cancellingDialogs.clear()
            activeDialog?.let { endCallLocked(it, "已挂断", sendSync = true) }
        }
        sipTxExecutor.shutdownNow()
        reRegThread?.interrupt()
        tcpKeepaliveThread?.interrupt()
        if (isRegistered && lastAuthHeader != null) {
            try {
                val cseq = cseqCounter.incrementAndGet()
                val req = buildRegisterRequest(cseq, lastAuthHeader!!, 0)
                if (useTcp && activeTcpConn?.connected == true) {
                    activeTcpConn?.sendData(req)
                } else {
                    tunnel.sendUdp(clientPortC, targetPort, req, useInnerIpsec)
                }
            } catch (_: Throwable) {
            }
        }
        closeActiveTcp()
        isRegistered = false
        tunnel.onUdpReceived = null
        tunnel.onTcpStreamData = null
        tunnel.onTcpClosed = null
        tcpRxBuffers.clear()
    }
}
