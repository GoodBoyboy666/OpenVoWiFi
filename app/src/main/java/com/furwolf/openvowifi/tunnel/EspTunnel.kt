package com.furwolf.openvowifi.tunnel

import com.furwolf.openvowifi.ike.IkeCrypto
import com.furwolf.openvowifi.ike.IkeV2EpdgClient
import com.furwolf.openvowifi.util.HexUtils

import java.io.Closeable
import java.io.IOException
import java.net.DatagramPacket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * 纯用户态 ESP 隧道 + IPv4/IPv6 + UDP + 极简用户态 TCP + ICMP 探测
 * + 可选内层 SIP IPsec Transport Mode (RFC 3329 ipsec-3gpp，同时支持 UDP 与 TCP)
 */
class EspTunnel(
    private val live: IkeV2EpdgClient.LiveEpdgTunnel,
    private val log: (String) -> Unit
) : Closeable {

    data class InnerSipIpsecSa(
        val alg: String,          // "hmac-sha-1-96" or "hmac-md5-96"
        val ealg: String,         // "aes-cbc", "null", "des-ede3-cbc"
        val ik: ByteArray,        // 16B
        val ck: ByteArray,        // 16B
        val clientSpiC: Long,
        val clientSpiS: Long,
        val serverSpiC: Long,
        val serverSpiS: Long,
        val clientPortC: Int,
        val clientPortS: Int,
        val serverPortC: Int,
        val serverPortS: Int
    ) {
        val outSeqPortS = AtomicInteger(0)
        val outSeqPortC = AtomicInteger(0)

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is InnerSipIpsecSa) return false
            return alg == other.alg &&
                ealg == other.ealg &&
                ik.contentEquals(other.ik) &&
                ck.contentEquals(other.ck) &&
                clientSpiC == other.clientSpiC &&
                clientSpiS == other.clientSpiS &&
                serverSpiC == other.serverSpiC &&
                serverSpiS == other.serverSpiS &&
                clientPortC == other.clientPortC &&
                clientPortS == other.clientPortS &&
                serverPortC == other.serverPortC &&
                serverPortS == other.serverPortS
        }

        override fun hashCode(): Int {
            var result = alg.hashCode()
            result = 31 * result + ealg.hashCode()
            result = 31 * result + ik.contentHashCode()
            result = 31 * result + ck.contentHashCode()
            result = 31 * result + clientSpiC.hashCode()
            result = 31 * result + clientSpiS.hashCode()
            result = 31 * result + serverSpiC.hashCode()
            result = 31 * result + serverSpiS.hashCode()
            result = 31 * result + clientPortC
            result = 31 * result + clientPortS
            result = 31 * result + serverPortC
            result = 31 * result + serverPortS
            return result
        }
    }

    val isIpv6: Boolean
    val localIp: InetAddress
    val pcscfIps: List<InetAddress>
    @Volatile var pcscfIp: InetAddress
    val localIpText: String
    val pcscfIpText: String get() = pcscfIp.hostAddress ?: ""

    companion object {
        const val INNER_SA_GRACE_MS = 10_000L
        const val MAX_CONSECUTIVE_RX_IO_ERRORS = 3

        private val FATAL_SOCKET_ERROR_MARKERS = listOf(
            "ECONNABORTED", "EBADF", "Socket closed", "ENOTCONN",
            "ENETDOWN", "ENETUNREACH", "EHOSTUNREACH"
        )

        internal fun isImmediateFatalSocketError(e: Throwable, socketClosed: Boolean): Boolean {
            if (socketClosed) return true
            val msg = e.message.orEmpty()
            return FATAL_SOCKET_ERROR_MARKERS.any { msg.contains(it, ignoreCase = true) }
        }

        internal fun shouldNotifyTunnelBroken(
            e: Throwable,
            socketClosed: Boolean,
            consecutiveIoErrors: Int
        ): Boolean =
            isImmediateFatalSocketError(e, socketClosed) ||
                (e is IOException && consecutiveIoErrors >= MAX_CONSECUTIVE_RX_IO_ERRORS)

        /**
         * 遍历 IKEv2 INFORMATIONAL 解密后的载荷链，若包含 DELETE (Payload 42) 则返回被删协议号 (1=IKE, 3=ESP)
         */
        internal fun findDeleteProtocolInInformational(firstInnerType: Int, plain: ByteArray): Int? {
            var curType = firstInnerType
            var pos = 0
            while (curType != 0 && pos + 4 <= plain.size) {
                val nextType = plain[pos].toInt() and 0xFF
                val len = ((plain[pos + 2].toInt() and 0xFF) shl 8) or (plain[pos + 3].toInt() and 0xFF)
                if (len < 4 || pos + len > plain.size) break
                if (curType == 42) {
                    return if (len >= 5) plain[pos + 4].toInt() and 0xFF else 1
                }
                pos += len
                curType = nextType
            }
            return null
        }
    }

    private val innerSaLock = Any()
    @Volatile private var currentInnerSipSa: InnerSipIpsecSa? = null
    @Volatile private var previousInnerSipSa: InnerSipIpsecSa? = null
    @Volatile private var previousInnerSipSaExpiresAtMs = 0L

    var innerSipSa: InnerSipIpsecSa?
        get() = currentInnerSipSa
        set(value) {
            if (value == null) clearInnerSipSa() else installInnerSipSa(value)
        }

    fun installInnerSipSa(
        sa: InnerSipIpsecSa,
        nowMs: Long = System.currentTimeMillis(),
        graceMs: Long = INNER_SA_GRACE_MS
    ) = synchronized(innerSaLock) {
        val current = currentInnerSipSa
        if (current != null && current !== sa) {
            previousInnerSipSa = current
            previousInnerSipSaExpiresAtMs = nowMs + graceMs
        }
        currentInnerSipSa = sa
    }

    fun clearInnerSipSa() = synchronized(innerSaLock) {
        currentInnerSipSa = null
        previousInnerSipSa = null
        previousInnerSipSaExpiresAtMs = 0L
    }

    private fun resolveInboundInnerSipSas(
        inSpi: Long,
        nowMs: Long = System.currentTimeMillis()
    ): List<InnerSipIpsecSa> = synchronized(innerSaLock) {
        if (previousInnerSipSa != null && nowMs >= previousInnerSipSaExpiresAtMs) {
            previousInnerSipSa = null
            previousInnerSipSaExpiresAtMs = 0L
        }
        fun InnerSipIpsecSa.matches() = inSpi == clientSpiC || inSpi == clientSpiS
        listOfNotNull(currentInnerSipSa, previousInnerSipSa).filter { it.matches() }
    }

    @Volatile var onTunnelBroken: ((reason: String) -> Unit)? = null

    @Volatile
    var onUdpReceived: ((srcPort: Int, dstPort: Int, payload: ByteArray, viaInnerIpsec: Boolean) -> Unit)? = null

    @Volatile
    var onTcpStreamData: ((conn: TcpConn, data: ByteArray) -> Unit)? = null

    @Volatile var onTcpClosed: ((conn: TcpConn) -> Unit)? = null

    // 按目标本地端口分发 RTP / RTCP 媒体 UDP（直接走外层 ESP 隧道，不经过内层 SIP IPsec）
    private val mediaUdpListeners = ConcurrentHashMap<Int, (srcIp: InetAddress, srcPort: Int, payload: ByteArray) -> Unit>()

    fun registerMediaUdpPort(localPort: Int, listener: (srcIp: InetAddress, srcPort: Int, payload: ByteArray) -> Unit) {
        mediaUdpListeners[localPort] = listener
    }

    fun unregisterMediaUdpPort(localPort: Int) {
        mediaUdpListeners.remove(localPort)
    }

    private val running = AtomicBoolean(false)
    private val userClosing = AtomicBoolean(false)
    private val brokenNotified = AtomicBoolean(false)
    private val outerOutSeq = AtomicInteger(0)
    private val ip4IdCounter = AtomicInteger(1000)
    private val nextIkeMsgId = AtomicInteger(live.nextIkeMsgId)
    private var rxThread: Thread? = null
    private var keepaliveThread: Thread? = null

    // ICMP Ping 等待器
    @Volatile private var pingLatch: CountDownLatch? = null
    @Volatile private var pingReplyInfo: String? = null

    // 活跃的用户态 TCP 连接表 (key = "localPort:remotePort")
    private val tcpConns = ConcurrentHashMap<String, TcpConn>()

    init {
        val v4Local = live.internalIpv4.firstOrNull()?.substringBefore("/")
        val v4Pcscfs = live.pcscfIpv4
        val v6Local = live.internalIpv6.firstOrNull()?.substringBefore("/")
        val v6Pcscfs = live.pcscfIpv6

        when {
            !v4Local.isNullOrBlank() && v4Pcscfs.isNotEmpty() -> {
                isIpv6 = false
                localIp = InetAddress.getByName(v4Local)
                pcscfIps = v4Pcscfs.map { InetAddress.getByName(it) }
                pcscfIp = pcscfIps[0]
            }
            !v6Local.isNullOrBlank() && v6Pcscfs.isNotEmpty() -> {
                isIpv6 = true
                localIp = InetAddress.getByName(v6Local)
                pcscfIps = v6Pcscfs.map { InetAddress.getByName(it) }
                pcscfIp = pcscfIps[0]
            }
            else -> {
                throw IllegalStateException(
                    "未找到匹配地址族的 IMS 内网 IP 与 P-CSCF (IPv4=${live.internalIpv4}/${live.pcscfIpv4}, IPv6=${live.internalIpv6}/${live.pcscfIpv6})"
                )
            }
        }
        localIpText = localIp.hostAddress ?: ""
    }

    fun selectPcscf(index: Int) {
        if (index in pcscfIps.indices) {
            pcscfIp = pcscfIps[index]
        }
    }

    fun formatHostForSip(addrText: String): String =
        if (addrText.contains(":")) "[$addrText]" else addrText

    fun start() {
        if (!running.compareAndSet(false, true)) return
        live.socket.soTimeout = 1000
        log("    ESP 底层参数: ePDG=${live.remoteAddr.hostAddress}:${live.remotePort}, nonEspMarker=${live.useNonEspMarkerForIke}, Child=${live.childKeys.suite}")

        rxThread = Thread({
            val buf = ByteArray(65535)
            var consecutiveIoErrors = 0
            while (running.get()) {
                fragments.evictExpired()
                val dp = DatagramPacket(buf, buf.size)
                try {
                    live.socket.receive(dp)
                    consecutiveIoErrors = 0
                } catch (_: SocketTimeoutException) {
                    continue
                } catch (e: IOException) {
                    if (!running.get() || userClosing.get()) break
                    consecutiveIoErrors++
                    if (isImmediateFatalSocketError(e, live.socket.isClosed)) {
                        notifyTunnelBroken("底层 UDP Socket 异常断开: ${e.message}")
                        break
                    }
                    log("⚠️ UDP 接收异常 ($consecutiveIoErrors/$MAX_CONSECUTIVE_RX_IO_ERRORS): ${e.message}")
                    if (shouldNotifyTunnelBroken(e, live.socket.isClosed, consecutiveIoErrors)) {
                        notifyTunnelBroken("连续 $consecutiveIoErrors 次 UDP 接收异常: ${e.message}")
                        break
                    }
                    try {
                        Thread.sleep(100)
                    } catch (_: InterruptedException) {
                        break
                    }
                    continue
                }
                try {
                    handleIncomingWirePacket(buf.copyOf(dp.length))
                } catch (e: Throwable) {
                    if (running.get()) {
                        log("⚠️ ESP 接收循环异常: ${e.javaClass.simpleName}: ${e.message}")
                    }
                }
            }
        }, "EspTunnel-RX").apply { isDaemon = true; start() }

        if (live.useNonEspMarkerForIke) {
            keepaliveThread = Thread({
                while (running.get()) {
                    try {
                        Thread.sleep(20000)
                        if (!running.get()) break
                        sendRawWire(byteArrayOf(0xFF.toByte()))
                    } catch (_: InterruptedException) {
                        break
                    } catch (_: Throwable) {
                    }
                }
            }, "EspTunnel-NAT-KA").apply { isDaemon = true; start() }
        }
    }

    /**
     * 向当前 P-CSCF 发送一条 ICMP Echo Request 验证外层 ESP 隧道连通性
     */
    fun pingPcscf(timeoutMs: Long = 2000): String? {
        val latch = CountDownLatch(1)
        pingReplyInfo = null
        pingLatch = latch
        try {
            if (!isIpv6) {
                val icmp = ByteArray(16)
                icmp[0] = 8 // Echo Request
                icmp[1] = 0
                writeUInt16(icmp, 4, 0x1234)
                writeUInt16(icmp, 6, 1)
                val csum = internetChecksum(icmp, icmp.size)
                writeUInt16(icmp, 2, csum)
                sendInnerIpPayload(protocol = 1, payload = icmp)
            } else {
                val icmp6 = ByteArray(16)
                icmp6[0] = 128.toByte() // ICMPv6 Echo Request
                icmp6[1] = 0
                writeUInt16(icmp6, 4, 0x1234)
                writeUInt16(icmp6, 6, 1)
                val csum = transportChecksum(localIp, pcscfIp, 58, icmp6)
                writeUInt16(icmp6, 2, csum)
                sendInnerIpPayload(protocol = 58, payload = icmp6)
            }
            latch.await(timeoutMs, TimeUnit.MILLISECONDS)
            return pingReplyInfo
        } finally {
            pingLatch = null
        }
    }

    fun sendUdp(srcPort: Int, dstPort: Int, payload: ByteArray, useInnerIpsec: Boolean) {
        val udpBytes = buildUdpPacket(localIp, pcscfIp, srcPort, dstPort, payload)
        sendTransportPacket(nextHeader = 17, dstPort = dstPort, transportBytes = udpBytes, useInnerIpsec = useInnerIpsec)
    }

    /**
     * 发送任意目标内网 IP 的明文 UDP（用于 RTP / RTCP 语音媒体流，目标为 SDP 里的 MGW 媒体 IP，走外层 ESP 隧道）
     */
    fun sendMediaUdp(dstIp: InetAddress, srcPort: Int, dstPort: Int, payload: ByteArray) {
        val udpBytes = buildUdpPacket(localIp, dstIp, srcPort, dstPort, payload)
        val innerIpBytes = wrapIpHeader(localIp, dstIp, protocol = 17, payload = udpBytes)
        val outerEsp = wrapOuterEsp(innerIpBytes, nextHeader = if (dstIp is Inet6Address) 41 else 4)
        sendRawWire(outerEsp)
    }

    // =========================================================================
    // 极简用户态 TCP 连接（支持明文 TCP 与内层 SIP IPsec Transport Mode TCP）
    // =========================================================================

    inner class TcpConn(
        val localPort: Int,
        val remotePort: Int,
        val useInnerIpsec: Boolean
    ) : Closeable {
        @Volatile var connected = false
        @Volatile var resetOrClosed = false
        var localSeq: Long = (IkeCrypto.random.nextInt(0x3FFFFFFF) + 0x10000).toLong()
        var remoteSeq: Long = 0L
        val synLatch = CountDownLatch(1)
        private val closed = AtomicBoolean(false)
        private val sendLock = Any()

        fun sendData(data: ByteArray) {
            synchronized(sendLock) {
                var offset = 0
                val mss = 1180
                while (offset < data.size) {
                    val chunkLen = minOf(mss, data.size - offset)
                    val chunk = data.copyOfRange(offset, offset + chunkLen)
                    val tcp = buildTcpSegment(
                        srcPort = localPort,
                        dstPort = remotePort,
                        seq = localSeq,
                        ack = remoteSeq,
                        flags = 0x18, // PSH + ACK
                        payload = chunk,
                        withMssOption = false
                    )
                    sendTransportPacket(nextHeader = 6, dstPort = remotePort, transportBytes = tcp, useInnerIpsec = useInnerIpsec)
                    localSeq = (localSeq + chunkLen) and 0xFFFFFFFFL
                    offset += chunkLen
                }
            }
        }

        fun sendAck() {
            synchronized(sendLock) {
                val tcp = buildTcpSegment(
                    srcPort = localPort,
                    dstPort = remotePort,
                    seq = localSeq,
                    ack = remoteSeq,
                    flags = 0x10, // ACK
                    payload = ByteArray(0),
                    withMssOption = false
                )
                sendTransportPacket(nextHeader = 6, dstPort = remotePort, transportBytes = tcp, useInnerIpsec = useInnerIpsec)
            }
        }

        override fun close() = terminate(sendFin = true)

        internal fun terminate(sendFin: Boolean = false) {
            if (!closed.compareAndSet(false, true)) return
            tcpConns.remove("$localPort:$remotePort", this)
            val shouldSendFin = sendFin && connected && !resetOrClosed
            resetOrClosed = true
            connected = false
            synLatch.countDown()
            if (shouldSendFin) {
                try {
                    synchronized(sendLock) {
                        val tcp = buildTcpSegment(
                            srcPort = localPort,
                            dstPort = remotePort,
                            seq = localSeq,
                            ack = remoteSeq,
                            flags = 0x11, // FIN + ACK
                            payload = ByteArray(0),
                            withMssOption = false
                        )
                        sendTransportPacket(nextHeader = 6, dstPort = remotePort, transportBytes = tcp, useInnerIpsec = useInnerIpsec)
                        localSeq = (localSeq + 1) and 0xFFFFFFFFL
                    }
                } catch (_: Throwable) {
                }
            }
            try { onTcpClosed?.invoke(this) } catch (_: Throwable) {}
        }
    }

    fun openTcp(localPort: Int, remotePort: Int, useInnerIpsec: Boolean, timeoutMs: Long = 4000): TcpConn? {
        val key = "$localPort:$remotePort"
        val conn = TcpConn(localPort, remotePort, useInnerIpsec)
        tcpConns.put(key, conn)?.close()

        for (attempt in 1..2) {
            if (conn.resetOrClosed) return null
            val syn = buildTcpSegment(
                srcPort = localPort,
                dstPort = remotePort,
                seq = conn.localSeq,
                ack = 0,
                flags = 0x02, // SYN
                payload = ByteArray(0),
                withMssOption = true
            )
            sendTransportPacket(nextHeader = 6, dstPort = remotePort, transportBytes = syn, useInnerIpsec = useInnerIpsec)
            if (conn.synLatch.await(timeoutMs / 2, TimeUnit.MILLISECONDS)) {
                if (conn.connected && !conn.resetOrClosed && tcpConns[key] === conn) return conn
                break
            }
        }
        conn.terminate()
        return null
    }

    private fun sendTransportPacket(
        nextHeader: Int,
        dstPort: Int,
        transportBytes: ByteArray,
        useInnerIpsec: Boolean
    ) {
        val sa = currentInnerSipSa
        if (useInnerIpsec && sa != null) {
            val isToServerPortS = (dstPort == sa.serverPortS)
            val spi = if (isToServerPortS) sa.serverSpiS else sa.serverSpiC
            val seq = if (isToServerPortS) sa.outSeqPortS.incrementAndGet() else sa.outSeqPortC.incrementAndGet()
            val innerEsp = wrapInnerSipEsp(sa, spi, seq, transportBytes, nextHeader)
            sendInnerIpPayload(protocol = 50, payload = innerEsp)
        } else {
            sendInnerIpPayload(protocol = nextHeader, payload = transportBytes)
        }
    }

    private fun sendInnerIpPayload(protocol: Int, payload: ByteArray) {
        val innerIpBytes = wrapIpHeader(localIp, pcscfIp, protocol = protocol, payload = payload)
        val outerEsp = wrapOuterEsp(innerIpBytes, nextHeader = if (isIpv6) 41 else 4)
        sendRawWire(outerEsp)
    }

    @Synchronized
    private fun sendRawWire(bytes: ByteArray) {
        live.socket.send(DatagramPacket(bytes, bytes.size, live.remoteAddr, live.remotePort))
    }

    private fun handleIncomingWirePacket(pkt: ByteArray) {
        if (pkt.size <= 1) return // NAT-T 1-byte keepalive

        val isNonEspMarked = pkt.size >= 32 &&
            pkt[0].toInt() == 0 && pkt[1].toInt() == 0 && pkt[2].toInt() == 0 && pkt[3].toInt() == 0
        if (live.useNonEspMarkerForIke && isNonEspMarked) {
            handleIncomingIkeControl(pkt.copyOfRange(4, pkt.size))
            return
        }

        if (pkt.size < 12) {
            log("    [RX] 收到短包 (${pkt.size}B): ${HexUtils.bytesToHex(pkt)}")
            return
        }

        val spi = pkt.copyOfRange(0, 4)
        if (!spi.contentEquals(live.childKeys.spiI)) {
            log("    [RX] 收到未知 SPI 包 (${pkt.size}B): spi=${HexUtils.bytesToHex(spi)} (期望 ${HexUtils.bytesToHex(live.childKeys.spiI)})")
            return
        }

        val outerUnwrapped = try {
            unwrapOuterEsp(pkt)
        } catch (e: Throwable) {
            log("⚠️ 外层 ESP 解密失败 (${pkt.size}B): ${e.javaClass.simpleName}: ${e.message}")
            return
        }
        val nextHdr = outerUnwrapped.first
        val innerIp = outerUnwrapped.second

        if (nextHdr != 4 && nextHdr != 41) {
            log("    [RX] 外层 ESP 解密成功但 nextHdr=$nextHdr (${innerIp.size}B)")
            return
        }
        handleInnerIpPacket(innerIp)
    }

    internal fun handleIncomingIkeControl(ikePkt: ByteArray) {
        if (ikePkt.size < 28) return
        val nextPl = ikePkt[16].toInt() and 0xFF
        val exchType = ikePkt[18].toInt() and 0xFF
        val flags = ikePkt[19].toInt() and 0xFF
        val msgId = readInt32(ikePkt, 20)

        if (exchType == 37 && (flags and 0x20) == 0) {
            if (nextPl != 46) {
                log("⚠️ 忽略未加密的 IKEv2 INFORMATIONAL 控制报文 (nextPl=$nextPl)")
                return
            }
            var deletedProto: Int? = null
            try {
                val plain = IkeCrypto.decryptSkOrSkfPayload(live.ikeKeys, ikePkt, 32)
                val firstInner = ikePkt[28].toInt() and 0xFF
                deletedProto = findDeleteProtocolInInformational(firstInner, plain)
                if (deletedProto != null) {
                    log("⚠️ 收到 ePDG 发来的 DELETE (proto=$deletedProto)，隧道被服务端关闭")
                } else if (plain.isEmpty() || firstInner == 0) {
                    log("💓 收到 ePDG IKEv2 DPD 心跳，自动回复响应")
                }
                val resp = IkeCrypto.buildEncryptedIkeMessage(
                    keys = live.ikeKeys,
                    spiI = live.spiI,
                    spiR = live.spiR,
                    exchangeType = 37,
                    flags = 0x28,
                    messageId = msgId,
                    firstInnerPayloadType = 0,
                    innerPlaintext = ByteArray(0)
                )
                val wire = if (live.useNonEspMarkerForIke) {
                    ByteArray(4 + resp.size).also { System.arraycopy(resp, 0, it, 4, resp.size) }
                } else {
                    resp
                }
                sendRawWire(wire)
            } catch (e: Throwable) {
                log("⚠️ 处理 IKEv2 INFORMATIONAL 失败: ${e.message}")
            } finally {
                if (deletedProto != null) {
                    notifyTunnelBroken("收到 ePDG DELETE (proto=$deletedProto)，隧道已被服务端关闭")
                }
            }
        }
    }

    internal val fragments = InnerIpFragmentReassembler()

    internal fun handleInnerIpPacket(ipPkt: ByteArray, nowNanos: Long = System.nanoTime()) {
        val reassembled = fragments.process(ipPkt, nowNanos) ?: return
        val version = reassembled.version
        val proto = reassembled.protocol
        val srcAddr = reassembled.srcAddr
        val ipPayload = reassembled.payload
        val srcText = srcAddr.hostAddress ?: "?"

        when (proto) {
            1, 58 -> {
                val type = ipPayload[0].toInt() and 0xFF
                val code = if (ipPayload.size > 1) ipPayload[1].toInt() and 0xFF else 0
                val info = "ICMP(v$version) from $srcText type=$type code=$code (${ipPayload.size}B)"
                log("    [RX] $info")
                if ((proto == 1 && type == 0) || (proto == 58 && type == 129)) {
                    pingReplyInfo = info
                    pingLatch?.countDown()
                }
            }
            17 -> deliverUdp(srcAddr, ipPayload, viaInnerIpsec = false)
            6 -> deliverTcp(ipPayload, viaInnerIpsec = false)
            50 -> {
                if (ipPayload.size < 8) return
                val innerUnwrapped = try {
                    unwrapInboundInnerSipEsp(ipPayload) ?: return
                } catch (error: Throwable) {
                    log("⚠️ 内层 SIP IPsec 解密失败: ${error.javaClass.simpleName}: ${error.message}")
                    return
                }
                val innerNext = innerUnwrapped.first
                val innerData = innerUnwrapped.second
                when (innerNext) {
                    17 -> deliverUdp(srcAddr, innerData, viaInnerIpsec = true)
                    6 -> deliverTcp(innerData, viaInnerIpsec = true)
                    else -> log("    [RX] 内层 ESP 解密成功但 nextHdr=$innerNext")
                }
            }
            else -> log("    [RX] 内层 IPv$version from $srcText proto=$proto (${ipPayload.size}B)")
        }
    }

    internal fun unwrapInboundInnerSipEsp(
        ipPayload: ByteArray,
        nowMs: Long = System.currentTimeMillis()
    ): Pair<Int, ByteArray>? {
        if (ipPayload.size < 8) return null
        val inSpi = readInt32(ipPayload, 0).toLong() and 0xFFFFFFFFL
        val candidates = resolveInboundInnerSipSas(inSpi, nowMs)
        if (candidates.isEmpty()) {
            log("⚠️ 内层 ESP SPI 不匹配: $inSpi")
            return null
        }
        var lastError: Throwable? = null
        for (sa in candidates) {
            try {
                return unwrapInnerSipEsp(sa, ipPayload)
            } catch (error: Throwable) {
                lastError = error
            }
        }
        throw lastError ?: IllegalStateException("内层 SIP IPsec 解密失败")
    }

    private fun deliverUdp(srcAddr: InetAddress, udpPkt: ByteArray, viaInnerIpsec: Boolean) {
        if (udpPkt.size < 8) return
        val srcPort = readUInt16(udpPkt, 0)
        val dstPort = readUInt16(udpPkt, 2)
        val udpLen = readUInt16(udpPkt, 4)
        val end = minOf(udpLen, udpPkt.size)
        if (end < 8) return
        val payload = udpPkt.copyOfRange(8, end)
        if (!viaInnerIpsec) {
            val mediaCb = mediaUdpListeners[dstPort]
            if (mediaCb != null) {
                mediaCb(srcAddr, srcPort, payload)
                return
            }
        }
        onUdpReceived?.invoke(srcPort, dstPort, payload, viaInnerIpsec)
    }

    private fun deliverTcp(tcpPkt: ByteArray, viaInnerIpsec: Boolean) {
        if (tcpPkt.size < 20) return
        val srcPort = readUInt16(tcpPkt, 0)
        val dstPort = readUInt16(tcpPkt, 2)
        val peerSeq = readInt32(tcpPkt, 4).toLong() and 0xFFFFFFFFL
        val peerAck = readInt32(tcpPkt, 8).toLong() and 0xFFFFFFFFL
        val dataOffset = ((tcpPkt[12].toInt() ushr 4) and 0x0F) * 4
        val flags = tcpPkt[13].toInt() and 0xFF
        val payload = if (dataOffset in 20..tcpPkt.size) tcpPkt.copyOfRange(dataOffset, tcpPkt.size) else ByteArray(0)

        val key = "$dstPort:$srcPort"
        val conn = tcpConns[key]
        if (conn == null) {
            // 若服务端主动向 clientPortS 发起 TCP SYN（某些 IMS 通过 TCP 推送 MT SMS），自动接受建链！
            if ((flags and 0x02) != 0 && (flags and 0x10) == 0) {
                log("    [RX-TCP] 收到 P-CSCF 主动 TCP SYN ($srcPort -> $dstPort, innerIPsec=$viaInnerIpsec)，自动接受")
                val inConn = TcpConn(dstPort, srcPort, viaInnerIpsec).apply {
                    remoteSeq = (peerSeq + 1) and 0xFFFFFFFFL
                    connected = true
                }
                if (tcpConns.putIfAbsent(key, inConn) != null) return
                val synAck = buildTcpSegment(
                    srcPort = dstPort,
                    dstPort = srcPort,
                    seq = inConn.localSeq,
                    ack = inConn.remoteSeq,
                    flags = 0x12, // SYN + ACK
                    payload = ByteArray(0),
                    withMssOption = true
                )
                inConn.localSeq = (inConn.localSeq + 1) and 0xFFFFFFFFL
                sendTransportPacket(6, srcPort, synAck, viaInnerIpsec)
            }
            return
        }

        // RST
        if ((flags and 0x04) != 0) {
            log("    [RX-TCP] 收到 RST ($srcPort -> $dstPort)")
            conn.terminate()
            return
        }

        // SYN + ACK
        if ((flags and 0x12) == 0x12 && !conn.connected) {
            val expectedAck = (conn.localSeq + 1) and 0xFFFFFFFFL
            if (peerAck == expectedAck) {
                conn.localSeq = expectedAck
                conn.remoteSeq = (peerSeq + 1) and 0xFFFFFFFFL
                conn.connected = true
                conn.sendAck()
                conn.synLatch.countDown()
            }
            return
        }

        // 数据段
        if (payload.isNotEmpty()) {
            if (peerSeq == conn.remoteSeq) {
                conn.remoteSeq = (conn.remoteSeq + payload.size) and 0xFFFFFFFFL
                conn.sendAck()
                onTcpStreamData?.invoke(conn, payload)
            } else {
                // 重传或乱序，补发当前 ACK
                conn.sendAck()
            }
        }

        // FIN
        if ((flags and 0x01) != 0) {
            conn.remoteSeq = (conn.remoteSeq + 1) and 0xFFFFFFFFL
            try {
                conn.sendAck()
            } finally {
                conn.terminate()
            }
        }
    }

    // =========================================================================
    // 外层 ESP Tunnel Mode 加解密 (RFC 4303 / RFC 4106)
    // =========================================================================

    private fun wrapOuterEsp(innerIp: ByteArray, nextHeader: Int): ByteArray {
        val keys = live.childKeys
        val suite = keys.suite
        val seq = outerOutSeq.incrementAndGet()
        val header = ByteArray(8)
        System.arraycopy(keys.spiR, 0, header, 0, 4)
        writeInt32(header, 4, seq)

        return if (suite.isAead) {
            val plain = padEspPayload(innerIp, nextHeader, 4)
            val key = keys.encrI.copyOfRange(0, suite.encrKeyBytes)
            val salt = keys.encrI.copyOfRange(suite.encrKeyBytes, suite.encrKeyBytes + 4)
            val iv = ByteArray(8).also { IkeCrypto.random.nextBytes(it) }
            val nonce = ByteArray(12)
            System.arraycopy(salt, 0, nonce, 0, 4)
            System.arraycopy(iv, 0, nonce, 4, 8)

            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(header)
            val ctAndTag = cipher.doFinal(plain)

            val out = ByteArray(8 + 8 + ctAndTag.size)
            System.arraycopy(header, 0, out, 0, 8)
            System.arraycopy(iv, 0, out, 8, 8)
            System.arraycopy(ctAndTag, 0, out, 16, ctAndTag.size)
            out
        } else {
            val plain = padEspPayload(innerIp, nextHeader, 16)
            val iv = ByteArray(16).also { IkeCrypto.random.nextBytes(it) }
            val cipher = Cipher.getInstance("AES/CBC/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keys.encrI, "AES"), IvParameterSpec(iv))
            val ct = cipher.doFinal(plain)

            val icvLen = if (suite.integId == 0) 0 else IkeCrypto.integIcvLength(suite.integId)
            val bodyLen = 8 + 16 + ct.size
            val out = ByteArray(bodyLen + icvLen)
            System.arraycopy(header, 0, out, 0, 8)
            System.arraycopy(iv, 0, out, 8, 16)
            System.arraycopy(ct, 0, out, 24, ct.size)

            if (icvLen > 0) {
                val icv = IkeCrypto.computeIntegrityIcv(suite.integId, keys.integI, out.copyOfRange(0, bodyLen))
                System.arraycopy(icv, 0, out, bodyLen, icvLen)
            }
            out
        }
    }

    private fun unwrapOuterEsp(esp: ByteArray): Pair<Int, ByteArray> {
        val keys = live.childKeys
        val suite = keys.suite

        val plain = if (suite.isAead) {
            if (esp.size < 8 + 8 + 16 + 2) throw IllegalArgumentException("ESP GCM 包过短")
            val header = esp.copyOfRange(0, 8)
            val key = keys.encrR.copyOfRange(0, suite.encrKeyBytes)
            val salt = keys.encrR.copyOfRange(suite.encrKeyBytes, suite.encrKeyBytes + 4)
            val iv = esp.copyOfRange(8, 16)
            val nonce = ByteArray(12)
            System.arraycopy(salt, 0, nonce, 0, 4)
            System.arraycopy(iv, 0, nonce, 4, 8)

            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(header)
            cipher.doFinal(esp.copyOfRange(16, esp.size))
        } else {
            val icvLen = if (suite.integId == 0) 0 else IkeCrypto.integIcvLength(suite.integId)
            val bodyLen = esp.size - icvLen
            if (bodyLen <= 24) throw IllegalArgumentException("ESP CBC 包过短")
            if (icvLen > 0) {
                val expectedIcv = esp.copyOfRange(bodyLen, esp.size)
                val computedIcv = IkeCrypto.computeIntegrityIcv(suite.integId, keys.integR, esp.copyOfRange(0, bodyLen))
                if (!computedIcv.contentEquals(expectedIcv)) throw SecurityException("外层 ESP ICV 校验失败")
            }

            val iv = esp.copyOfRange(8, 24)
            val ct = esp.copyOfRange(24, bodyLen)
            val cipher = Cipher.getInstance("AES/CBC/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keys.encrR, "AES"), IvParameterSpec(iv))
            cipher.doFinal(ct)
        }
        return unpadEspPayload(plain)
    }

    // =========================================================================
    // 内层 SIP IPsec Transport Mode 加解密 (支持 UDP=17 与 TCP=6)
    // =========================================================================

    internal fun wrapInnerSipEsp(
        sa: InnerSipIpsecSa,
        spi: Long,
        seq: Int,
        transportBytes: ByteArray,
        nextHeader: Int
    ): ByteArray {
        val header = ByteArray(8)
        writeInt32(header, 0, spi.toInt())
        writeInt32(header, 4, seq)

        val encryptedBody = when (sa.ealg.lowercase()) {
            "null" -> padEspPayload(transportBytes, nextHeader, 4)
            "aes-cbc" -> {
                val plain = padEspPayload(transportBytes, nextHeader, 16)
                val iv = ByteArray(16).also { IkeCrypto.random.nextBytes(it) }
                val cipher = Cipher.getInstance("AES/CBC/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(sa.ck, "AES"), IvParameterSpec(iv))
                val ct = cipher.doFinal(plain)
                ByteArray(16 + ct.size).also {
                    System.arraycopy(iv, 0, it, 0, 16)
                    System.arraycopy(ct, 0, it, 16, ct.size)
                }
            }
            "des-ede3-cbc" -> {
                val plain = padEspPayload(transportBytes, nextHeader, 8)
                val key24 = ByteArray(24)
                System.arraycopy(sa.ck, 0, key24, 0, 16)
                System.arraycopy(sa.ck, 0, key24, 16, 8)
                val iv = ByteArray(8).also { IkeCrypto.random.nextBytes(it) }
                val cipher = Cipher.getInstance("DESede/CBC/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key24, "DESede"), IvParameterSpec(iv))
                val ct = cipher.doFinal(plain)
                ByteArray(8 + ct.size).also {
                    System.arraycopy(iv, 0, it, 0, 8)
                    System.arraycopy(ct, 0, it, 8, ct.size)
                }
            }
            else -> throw UnsupportedOperationException("不支持的内层 SIP ealg: ${sa.ealg}")
        }

        val macInput = ByteArray(8 + encryptedBody.size)
        System.arraycopy(header, 0, macInput, 0, 8)
        System.arraycopy(encryptedBody, 0, macInput, 8, encryptedBody.size)
        val icv = computeInnerSipIcv(sa, macInput)

        return ByteArray(macInput.size + icv.size).also {
            System.arraycopy(macInput, 0, it, 0, macInput.size)
            System.arraycopy(icv, 0, it, macInput.size, icv.size)
        }
    }

    private fun unwrapInnerSipEsp(sa: InnerSipIpsecSa, esp: ByteArray): Pair<Int, ByteArray> {
        val icvLen = 12
        if (esp.size <= 8 + icvLen) throw IllegalArgumentException("内层 SIP ESP 包过短")
        val bodyLen = esp.size - icvLen
        val expectedIcv = esp.copyOfRange(bodyLen, esp.size)
        val computedIcv = computeInnerSipIcv(sa, esp.copyOfRange(0, bodyLen))
        if (!computedIcv.contentEquals(expectedIcv)) throw SecurityException("内层 SIP ESP ICV 校验失败")

        val plain = when (sa.ealg.lowercase()) {
            "null" -> esp.copyOfRange(8, bodyLen)
            "aes-cbc" -> {
                val iv = esp.copyOfRange(8, 24)
                val ct = esp.copyOfRange(24, bodyLen)
                val cipher = Cipher.getInstance("AES/CBC/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(sa.ck, "AES"), IvParameterSpec(iv))
                cipher.doFinal(ct)
            }
            "des-ede3-cbc" -> {
                val key24 = ByteArray(24)
                System.arraycopy(sa.ck, 0, key24, 0, 16)
                System.arraycopy(sa.ck, 0, key24, 16, 8)
                val iv = esp.copyOfRange(8, 16)
                val ct = esp.copyOfRange(16, bodyLen)
                val cipher = Cipher.getInstance("DESede/CBC/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key24, "DESede"), IvParameterSpec(iv))
                cipher.doFinal(ct)
            }
            else -> throw UnsupportedOperationException("不支持的内层 SIP ealg: ${sa.ealg}")
        }
        return unpadEspPayload(plain)
    }

    private fun computeInnerSipIcv(sa: InnerSipIpsecSa, data: ByteArray): ByteArray {
        return when (sa.alg.lowercase()) {
            "hmac-md5-96" -> {
                val mac = Mac.getInstance("HmacMD5")
                mac.init(SecretKeySpec(sa.ik, "HmacMD5"))
                mac.doFinal(data).copyOfRange(0, 12)
            }
            else -> {
                val key20 = ByteArray(20)
                System.arraycopy(sa.ik, 0, key20, 0, minOf(sa.ik.size, 16))
                val mac = Mac.getInstance("HmacSHA1")
                mac.init(SecretKeySpec(key20, "HmacSHA1"))
                mac.doFinal(data).copyOfRange(0, 12)
            }
        }
    }

    private fun padEspPayload(data: ByteArray, nextHeader: Int, align: Int): ByteArray {
        val rem = (data.size + 2) % align
        val padLen = if (rem == 0) 0 else (align - rem)
        val out = ByteArray(data.size + padLen + 2)
        System.arraycopy(data, 0, out, 0, data.size)
        for (i in 0 until padLen) out[data.size + i] = (i + 1).toByte()
        out[out.size - 2] = padLen.toByte()
        out[out.size - 1] = nextHeader.toByte()
        return out
    }

    private fun unpadEspPayload(plain: ByteArray): Pair<Int, ByteArray> {
        if (plain.size < 2) throw IllegalArgumentException("ESP 明文过短")
        val nextHdr = plain[plain.size - 1].toInt() and 0xFF
        val padLen = plain[plain.size - 2].toInt() and 0xFF
        val dataLen = plain.size - 2 - padLen
        if (dataLen < 0) throw IllegalArgumentException("ESP 填充长度非法: $padLen")
        return nextHdr to plain.copyOfRange(0, dataLen)
    }

    // =========================================================================
    // IPv4 / IPv6 + UDP + TCP 封包与校验和
    // =========================================================================

    private fun wrapIpHeader(src: InetAddress, dst: InetAddress, protocol: Int, payload: ByteArray): ByteArray {
        return when {
            src is Inet4Address && dst is Inet4Address -> {
                val totalLen = 20 + payload.size
                val ip = ByteArray(totalLen)
                ip[0] = 0x45.toByte()
                ip[1] = 0x00
                writeUInt16(ip, 2, totalLen)
                writeUInt16(ip, 4, ip4IdCounter.incrementAndGet() and 0xFFFF)
                ip[6] = 0x00 // 允许必要时分片，避免 MTU 偏小环境黑洞
                ip[7] = 0x00
                ip[8] = 64.toByte()
                ip[9] = protocol.toByte()
                System.arraycopy(src.address, 0, ip, 12, 4)
                System.arraycopy(dst.address, 0, ip, 16, 4)
                writeUInt16(ip, 10, internetChecksum(ip, 20))
                System.arraycopy(payload, 0, ip, 20, payload.size)
                ip
            }
            src is Inet6Address && dst is Inet6Address -> {
                val ip = ByteArray(40 + payload.size)
                ip[0] = 0x60.toByte()
                writeUInt16(ip, 4, payload.size)
                ip[6] = protocol.toByte()
                ip[7] = 64.toByte()
                System.arraycopy(src.address, 0, ip, 8, 16)
                System.arraycopy(dst.address, 0, ip, 24, 16)
                System.arraycopy(payload, 0, ip, 40, payload.size)
                ip
            }
            else -> throw IllegalArgumentException("源/目标 IP 地址族不匹配")
        }
    }

    private fun buildUdpPacket(
        src: InetAddress,
        dst: InetAddress,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val udp = ByteArray(udpLen)
        writeUInt16(udp, 0, srcPort)
        writeUInt16(udp, 2, dstPort)
        writeUInt16(udp, 4, udpLen)
        System.arraycopy(payload, 0, udp, 8, payload.size)
        var csum = transportChecksum(src, dst, 17, udp)
        if (csum == 0) csum = 0xFFFF
        writeUInt16(udp, 6, csum)
        return udp
    }

    private fun buildTcpSegment(
        srcPort: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        payload: ByteArray,
        withMssOption: Boolean
    ): ByteArray {
        val hdrLen = if (withMssOption) 24 else 20
        val seg = ByteArray(hdrLen + payload.size)
        writeUInt16(seg, 0, srcPort)
        writeUInt16(seg, 2, dstPort)
        writeInt32(seg, 4, seq.toInt())
        writeInt32(seg, 8, ack.toInt())
        seg[12] = ((hdrLen / 4) shl 4).toByte()
        seg[13] = flags.toByte()
        writeUInt16(seg, 14, 32768) // Window
        if (withMssOption) {
            // MSS = 1220 bytes，确保 P-CSCF 返回的大 SIP 响应不会分片
            seg[20] = 0x02
            seg[21] = 0x04
            writeUInt16(seg, 22, 1220)
        }
        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, seg, hdrLen, payload.size)
        }
        val csum = transportChecksum(localIp, pcscfIp, 6, seg)
        writeUInt16(seg, 16, csum)
        return seg
    }

    private fun transportChecksum(src: InetAddress, dst: InetAddress, proto: Int, segment: ByteArray): Int {
        val pseudoLen = if (src is Inet6Address) 40 else 12
        val buf = ByteArray(pseudoLen + segment.size)
        if (src is Inet6Address) {
            System.arraycopy(src.address, 0, buf, 0, 16)
            System.arraycopy(dst.address, 0, buf, 16, 16)
            writeInt32(buf, 32, segment.size)
            buf[39] = proto.toByte()
        } else {
            System.arraycopy(src.address, 0, buf, 0, 4)
            System.arraycopy(dst.address, 0, buf, 4, 4)
            buf[9] = proto.toByte()
            writeUInt16(buf, 10, segment.size)
        }
        System.arraycopy(segment, 0, buf, pseudoLen, segment.size)
        return internetChecksum(buf, buf.size)
    }

    private fun internetChecksum(data: ByteArray, length: Int): Int {
        var sum = 0L
        var i = 0
        while (i + 1 < length) {
            val word = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < length) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun notifyTunnelBroken(reason: String) {
        if (userClosing.get() || !brokenNotified.compareAndSet(false, true)) return
        running.set(false)
        keepaliveThread?.interrupt()
        tcpConns.values.toList().forEach { it.terminate() }
        fragments.clear()
        clearInnerSipSa()
        try { live.socket.close() } catch (_: Exception) {}
        log("⚠️ $reason")
        if (!userClosing.get()) onTunnelBroken?.invoke(reason)
    }

    override fun close() {
        userClosing.set(true)
        if (!running.compareAndSet(true, false)) {
            tcpConns.values.toList().forEach { it.terminate() }
            fragments.clear()
            clearInnerSipSa()
            try { live.socket.close() } catch (_: Throwable) {}
            return
        }
        tcpConns.values.toList().forEach { try { it.close() } catch (_: Throwable) {} }
        fragments.clear()
        clearInnerSipSa()
        try {
            val delPayload = byteArrayOf(0, 0, 0, 8, 1, 0, 0, 0)
            val delPkt = IkeCrypto.buildEncryptedIkeMessage(
                keys = live.ikeKeys,
                spiI = live.spiI,
                spiR = live.spiR,
                exchangeType = 37,
                flags = 0x08,
                messageId = nextIkeMsgId.getAndIncrement(),
                firstInnerPayloadType = 42,
                innerPlaintext = delPayload
            )
            val wire = if (live.useNonEspMarkerForIke) {
                ByteArray(4 + delPkt.size).also { System.arraycopy(delPkt, 0, it, 4, delPkt.size) }
            } else {
                delPkt
            }
            sendRawWire(wire)
        } catch (_: Throwable) {
        }
        keepaliveThread?.interrupt()
        try { live.socket.close() } catch (_: Throwable) {}
    }

    private fun readUInt16(d: ByteArray, o: Int): Int =
        ((d[o].toInt() and 0xFF) shl 8) or (d[o + 1].toInt() and 0xFF)

    private fun writeUInt16(d: ByteArray, o: Int, v: Int) {
        d[o] = ((v ushr 8) and 0xFF).toByte()
        d[o + 1] = (v and 0xFF).toByte()
    }

    private fun readInt32(d: ByteArray, o: Int): Int =
        ((d[o].toInt() and 0xFF) shl 24) or
            ((d[o + 1].toInt() and 0xFF) shl 16) or
            ((d[o + 2].toInt() and 0xFF) shl 8) or
            (d[o + 3].toInt() and 0xFF)

    private fun writeInt32(d: ByteArray, o: Int, v: Int) {
        d[o] = ((v ushr 24) and 0xFF).toByte()
        d[o + 1] = ((v ushr 16) and 0xFF).toByte()
        d[o + 2] = ((v ushr 8) and 0xFF).toByte()
        d[o + 3] = (v and 0xFF).toByte()
    }
}
