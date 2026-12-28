package com.furwolf.openvowifi.tunnel

import com.furwolf.openvowifi.ike.IkeCrypto
import com.furwolf.openvowifi.ike.IkeV2EpdgClient
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketException
import java.util.concurrent.atomic.AtomicReference

class EspTunnelFragmentAndSaTest {

    private fun buildIpv4Packet(
        src: ByteArray,
        dst: ByteArray,
        proto: Int,
        id: Int,
        fragOffsetBytes: Int,
        moreFragments: Boolean,
        payload: ByteArray
    ): ByteArray {
        val totalLen = 20 + payload.size
        val pkt = ByteArray(totalLen)
        pkt[0] = 0x45
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[4] = ((id ushr 8) and 0xFF).toByte()
        pkt[5] = (id and 0xFF).toByte()
        val flagsAndOff = (if (moreFragments) 0x2000 else 0) or ((fragOffsetBytes / 8) and 0x1FFF)
        pkt[6] = ((flagsAndOff ushr 8) and 0xFF).toByte()
        pkt[7] = (flagsAndOff and 0xFF).toByte()
        pkt[8] = 64
        pkt[9] = proto.toByte()
        System.arraycopy(src, 0, pkt, 12, 4)
        System.arraycopy(dst, 0, pkt, 16, 4)
        System.arraycopy(payload, 0, pkt, 20, payload.size)
        return pkt
    }

    private fun buildIpv6Fragment(
        src: ByteArray,
        dst: ByteArray,
        innerProto: Int,
        id: Int,
        fragOffsetBytes: Int,
        moreFragments: Boolean,
        payload: ByteArray
    ): ByteArray {
        val payloadLen = 8 + payload.size
        val pkt = ByteArray(40 + payloadLen)
        pkt[0] = 0x60
        pkt[4] = ((payloadLen ushr 8) and 0xFF).toByte()
        pkt[5] = (payloadLen and 0xFF).toByte()
        pkt[6] = 44 // Fragment Header
        pkt[7] = 64
        System.arraycopy(src, 0, pkt, 8, 16)
        System.arraycopy(dst, 0, pkt, 24, 16)
        // Fragment Header
        pkt[40] = innerProto.toByte()
        val offAndFlags = (fragOffsetBytes and 0xFFF8) or (if (moreFragments) 1 else 0)
        pkt[42] = ((offAndFlags ushr 8) and 0xFF).toByte()
        pkt[43] = (offAndFlags and 0xFF).toByte()
        pkt[44] = ((id ushr 24) and 0xFF).toByte()
        pkt[45] = ((id ushr 16) and 0xFF).toByte()
        pkt[46] = ((id ushr 8) and 0xFF).toByte()
        pkt[47] = (id and 0xFF).toByte()
        System.arraycopy(payload, 0, pkt, 48, payload.size)
        return pkt
    }

    private fun buildUdp(srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
        val len = 8 + payload.size
        val out = ByteArray(len)
        out[0] = ((srcPort ushr 8) and 0xFF).toByte()
        out[1] = (srcPort and 0xFF).toByte()
        out[2] = ((dstPort ushr 8) and 0xFF).toByte()
        out[3] = (dstPort and 0xFF).toByte()
        out[4] = ((len ushr 8) and 0xFF).toByte()
        out[5] = (len and 0xFF).toByte()
        System.arraycopy(payload, 0, out, 8, payload.size)
        return out
    }

    private fun createDummyTunnel(peerPort: Int = 45000): Pair<EspTunnel, IkeCrypto.IkeSaKeys> {
        val suite = IkeCrypto.NegotiatedIkeSuite(
            IkeCrypto.ENCR_AES_CBC, 128,
            IkeCrypto.PRF_HMAC_SHA2_256,
            IkeCrypto.INTEG_AUTH_HMAC_SHA2_256_128,
            IkeCrypto.DH_GROUP_14
        )
        val ni = ByteArray(32) { 1 }
        val nr = ByteArray(32) { 2 }
        val secret = ByteArray(32) { 3 }
        val spiI = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
        val spiR = byteArrayOf(8, 7, 6, 5, 4, 3, 2, 1)
        val ikeKeys = IkeCrypto.deriveIkeSaKeys(suite, ni, nr, secret, spiI, spiR)
        val childSuite = IkeCrypto.NegotiatedChildSuite(IkeCrypto.ENCR_AES_CBC, 128, IkeCrypto.INTEG_AUTH_HMAC_SHA2_256_128)
        val childKeys = IkeCrypto.deriveChildSaKeys(
            ikeKeys, childSuite, ni, nr,
            spiI = byteArrayOf(0x11, 0x22, 0x33, 0x44),
            spiR = byteArrayOf(0x55, 0x66, 0x77, 0x88.toByte())
        )
        val live = IkeV2EpdgClient.LiveEpdgTunnel(
            socket = DatagramSocket(),
            remoteAddr = InetAddress.getByName("127.0.0.1"),
            remotePort = peerPort,
            useNonEspMarkerForIke = true,
            spiI = spiI,
            spiR = spiR,
            ikeKeys = ikeKeys,
            childKeys = childKeys,
            nextIkeMsgId = 5,
            internalIpv4 = listOf("10.0.0.2"),
            internalIpv6 = emptyList(),
            pcscfIpv4 = listOf("10.0.0.1"),
            pcscfIpv6 = emptyList()
        )
        val serverSendKeys = ikeKeys.copy(
            skAi = ikeKeys.skAr,
            skAr = ikeKeys.skAi,
            skEi = ikeKeys.skEr,
            skEr = ikeKeys.skEi
        )
        return EspTunnel(live, log = {}) to serverSendKeys
    }

    @Test
    fun ipv4FragmentedInnerSipEsp_reassemblesAndDecryptsLargeInviteWithoutIcvFailure() {
        val (tunnel, _) = createDummyTunnel()
        try {
            val sa = EspTunnel.InnerSipIpsecSa(
                alg = "hmac-sha-1-96",
                ealg = "aes-cbc",
                ik = ByteArray(16) { (it + 10).toByte() },
                ck = ByteArray(16) { (it + 30).toByte() },
                clientSpiC = 0x10001L,
                clientSpiS = 0x10002L,
                serverSpiC = 0x20001L,
                serverSpiS = 0x20002L,
                clientPortC = 31000,
                clientPortS = 31001,
                serverPortC = 5060,
                serverPortS = 5061
            )
            tunnel.installInnerSipSa(sa, nowMs = 1_000L)

            val receivedSip = AtomicReference<ByteArray?>(null)
            tunnel.onUdpReceived = { _, _, payload, viaInnerIpsec ->
                if (viaInnerIpsec) receivedSip.set(payload)
            }

            // 构造 >1500B 的大号 SIP INVITE + SDP
            val largeInvite = ("INVITE sip:user@ims.example SIP/2.0\r\n" +
                "Call-ID: big-invite-1\r\n" +
                "X-Pad: " + "A".repeat(1500) + "\r\n\r\n").toByteArray(Charsets.UTF_8)
            val udp = buildUdp(srcPort = 5061, dstPort = 31001, payload = largeInvite)
            val fullEsp = tunnel.wrapInnerSipEsp(sa, sa.clientSpiS, seq = 1, transportBytes = udp, nextHeader = 17)
            assertTrue(fullEsp.size > 1400)

            val srcIp = byteArrayOf(10, 0, 0, 1)
            val dstIp = byteArrayOf(10, 0, 0, 2)
            val splitAt = 1360 // 8 的整数倍
            val frag1 = buildIpv4Packet(srcIp, dstIp, proto = 50, id = 0x4242, fragOffsetBytes = 0, moreFragments = true, payload = fullEsp.copyOfRange(0, splitAt))
            val frag2 = buildIpv4Packet(srcIp, dstIp, proto = 50, id = 0x4242, fragOffsetBytes = splitAt, moreFragments = false, payload = fullEsp.copyOfRange(splitAt, fullEsp.size))

            // 乱序 + 重复分片：先喂 frag2，再重复喂 frag2，最后喂 frag1
            tunnel.handleInnerIpPacket(frag2, nowNanos = 1_100_000_000L)
            assertNull(receivedSip.get())
            tunnel.handleInnerIpPacket(frag2, nowNanos = 1_110_000_000L)
            assertNull(receivedSip.get())
            tunnel.handleInnerIpPacket(frag1, nowNanos = 1_120_000_000L)

            assertNotNull(receivedSip.get())
            assertArrayEquals(largeInvite, receivedSip.get())
        } finally {
            tunnel.close()
        }
    }

    @Test
    fun fragmentReassembler_clearsOnOverlapOrTotalLengthConflictAndExpiresOldEntries() {
        val reassembler = InnerIpFragmentReassembler(timeoutMs = 1_000L)
        val src = byteArrayOf(10, 0, 0, 1)
        val dst = byteArrayOf(10, 0, 0, 2)

        // 1. 错位重叠分片 -> 清空队列
        val f1 = buildIpv4Packet(src, dst, proto = 17, id = 1, fragOffsetBytes = 0, moreFragments = true, payload = ByteArray(16) { 1 })
        val overlap = buildIpv4Packet(src, dst, proto = 17, id = 1, fragOffsetBytes = 8, moreFragments = false, payload = ByteArray(16) { 2 })
        assertNull(reassembler.process(f1, nowNanos = 100_000_000L))
        assertEquals(1, reassembler.activeEntryCount())
        assertNull(reassembler.process(overlap, nowNanos = 110_000_000L))
        assertEquals(0, reassembler.activeEntryCount())

        // 2. 总长冲突 -> 清空队列
        val tail1 = buildIpv4Packet(src, dst, proto = 17, id = 2, fragOffsetBytes = 16, moreFragments = false, payload = ByteArray(8) { 3 })
        val tailConflict = buildIpv4Packet(src, dst, proto = 17, id = 2, fragOffsetBytes = 24, moreFragments = false, payload = ByteArray(8) { 4 })
        assertNull(reassembler.process(tail1, nowNanos = 200_000_000L))
        assertEquals(1, reassembler.activeEntryCount())
        assertNull(reassembler.process(tailConflict, nowNanos = 210_000_000L))
        assertEquals(0, reassembler.activeEntryCount())

        // 3. 超时自动清理
        val stale = buildIpv4Packet(src, dst, proto = 17, id = 3, fragOffsetBytes = 0, moreFragments = true, payload = ByteArray(16) { 5 })
        assertNull(reassembler.process(stale, nowNanos = 300_000_000L))
        assertEquals(1, reassembler.activeEntryCount())
        val unfragmented = buildIpv4Packet(src, dst, proto = 17, id = 4, fragOffsetBytes = 0, moreFragments = false, payload = ByteArray(8) { 9 })
        assertNotNull(reassembler.process(unfragmented, nowNanos = 2_000_000_000L))
        assertEquals(0, reassembler.activeEntryCount())
    }

    @Test
    fun ipv6FragmentReassembly_reassemblesTwoFragments() {
        val reassembler = InnerIpFragmentReassembler()
        val src = InetAddress.getByName("2001:db8::1").address
        val dst = InetAddress.getByName("2001:db8::2").address
        val payload = ByteArray(40) { it.toByte() }

        val f1 = buildIpv6Fragment(src, dst, innerProto = 50, id = 99, fragOffsetBytes = 0, moreFragments = true, payload = payload.copyOfRange(0, 24))
        val f2 = buildIpv6Fragment(src, dst, innerProto = 50, id = 99, fragOffsetBytes = 24, moreFragments = false, payload = payload.copyOfRange(24, 40))

        assertNull(reassembler.process(f1, nowNanos = 100_000_000L))
        val assembled = reassembler.process(f2, nowNanos = 120_000_000L)
        assertNotNull(assembled)
        assertEquals(6, assembled!!.version)
        assertEquals(50, assembled.protocol)
        assertArrayEquals(payload, assembled.payload)
    }

    @Test
    fun dualGenerationInnerSipSa_acceptsOldSaDuringGracePeriodAndExpiresAfterward() {
        val (tunnel, _) = createDummyTunnel()
        try {
            val saOld = EspTunnel.InnerSipIpsecSa(
                alg = "hmac-sha-1-96",
                ealg = "aes-cbc",
                ik = ByteArray(16) { 1 },
                ck = ByteArray(16) { 2 },
                clientSpiC = 0x10001L,
                clientSpiS = 0x10002L,
                serverSpiC = 0x20001L,
                serverSpiS = 0x20002L,
                clientPortC = 31000,
                clientPortS = 31001,
                serverPortC = 5060,
                serverPortS = 5061
            )
            val saNew = saOld.copy(
                ik = ByteArray(16) { 3 },
                ck = ByteArray(16) { 4 },
                clientSpiC = 0x30001L,
                clientSpiS = 0x30002L,
                serverSpiC = 0x40001L,
                serverSpiS = 0x40002L
            )

            tunnel.installInnerSipSa(saOld, nowMs = 1_000L)
            tunnel.installInnerSipSa(saNew, nowMs = 2_000L, graceMs = 10_000L)

            val payloadOld = "OLD-SA-IN-FLIGHT".toByteArray()
            val payloadNew = "NEW-SA-PACKET".toByteArray()
            val espOld = tunnel.wrapInnerSipEsp(saOld, saOld.clientSpiS, seq = 1, transportBytes = payloadOld, nextHeader = 17)
            val espNew = tunnel.wrapInnerSipEsp(saNew, saNew.clientSpiS, seq = 1, transportBytes = payloadNew, nextHeader = 17)

            // 过渡期内（t=8000ms <= 12000ms）：新旧 SA 均按 SPI 正常解密
            val decOld = tunnel.unwrapInboundInnerSipEsp(espOld, nowMs = 8_000L)
            assertNotNull(decOld)
            assertArrayEquals(payloadOld, decOld!!.second)

            val decNew = tunnel.unwrapInboundInnerSipEsp(espNew, nowMs = 8_000L)
            assertNotNull(decNew)
            assertArrayEquals(payloadNew, decNew!!.second)

            // 超过过渡期（t=13000ms > 12000ms）：旧 SA 失效（SPI 不匹配返回 null），新 SA 仍正常
            assertNull("过渡期结束后旧 SA 应失效", tunnel.unwrapInboundInnerSipEsp(espOld, nowMs = 13_000L))
            assertArrayEquals(payloadNew, tunnel.unwrapInboundInnerSipEsp(espNew, nowMs = 13_000L)!!.second)
        } finally {
            tunnel.close()
        }
    }

    @Test
    fun tunnelBrokenDetection_classifiesFatalSocketErrorsAndConsecutiveIoErrors() {
        assertTrue(EspTunnel.shouldNotifyTunnelBroken(SocketException("Socket closed"), socketClosed = false, consecutiveIoErrors = 1))
        assertTrue(EspTunnel.shouldNotifyTunnelBroken(SocketException("recvfrom failed: EBADF"), socketClosed = false, consecutiveIoErrors = 1))
        assertTrue(EspTunnel.shouldNotifyTunnelBroken(SocketException("recvfrom failed: ECONNABORTED"), socketClosed = false, consecutiveIoErrors = 1))
        assertTrue(EspTunnel.shouldNotifyTunnelBroken(IOException("any"), socketClosed = true, consecutiveIoErrors = 1))

        // 瞬时通用 IOException 容忍前 2 次，连续 3 次立刻触发断线回调
        val transient = IOException("temporary recv glitch")
        assertFalse(EspTunnel.shouldNotifyTunnelBroken(transient, socketClosed = false, consecutiveIoErrors = 1))
        assertFalse(EspTunnel.shouldNotifyTunnelBroken(transient, socketClosed = false, consecutiveIoErrors = 2))
        assertTrue(EspTunnel.shouldNotifyTunnelBroken(transient, socketClosed = false, consecutiveIoErrors = 3))
    }

    @Test
    fun incomingIkeDelete_ignoresPlaintextAndDetectsNotifyPlusDeleteChain() {
        val peerSocket = DatagramSocket()
        val (tunnel, serverSendKeys) = createDummyTunnel(peerPort = peerSocket.localPort)
        try {
            val brokenReason = AtomicReference<String?>(null)
            tunnel.onTunnelBroken = { brokenReason.set(it) }

            // 1. 未加密明文 INFORMATIONAL DELETE -> 必须忽略，不触发断线
            val plainDel = ByteArray(36)
            IkeCrypto.writeIkeHeader(
                plainDel,
                byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8),
                byteArrayOf(8, 7, 6, 5, 4, 3, 2, 1),
                nextPayload = 42,
                exchangeType = 37,
                flags = 0x00,
                messageId = 1,
                totalLength = 36
            )
            tunnel.handleIncomingIkeControl(plainDel)
            assertNull("未加密明文 DELETE 不应触发断线", brokenReason.get())

            // 2. 加密 INFORMATIONAL 含 Notify(41) + DELETE(42, proto=3 ESP) 载荷链 -> 必须检测并触发 onTunnelBroken
            val notifyPl = byteArrayOf(42, 0, 0, 8, 0, 0, 0, 0)
            val deletePl = byteArrayOf(0, 0, 0, 8, 3, 0, 0, 0)
            val delIkePkt = IkeCrypto.buildEncryptedIkeMessage(
                keys = serverSendKeys,
                spiI = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8),
                spiR = byteArrayOf(8, 7, 6, 5, 4, 3, 2, 1),
                exchangeType = 37,
                flags = 0x00,
                messageId = 2,
                firstInnerPayloadType = 41, // PL_NOTIFY -> PL_DELETE
                innerPlaintext = notifyPl + deletePl
            )

            tunnel.handleIncomingIkeControl(delIkePkt)
            assertNotNull("收到加密 DELETE 必须触发 onTunnelBroken", brokenReason.get())
            assertTrue(brokenReason.get()!!.contains("DELETE"))
        } finally {
            tunnel.close()
            peerSocket.close()
        }
    }
}
