package com.furwolf.openvowifi.ims

import com.furwolf.openvowifi.ike.IkeCrypto
import com.furwolf.openvowifi.ike.IkeV2EpdgClient
import com.furwolf.openvowifi.service.VoWiFiForegroundService
import com.furwolf.openvowifi.sim.SimProfileInfo
import com.furwolf.openvowifi.tunnel.EspTunnel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

class ImsSipCallAndSmsSignalingTest {

    /**
     * 搭建真实 EspTunnel + 本地回环 UDP 对端，用于捕获并解密客户端发出的每一条外层 ESP 中的 SIP UDP 报文
     */
    private class LoopbackSipHarness : AutoCloseable {
        val peerSocket = DatagramSocket()
        val sentSipMessages = CopyOnWriteArrayList<String>()
        val receivedSmsCount = AtomicInteger(0)
        val tunnel: EspTunnel
        val sip: ImsSipClient
        private val childKeys: IkeCrypto.ChildSaKeys
        @Volatile private var running = true
        private val rxThread: Thread

        init {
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
            childKeys = IkeCrypto.deriveChildSaKeys(
                ikeKeys, childSuite, ni, nr,
                spiI = byteArrayOf(0x11, 0x22, 0x33, 0x44),
                spiR = byteArrayOf(0x55, 0x66, 0x77, 0x88.toByte())
            )
            val live = IkeV2EpdgClient.LiveEpdgTunnel(
                socket = DatagramSocket(),
                remoteAddr = InetAddress.getByName("127.0.0.1"),
                remotePort = peerSocket.localPort,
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
            tunnel = EspTunnel(live, log = {})
            val profile = SimProfileInfo(
                readerName = "SIM1",
                imsi = "234150000000001",
                mcc = "234",
                mnc = "15",
                mncLength = 2
            )
            sip = ImsSipClient(
                tunnel = tunnel,
                usimClient = null,
                profile = profile,
                log = {},
                onSmsReceived = { receivedSmsCount.incrementAndGet() }
            )
            sip.markRegisteredForTest(true)
            sip.sipTimerT1Ms = 40L
            sip.sipTimerT2Ms = 160L
            sip.incomingAckTimeoutMs = 2000L

            peerSocket.soTimeout = 100
            rxThread = Thread({
                val buf = ByteArray(8192)
                while (running) {
                    try {
                        val dp = DatagramPacket(buf, buf.size)
                        peerSocket.receive(dp)
                        val raw = buf.copyOfRange(0, dp.length)
                        extractSipFromOutboundOuterEsp(raw)?.let { sentSipMessages.add(it) }
                    } catch (_: SocketTimeoutException) {
                    } catch (_: Throwable) {
                        if (!running) break
                    }
                }
            }, "Test-SipPeer").apply { isDaemon = true; start() }
        }

        private fun extractSipFromOutboundOuterEsp(esp: ByteArray): String? {
            if (esp.size < 4 + 4 + 16 + 16 + 16) return null
            // 外层 ESP 使用 childKeys.spiR + encrI + integI
            if (!esp.copyOfRange(0, 4).contentEquals(childKeys.spiR)) return null
            val icvLen = IkeCrypto.integIcvLength(childKeys.suite.integId)
            val bodyLen = esp.size - icvLen
            val iv = esp.copyOfRange(8, 24)
            val ct = esp.copyOfRange(24, bodyLen)
            val cipher = Cipher.getInstance("AES/CBC/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(childKeys.encrI, "AES"), IvParameterSpec(iv))
            val padded = cipher.doFinal(ct)
            val padLen = padded[padded.size - 2].toInt() and 0xFF
            val innerIp = padded.copyOfRange(0, padded.size - 2 - padLen)
            if (innerIp.size < 28) return null
            val ihl = (innerIp[0].toInt() and 0x0F) * 4
            if ((innerIp[9].toInt() and 0xFF) != 17) return null
            val udpStart = ihl
            val udpLen = ((innerIp[udpStart + 4].toInt() and 0xFF) shl 8) or (innerIp[udpStart + 5].toInt() and 0xFF)
            val sipBytes = innerIp.copyOfRange(udpStart + 8, minOf(udpStart + udpLen, innerIp.size))
            return String(sipBytes, Charsets.ISO_8859_1)
        }

        fun waitForMessages(minCount: Int, timeoutMs: Long = 1000L): List<String> {
            val deadline = System.currentTimeMillis() + timeoutMs
            while (System.currentTimeMillis() < deadline && sentSipMessages.size < minCount) {
                Thread.sleep(10)
            }
            return sentSipMessages.toList()
        }

        override fun close() {
            running = false
            try { sip.close() } catch (_: Throwable) {}
            try { tunnel.close() } catch (_: Throwable) {}
            try { peerSocket.close() } catch (_: Throwable) {}
            rxThread.join(500)
        }
    }

    private fun buildIncomingInvite(callId: String, cseq: Int = 1): ByteArray {
        val sdp = "v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
        val sip = "INVITE sip:user@10.0.0.2:31001 SIP/2.0\r\n" +
            "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-inv-$callId\r\n" +
            "From: <sip:+447700900001@ims.example>;tag=rem-$callId\r\n" +
            "To: <sip:user@ims.example>\r\n" +
            "Call-ID: $callId\r\n" +
            "CSeq: $cseq INVITE\r\n" +
            "Contact: <sip:+447700900001@10.0.0.1:5060>\r\n" +
            "Content-Type: application/sdp\r\n" +
            "Content-Length: ${sdp.length}\r\n\r\n$sdp"
        return sip.toByteArray(Charsets.UTF_8)
    }

    @Test
    fun duplicateIncomingInvite_resends180And200InsteadOf486() {
        LoopbackSipHarness().use { h ->
            val inv1 = buildIncomingInvite("call-dup-1", cseq = 1)
            h.sip.handleSipPacket(inv1, fromTcpConn = null, udpSrcPort = 5060, udpDstPort = 31001, viaInnerIpsec = false)
            val initial = h.waitForMessages(2)
            assertTrue(initial.any { it.startsWith("SIP/2.0 100 Trying") })
            assertTrue(initial.any { it.startsWith("SIP/2.0 180 Ringing") })

            // 收到同一通来电的重传 INVITE -> 应重发 180 Ringing，绝不回 486
            h.sentSipMessages.clear()
            h.sip.handleSipPacket(inv1, fromTcpConn = null, udpSrcPort = 5060, udpDstPort = 31001, viaInnerIpsec = false)
            val retrans = h.waitForMessages(1)
            assertTrue("重传 INVITE 应重发 180 Ringing，实际=$retrans", retrans.any { it.startsWith("SIP/2.0 180 Ringing") })
            assertFalse("重传 INVITE 不应误回 486", retrans.any { it.startsWith("SIP/2.0 486") })

            // 收到另一通不同 Call-ID 的新来电 -> 正常回 486 Busy Here
            h.sentSipMessages.clear()
            val invOther = buildIncomingInvite("call-other-2", cseq = 1)
            h.sip.handleSipPacket(invOther, fromTcpConn = null, udpSrcPort = 5060, udpDstPort = 31001, viaInnerIpsec = false)
            val busy = h.waitForMessages(1)
            assertTrue("另一通来电正忙时应回 486", busy.any { it.startsWith("SIP/2.0 486 Busy Here") })

            // 接听后若再收到原 INVITE 重传 -> 应重发缓存的 200 OK
            h.sentSipMessages.clear()
            assertTrue(h.sip.answerIncomingCall(expectedCallId = "call-dup-1") { null })
            h.waitForMessages(1)
            // 先喂 ACK 停止定时重传，再单独测重传 INVITE
            val ack = ("ACK sip:user@10.0.0.2:31001 SIP/2.0\r\n" +
                "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-ack1\r\n" +
                "From: <sip:+447700900001@ims.example>;tag=rem-call-dup-1\r\n" +
                "To: <sip:user@ims.example>;tag=local\r\n" +
                "Call-ID: call-dup-1\r\n" +
                "CSeq: 1 ACK\r\n" +
                "Content-Length: 0\r\n\r\n").toByteArray(Charsets.UTF_8)
            h.sip.handleSipPacket(ack, null, 5060, 31001, false)
            Thread.sleep(60)
            h.sentSipMessages.clear()

            h.sip.handleSipPacket(inv1, null, 5060, 31001, false)
            val retrans200 = h.waitForMessages(1)
            assertTrue("已接听来电收到重传 INVITE 应重发 200 OK", retrans200.any { it.startsWith("SIP/2.0 200 OK") })
        }
    }

    @Test
    fun incomingCall200Ok_retransmitsByRfc3261AndStopsOnAck() {
        LoopbackSipHarness().use { h ->
            val inv = buildIncomingInvite("call-retrans-200", cseq = 1)
            h.sip.handleSipPacket(inv, null, 5060, 31001, false)
            h.waitForMessages(2)
            h.sentSipMessages.clear()

            assertTrue(h.sip.answerIncomingCall(expectedCallId = "call-retrans-200") { null })
            // T1=40ms, T2=160ms -> 220ms 内至少发出首次 + 2 次重传 (>=3)
            val msgs = h.waitForMessages(3, timeoutMs = 400L)
            val okCount = msgs.count { it.startsWith("SIP/2.0 200 OK") }
            assertTrue("未收到 ACK 前应持续重传 200 OK，实际次数=$okCount", okCount >= 3)

            // 收到 ACK 后停止重传
            val ack = ("ACK sip:user@10.0.0.2:31001 SIP/2.0\r\n" +
                "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-ack2\r\n" +
                "From: <sip:+447700900001@ims.example>;tag=rem-call-retrans-200\r\n" +
                "To: <sip:user@ims.example>;tag=local\r\n" +
                "Call-ID: call-retrans-200\r\n" +
                "CSeq: 1 ACK\r\n" +
                "Content-Length: 0\r\n\r\n").toByteArray(Charsets.UTF_8)
            h.sip.handleSipPacket(ack, null, 5060, 31001, false)
            Thread.sleep(60)
            h.sentSipMessages.clear()
            Thread.sleep(220)
            assertEquals("收到 ACK 后不应再重传 200 OK", 0, h.sentSipMessages.count { it.startsWith("SIP/2.0 200 OK") })
        }
    }

    @Test
    fun outgoingCancelBefore1xx_waitsForProvisionalThenSendsCancel() {
        LoopbackSipHarness().use { h ->
            assertTrue(h.sip.placeCall("+447700900002") { null })
            val inviteList = h.waitForMessages(1)
            val inviteText = inviteList.first()
            val callId = Regex("""Call-ID:\s*(\S+)""").find(inviteText)!!.groupValues[1]
            val cseq = Regex("""CSeq:\s*(\d+)\s+INVITE""").find(inviteText)!!.groupValues[1]
            h.sentSipMessages.clear()

            // 未收到任何 1xx 就取消：此时不应提前发 CANCEL
            h.sip.hangupOrRejectCall()
            Thread.sleep(80)
            assertFalse("收到首个 1xx 前不应提前发 CANCEL", h.sentSipMessages.any { it.startsWith("CANCEL ") })

            // 随后收到带 Record-Route 的 180 Ringing -> 应立即补发 CANCEL，且 CANCEL 须保留初始 inviteRoutes
            val ringing = ("SIP/2.0 180 Ringing\r\n" +
                "Via: SIP/2.0/UDP 10.0.0.2:31000;branch=z9hG4bK-x\r\n" +
                "Record-Route: <sip:extra-proxy.ims.example;lr>\r\n" +
                "From: <sip:user@ims.example>;tag=a\r\n" +
                "To: <sip:+447700900002@ims.example>;tag=peer180\r\n" +
                "Call-ID: $callId\r\n" +
                "CSeq: $cseq INVITE\r\n" +
                "Content-Length: 0\r\n\r\n").toByteArray(Charsets.UTF_8)
            h.sip.handleSipPacket(ringing, null, 5060, 31000, false)
            val after180 = h.waitForMessages(1)
            val cancelMsg = after180.firstOrNull { it.startsWith("CANCEL ") }
            assertNotNull("收到首个 1xx 后应立即补发 CANCEL，实际=$after180", cancelMsg)
            assertFalse("CANCEL 不应混入 180 的 Record-Route", cancelMsg!!.contains("extra-proxy.ims.example"))
        }
    }

    @Test
    fun outgoingCancelRacingWith200Ok_sendsAckAndBye() {
        LoopbackSipHarness().use { h ->
            assertTrue(h.sip.placeCall("+447700900003") { null })
            val inviteText = h.waitForMessages(1).first()
            val callId = Regex("""Call-ID:\s*(\S+)""").find(inviteText)!!.groupValues[1]
            val cseq = Regex("""CSeq:\s*(\d+)\s+INVITE""").find(inviteText)!!.groupValues[1]
            h.sentSipMessages.clear()

            // 未收到 1xx 时点击取消
            h.sip.hangupOrRejectCall()
            Thread.sleep(60)
            assertEquals(0, h.sentSipMessages.size)

            // 此时撞上远端并发发出的 200 OK -> 必须补发 ACK + BYE
            val ok200 = ("SIP/2.0 200 OK\r\n" +
                "Via: SIP/2.0/UDP 10.0.0.2:31000;branch=z9hG4bK-x\r\n" +
                "From: <sip:user@ims.example>;tag=a\r\n" +
                "To: <sip:+447700900003@ims.example>;tag=peer200\r\n" +
                "Call-ID: $callId\r\n" +
                "CSeq: $cseq INVITE\r\n" +
                "Contact: <sip:+447700900003@10.0.0.1:5060>\r\n" +
                "Content-Length: 0\r\n\r\n").toByteArray(Charsets.UTF_8)
            h.sip.handleSipPacket(ok200, null, 5060, 31000, false)

            val cleanup = h.waitForMessages(2)
            assertTrue("取消撞上 200 OK 必须补发 ACK，实际=$cleanup", cleanup.any { it.startsWith("ACK ") })
            assertTrue("取消撞上 200 OK 必须紧接着发 BYE，实际=$cleanup", cleanup.any { it.startsWith("BYE ") })
        }
    }

    @Test
    fun callIdIsolation_preventsStaleNotificationFromAnsweringOrRejectingNewerCall() {
        LoopbackSipHarness().use { h ->
            val inv = buildIncomingInvite("call-current-99", cseq = 1)
            h.sip.handleSipPacket(inv, null, 5060, 31001, false)
            h.waitForMessages(2)
            h.sentSipMessages.clear()

            val active = h.sip.getActiveCallInfo()
            assertNotNull(active)
            assertFalse(VoWiFiForegroundService.isIncomingCallActionValid(active, "call-stale-1"))
            assertTrue(VoWiFiForegroundService.isIncomingCallActionValid(active, "call-current-99"))

            // 用过期 Call-ID 尝试接听或拒接 -> 必须被忽略，当前来电保持响铃
            assertFalse(h.sip.answerIncomingCall(expectedCallId = "call-stale-1") { null })
            assertFalse(h.sip.rejectIncomingCall(expectedCallId = "call-stale-1"))
            assertEquals(ImsSipClient.CallState.INCOMING_RINGING, h.sip.getActiveCallInfo()?.state)

            // 用正确 Call-ID 拒接 -> 成功发送 603 Decline
            assertTrue(h.sip.rejectIncomingCall(expectedCallId = "call-current-99"))
            val rej = h.waitForMessages(1)
            assertTrue(rej.any { it.startsWith("SIP/2.0 603 Decline") })
        }
    }

    @Test
    fun corruptedIncomingSms_repliesRpError96AndSkipsDelivery() {
        LoopbackSipHarness().use { h ->
            // 构造一条奇数长度 UCS-2 损坏短信 RP-DATA (RP-MR = 0x33)
            val badTpdu = byteArrayOf(
                0x04, 0x04, 0x81.toByte(), 0x21, 0x43, 0x00, 0x08,
                0x62, 0x21, 0x82.toByte(), 0x12, 0x00, 0x00, 0x00,
                0x05, 0x00, 0x41, 0x00, 0x42, 0x00
            )
            val badRpData = ByteArrayOutputStream().apply {
                write(0x01); write(0x33)
                write(0x03); write(0x91); write(0x44); write(0x07)
                write(0x00)
                write(badTpdu.size)
                write(badTpdu)
            }.toByteArray()

            val header = ("MESSAGE sip:user@10.0.0.2:31001 SIP/2.0\r\n" +
                "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-sms1\r\n" +
                "From: <sip:+447785016005@ims.example>;tag=smsc1\r\n" +
                "To: <sip:user@ims.example>\r\n" +
                "Call-ID: sms-bad-1\r\n" +
                "CSeq: 1 MESSAGE\r\n" +
                "Content-Type: application/vnd.3gpp.sms\r\n" +
                "Content-Length: ${badRpData.size}\r\n\r\n").toByteArray(Charsets.UTF_8)

            val sipMsg = header + badRpData
            h.sip.handleSipPacket(sipMsg, null, 5060, 31001, false)

            // 等待 SIP 200 OK 和后台线程发出的 RP-ERROR MESSAGE
            val out = h.waitForMessages(2, timeoutMs = 1500L)
            assertEquals("损坏短信绝对不能回调入库", 0, h.receivedSmsCount.get())
            assertTrue(out.any { it.startsWith("SIP/2.0 200 OK") })

            val rpErrorMsg = out.firstOrNull { it.startsWith("MESSAGE ") }
            assertNotNull("损坏短信应主动回复携带 RP-ERROR 的 SIP MESSAGE", rpErrorMsg)
            val bodyIdx = rpErrorMsg!!.indexOf("\r\n\r\n")
            val rpBody = rpErrorMsg.substring(bodyIdx + 4).toByteArray(Charsets.ISO_8859_1)
            assertEquals(0x04, rpBody[0].toInt() and 0xFF) // RP-ERROR
            assertEquals(0x33, rpBody[1].toInt() and 0xFF) // RP-MR
            assertEquals(0x01, rpBody[2].toInt() and 0xFF) // Cause len
            assertEquals(96, rpBody[3].toInt() and 0x7F)   // Cause 96
        }
    }

    @Test
    fun incomingCall200OkAckTimeout_automaticallyTerminatesCallAndSendsBye() {
        LoopbackSipHarness().use { h ->
            h.sip.incomingAckTimeoutMs = 150L
            val inv = buildIncomingInvite("call-ack-timeout", cseq = 1)
            h.sip.handleSipPacket(inv, null, 5060, 31001, false)
            h.waitForMessages(2)
            h.sentSipMessages.clear()

            assertTrue(h.sip.answerIncomingCall(expectedCallId = "call-ack-timeout") { null })
            val deadline = System.currentTimeMillis() + 800L
            while (System.currentTimeMillis() < deadline && h.sip.getActiveCallInfo() != null) {
                Thread.sleep(15)
            }
            assertEquals("ACK 超时后应自动清空活跃通话释放麦克风", null, h.sip.getActiveCallInfo())
            val sent = h.waitForMessages(2, timeoutMs = 400L)
            assertTrue("ACK 超时终止应发送 BYE，实际=$sent", sent.any { it.startsWith("BYE ") })
        }
    }

    @Test
    fun closeDuringActiveCall_stillTransmitsByeBeforeShuttingDownTxExecutor() {
        LoopbackSipHarness().use { h ->
            val inv = buildIncomingInvite("call-close-bye", cseq = 1)
            h.sip.handleSipPacket(inv, null, 5060, 31001, false)
            h.waitForMessages(2)
            assertTrue(h.sip.answerIncomingCall(expectedCallId = "call-close-bye") { null })
            h.waitForMessages(3)
            h.sentSipMessages.clear()

            h.sip.close()
            val sent = h.waitForMessages(1, timeoutMs = 500L)
            assertTrue("close() 期间必须先发出 BYE 再关闭执行器，实际=$sent", sent.any { it.startsWith("BYE ") })
        }
    }

    @Test
    fun reconnectBackoffSchedule_respectsBounds() {
        assertEquals(3L, VoWiFiForegroundService.computeReconnectBackoffSec(1))
        assertEquals(6L, VoWiFiForegroundService.computeReconnectBackoffSec(2))
        assertEquals(12L, VoWiFiForegroundService.computeReconnectBackoffSec(3))
        assertEquals(24L, VoWiFiForegroundService.computeReconnectBackoffSec(4))
        assertEquals(30L, VoWiFiForegroundService.computeReconnectBackoffSec(5))
        assertEquals(30L, VoWiFiForegroundService.computeReconnectBackoffSec(10))
    }
}
