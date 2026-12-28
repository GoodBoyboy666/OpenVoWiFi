package com.furwolf.openvowifi.ims

import com.furwolf.openvowifi.ike.IkeCrypto
import com.furwolf.openvowifi.ike.IkeV2EpdgClient
import com.furwolf.openvowifi.sim.SimProfileInfo
import com.furwolf.openvowifi.tunnel.EspTunnel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

class PaniHeaderAndMccTest {

    private fun createClient(mcc: String, peerPort: Int = 45000): Triple<ImsSipClient, EspTunnel, IkeCrypto.ChildSaKeys> {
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
        val tunnel = EspTunnel(live, log = {})
        val profile = SimProfileInfo(
            readerName = "SIM1",
            imsi = "${mcc}150000000001",
            mcc = mcc,
            mnc = "15",
            mncLength = 2
        )
        val sip = ImsSipClient(
            tunnel = tunnel,
            usimClient = null,
            profile = profile,
            log = {},
            onSmsReceived = {}
        )
        return Triple(sip, tunnel, childKeys)
    }

    private fun extractSipFromOutboundOuterEsp(esp: ByteArray, childKeys: IkeCrypto.ChildSaKeys): String? {
        if (esp.size < 4 + 4 + 16 + 16 + 16) return null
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
        val udpLen = ((innerIp[ihl + 4].toInt() and 0xFF) shl 8) or (innerIp[ihl + 5].toInt() and 0xFF)
        val sipBytes = innerIp.copyOfRange(ihl + 8, minOf(ihl + udpLen, innerIp.size))
        return String(sipBytes, Charsets.UTF_8)
    }

    @Test
    fun mccCountryMap_resolvesKnownMultiMccAndRejectsUnknown() {
        assertEquals("GB", MccCountryMap.resolveIsoCountry("234"))
        assertEquals("GB", MccCountryMap.resolveIsoCountry("235"))
        assertEquals("DE", MccCountryMap.resolveIsoCountry(" 262 "))
        assertEquals("US", MccCountryMap.resolveIsoCountry("310"))
        assertEquals("US", MccCountryMap.resolveIsoCountry("316"))
        assertEquals("CN", MccCountryMap.resolveIsoCountry("460"))
        assertEquals("CN", MccCountryMap.resolveIsoCountry("461"))
        assertEquals("HK", MccCountryMap.resolveIsoCountry("454"))
        assertEquals("JP", MccCountryMap.resolveIsoCountry("440"))

        assertNull(MccCountryMap.resolveIsoCountry(null))
        assertNull(MccCountryMap.resolveIsoCountry(""))
        assertNull(MccCountryMap.resolveIsoCountry("000"))
        assertNull(MccCountryMap.resolveIsoCountry("999"))
    }

    @Test
    fun generatedMac_isValidLocallyAdministeredUnicastAndNeverAllZeros() {
        val (sip, tunnel, _) = createClient("234")
        try {
            val hexRegex = Regex("^[0-9a-f]{12}$")
            repeat(1000) {
                val mac = sip.generateLocallyAdministeredUnicastMac()
                assertTrue("MAC 必须为 12 位小写十六进制: $mac", hexRegex.matches(mac))
                assertNotEquals("000000000000", mac)
                val firstByte = mac.substring(0, 2).toInt(16)
                assertEquals("MAC 必须是单播地址 (bit0=0): $mac", 0, firstByte and 0x01)
                assertEquals("MAC 必须是本地管理地址 (bit1=1): $mac", 0x02, firstByte and 0x02)
            }
        } finally {
            sip.close()
            tunnel.close()
        }
    }

    @Test
    fun paniHeader_includesCountryForKnownMccAndOmitsForUnknown() {
        val (sipGb, tunnelGb, _) = createClient("234")
        val (sipUnknown, tunnelUnknown, _) = createClient("999")
        try {
            val paniGb = sipGb.buildPaniHeaderValue()
            assertTrue("英国卡 PANI 应包含 country=GB: $paniGb", paniGb.endsWith(";country=GB"))
            assertFalse("PANI 不应再使用全零 MAC: $paniGb", paniGb.contains("000000000000"))

            val regGb = String(sipGb.buildRegisterRequest(1, "Digest username=\"u\"", 3600), Charsets.UTF_8)
            assertTrue(regGb.contains("P-Access-Network-Info: $paniGb\r\n"))

            val paniUnknown = sipUnknown.buildPaniHeaderValue()
            assertFalse("未知 MCC 应省略 country 参数: $paniUnknown", paniUnknown.contains(";country="))
            assertTrue(paniUnknown.startsWith("IEEE-802.11;i-wlan-node-id="))
        } finally {
            sipGb.close()
            tunnelGb.close()
            sipUnknown.close()
            tunnelUnknown.close()
        }
    }

    @Test
    fun registerLoop_fallsBackWithoutCountryOn400AndFailsOnSecond400() {
        // 场景 1: 首次 REGISTER 带 country=GB 返回 400 -> 自动去掉 country 重试 -> 返回 200 成功
        val peer1 = DatagramSocket()
        val (sip1, tunnel1, childKeys1) = createClient("234", peerPort = peer1.localPort)
        val seenRegisters = CopyOnWriteArrayList<String>()
        val reqCount = AtomicInteger(0)
        val running1 = AtomicBoolean(true)
        peer1.soTimeout = 100
        val responder1 = Thread({
            val buf = ByteArray(8192)
            while (running1.get()) {
                try {
                    val dp = DatagramPacket(buf, buf.size)
                    peer1.receive(dp)
                    val sipText = extractSipFromOutboundOuterEsp(buf.copyOf(dp.length), childKeys1) ?: continue
                    if (!sipText.startsWith("REGISTER ")) continue
                    seenRegisters.add(sipText)
                    val cseq = Regex("""CSeq:\s*(\d+)\s+REGISTER""").find(sipText)?.groupValues?.get(1) ?: "1"
                    val callId = Regex("""Call-ID:\s*(\S+)""").find(sipText)?.groupValues?.get(1) ?: "reg-1"
                    val reply = if (reqCount.incrementAndGet() == 1) {
                        "SIP/2.0 400 Bad Request\r\nCall-ID: $callId\r\nCSeq: $cseq REGISTER\r\nContent-Length: 0\r\n\r\n"
                    } else {
                        "SIP/2.0 200 OK\r\nCall-ID: $callId\r\nCSeq: $cseq REGISTER\r\nExpires: 3600\r\nContent-Length: 0\r\n\r\n"
                    }
                    sip1.handleSipPacket(reply.toByteArray(Charsets.UTF_8), null, 5060, 31000, false)
                } catch (_: SocketTimeoutException) {
                } catch (_: Throwable) {
                    if (!running1.get()) break
                }
            }
        }, "Test-Pani400-1").apply { isDaemon = true; start() }

        try {
            assertTrue("400 回退去掉 country 后应注册成功", sip1.runRegisterLoop())
            assertEquals(2, seenRegisters.size)
            assertTrue("首次 REGISTER 应携带 country=GB", seenRegisters[0].contains(";country=GB\r\n"))
            assertFalse("回退重试 REGISTER 不应再携带 country=", seenRegisters[1].contains(";country="))
        } finally {
            running1.set(false)
            sip1.close()
            tunnel1.close()
            peer1.close()
            responder1.join(500)
        }

        // 场景 2: 去掉 country 后仍返回 400 -> 直接失败返回 false
        val peer2 = DatagramSocket()
        val (sip2, tunnel2, childKeys2) = createClient("234", peerPort = peer2.localPort)
        val seenCount2 = AtomicInteger(0)
        val running2 = AtomicBoolean(true)
        peer2.soTimeout = 100
        val responder2 = Thread({
            val buf = ByteArray(8192)
            while (running2.get()) {
                try {
                    val dp = DatagramPacket(buf, buf.size)
                    peer2.receive(dp)
                    val sipText = extractSipFromOutboundOuterEsp(buf.copyOf(dp.length), childKeys2) ?: continue
                    if (!sipText.startsWith("REGISTER ")) continue
                    seenCount2.incrementAndGet()
                    val cseq = Regex("""CSeq:\s*(\d+)\s+REGISTER""").find(sipText)?.groupValues?.get(1) ?: "1"
                    val callId = Regex("""Call-ID:\s*(\S+)""").find(sipText)?.groupValues?.get(1) ?: "reg-2"
                    val reply = "SIP/2.0 400 Bad Request\r\nCall-ID: $callId\r\nCSeq: $cseq REGISTER\r\nContent-Length: 0\r\n\r\n"
                    sip2.handleSipPacket(reply.toByteArray(Charsets.UTF_8), null, 5060, 31000, false)
                } catch (_: SocketTimeoutException) {
                } catch (_: Throwable) {
                    if (!running2.get()) break
                }
            }
        }, "Test-Pani400-2").apply { isDaemon = true; start() }

        try {
            assertFalse("去掉 country 后再次 400 应返回 false", sip2.runRegisterLoop())
            assertEquals(2, seenCount2.get())
        } finally {
            running2.set(false)
            sip2.close()
            tunnel2.close()
            peer2.close()
            responder2.join(500)
        }
    }
}
