package com.furwolf.openvowifi.ike

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicReference

class IkeV2SecurityTest {

    private fun createTestIkeKeys(): Pair<IkeCrypto.IkeSaKeys, IkeCrypto.IkeSaKeys> {
        val suite = IkeCrypto.NegotiatedIkeSuite(
            encrId = IkeCrypto.ENCR_AES_CBC,
            encrKeyBits = 128,
            prfId = IkeCrypto.PRF_HMAC_SHA2_256,
            integId = IkeCrypto.INTEG_AUTH_HMAC_SHA2_256_128,
            dhGroup = IkeCrypto.DH_GROUP_14
        )
        val ni = ByteArray(32) { (it + 1).toByte() }
        val nr = ByteArray(32) { (it + 33).toByte() }
        val secret = ByteArray(32) { (it + 65).toByte() }
        val spiI = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
        val spiR = byteArrayOf(8, 7, 6, 5, 4, 3, 2, 1)
        val initiatorKeys = IkeCrypto.deriveIkeSaKeys(suite, ni, nr, secret, spiI, spiR)
        // 服务端视角：发包用 skEr/skAr，但 buildEncryptedIkeMessage 固定用 skEi/skAi，因此互换方向构造服务端发送密钥
        val responderSendKeys = initiatorKeys.copy(
            skAi = initiatorKeys.skAr,
            skAr = initiatorKeys.skAi,
            skEi = initiatorKeys.skEr,
            skEr = initiatorKeys.skEi
        )
        return initiatorKeys to responderSendKeys
    }

    @Test
    fun verifyResponderMskAuth_acceptsValidAndRejectsInvalid() {
        val (keys, _) = createTestIkeKeys()
        val realMessage2 = ByteArray(64) { (it * 3).toByte() }
        val ni = ByteArray(32) { (it + 10).toByte() }
        val idrBody = byteArrayOf(2, 0, 0, 0) + "ims".toByteArray(Charsets.US_ASCII)
        val msk = ByteArray(64) { (it + 0x40).toByte() }

        val validMac = IkeV2EpdgClient.computeMskAuthMac(
            prfId = keys.suite.prfId,
            skP = keys.skPr,
            realMessage = realMessage2,
            peerNonce = ni,
            idBody = idrBody,
            msk = msk
        )
        val validAuthBody = byteArrayOf(2, 0, 0, 0) + validMac

        assertTrue(
            IkeV2EpdgClient.verifyResponderMskAuth(
                prfId = keys.suite.prfId,
                skPr = keys.skPr,
                realMessage2 = realMessage2,
                ni = ni,
                responderIdBody = idrBody,
                msk = msk,
                authPayloadBody = validAuthBody
            )
        )

        // 篡改 MAC 字节 -> 必须拒绝
        val tamperedAuth = validAuthBody.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0xFF).toByte() }
        assertFalse(
            IkeV2EpdgClient.verifyResponderMskAuth(
                keys.suite.prfId, keys.skPr, realMessage2, ni, idrBody, msk, tamperedAuth
            )
        )

        // 错误 Auth Method (1=RSA 签名而非 2=Shared Key MIC) -> 必须拒绝
        val wrongMethod = validAuthBody.copyOf().also { it[0] = 1 }
        assertFalse(
            IkeV2EpdgClient.verifyResponderMskAuth(
                keys.suite.prfId, keys.skPr, realMessage2, ni, idrBody, msk, wrongMethod
            )
        )

        // 错误 MSK（模拟无真实运营商密钥的中间人）-> 必须拒绝
        val wrongMsk = msk.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        assertFalse(
            IkeV2EpdgClient.verifyResponderMskAuth(
                keys.suite.prfId, keys.skPr, realMessage2, ni, idrBody, wrongMsk, validAuthBody
            )
        )
    }

    @Test
    fun encryptedResponseAssembler_ignoresPlaintextAndTamperedPacketsAndAcceptsValidSk() {
        val (clientKeys, serverSendKeys) = createTestIkeKeys()
        val spiI = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
        val spiR = byteArrayOf(8, 7, 6, 5, 4, 3, 2, 1)
        val msgId = 1
        val exchIkeAuth = 35
        val assembler = IkeV2EpdgClient.EncryptedResponseAssembler(
            keys = clientKeys,
            spiI = spiI,
            spiR = spiR,
            exchangeType = exchIkeAuth,
            messageId = msgId,
            log = {}
        )

        // 1. 加密阶段收到明文 Notify 报文 (nextPl=41) -> 必须丢弃返回 null
        val notifyBody = byteArrayOf(0, 0, 0, 24) // AUTHENTICATION_FAILED
        val plainNotifyPl = ByteArrayOutputStream().apply {
            write(0); write(0); write(0); write(8)
            write(notifyBody)
        }.toByteArray()
        val plaintextIke = ByteArray(28 + plainNotifyPl.size)
        IkeCrypto.writeIkeHeader(plaintextIke, spiI, spiR, 41, exchIkeAuth, 0x20, msgId, plaintextIke.size)
        System.arraycopy(plainNotifyPl, 0, plaintextIke, 28, plainNotifyPl.size)
        assertNull(assembler.feed(plaintextIke))

        // 2. 合法加密 SK 响应，但 ICV 被篡改 -> 必须丢弃返回 null
        val innerEapPayload = ByteArrayOutputStream().apply {
            val eapBody = byteArrayOf(3, 1, 0, 4) // EAP-Success
            val totalLen = 4 + eapBody.size
            write(0); write(0); write((totalLen ushr 8) and 0xFF); write(totalLen and 0xFF)
            write(eapBody)
        }.toByteArray()
        val validSkPacket = IkeCrypto.buildEncryptedIkeMessage(
            keys = serverSendKeys,
            spiI = spiI,
            spiR = spiR,
            exchangeType = exchIkeAuth,
            flags = 0x20,
            messageId = msgId,
            firstInnerPayloadType = 48, // PL_EAP
            innerPlaintext = innerEapPayload
        )
        val tamperedSk = validSkPacket.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0x01).toByte() }
        assertNull(assembler.feed(tamperedSk))

        // 3. 合法加密 SK 响应 -> 正常解密并返回载荷
        val payloads = assembler.feed(validSkPacket)
        assertNotNull(payloads)
        assertTrue(payloads!!.any { it.type == 48 })
    }

    @Test
    fun eapAkaVerifyAtMac_acceptsValidAndRejectsTampered() {
        val ck = ByteArray(16) { (it + 1).toByte() }
        val ik = ByteArray(16) { (it + 17).toByte() }
        val keys = EapAkaCrypto.deriveEapAkaKeys("0234150000000001@nai.epc.mnc015.mcc234.3gppnetwork.org", ck, ik)
        val res = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
        val raw = EapAkaCrypto.buildAkaChallengeResponse(identifier = 7, eapType = EapAkaCrypto.EAP_TYPE_AKA, res = res, keys = keys)

        val validPkt = EapAkaCrypto.parseEap(raw)
        assertTrue(EapAkaCrypto.verifyAtMac(validPkt, keys))

        val tampered = raw.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0x55).toByte() }
        val badPkt = EapAkaCrypto.parseEap(tampered)
        assertFalse(EapAkaCrypto.verifyAtMac(badPkt, keys))
    }

    @Test
    fun parseChosenChildProposal_rejectsMissingIntegrityForCbc() {
        // Proposal: protocol=3(ESP), spiSize=4, numTransforms=1 (AES-CBC-128, 无 INTEG)
        val saNoInteg = byteArrayOf(
            0, 0, 0, 24,
            1, 3, 4, 1,
            0x11, 0x22, 0x33, 0x44,
            // Transform: Type=1(ENCR), ID=12(AES-CBC), KeyLen=128
            0, 0, 0, 12, 1, 0, 0, 12, 0x80.toByte(), 14, 0, 128.toByte()
        )
        var rejected = false
        try {
            IkeV2EpdgClient().parseChosenChildProposal(saNoInteg)
        } catch (_: IllegalArgumentException) {
            rejected = true
        }
        assertTrue("非 AEAD 的 Child SA 缺少完整性算法时必须拒绝", rejected)
    }

    @Test
    fun selectCandidateEpdgAddresses_deduplicatesAndCapsAtThreeWithDualStackFallback() {
        val v4a = InetAddress.getByName("188.21.252.238")
        val v4b = InetAddress.getByName("188.21.252.239")
        val v4c = InetAddress.getByName("188.21.252.240")
        val v4d = InetAddress.getByName("188.21.252.241")
        val v6a = InetAddress.getByName("2001:db8::1")
        val v6b = InetAddress.getByName("2001:db8::2")
        val v6c = InetAddress.getByName("2001:db8::3")
        val v6d = InetAddress.getByName("2001:db8::4")

        // 超过 3 个纯 IPv4（含重复项）-> 去重后取前 3 个
        val onlyV4 = IkeV2EpdgClient.selectCandidateEpdgAddresses(listOf(v4a, v4a, v4b, v4c, v4d))
        assertEquals(listOf("188.21.252.238", "188.21.252.239", "188.21.252.240"), onlyV4.map { it.hostAddress })

        // 超过 3 个纯 IPv6 -> 去重后取前 3 个
        val onlyV6 = IkeV2EpdgClient.selectCandidateEpdgAddresses(listOf(v6a, v6b, v6b, v6c, v6d))
        assertEquals(3, onlyV6.size)
        assertEquals(listOf(v6a.hostAddress, v6b.hostAddress, v6c.hostAddress), onlyV6.map { it.hostAddress })

        // 双栈（3 个 IPv4 + 2 个 IPv6）-> 优先 2 个 IPv4 + 保留 1 个 IPv6 兜底
        val dualStack = IkeV2EpdgClient.selectCandidateEpdgAddresses(listOf(v6a, v4a, v4b, v4c, v6b))
        assertEquals(listOf(v4a.hostAddress, v4b.hostAddress, v6a.hostAddress), dualStack.map { it.hostAddress })

        // 1 个 IPv4 + 3 个 IPv6 -> 1 个 IPv4 + 2 个 IPv6
        val sparseV4 = IkeV2EpdgClient.selectCandidateEpdgAddresses(listOf(v6a, v6b, v4a, v6c))
        assertEquals(listOf(v4a.hostAddress, v6a.hostAddress, v6b.hostAddress), sparseV4.map { it.hostAddress })
    }

    @Test
    fun normalizeAndLiteralCheck_handlesIpv4Ipv6AndHostnames() {
        assertEquals("2001:db8::1", IkeV2EpdgClient.normalizeEpdgHost(" [2001:db8::1] "))
        assertEquals("epdg.epc.mnc012.mcc232.pub.3gppnetwork.org", IkeV2EpdgClient.normalizeEpdgHost(" epdg.epc.mnc012.mcc232.pub.3gppnetwork.org. "))
        assertTrue(IkeV2EpdgClient.isIpLiteral("188.21.252.238"))
        assertTrue(IkeV2EpdgClient.isIpLiteral("2001:db8::1"))
        assertFalse(IkeV2EpdgClient.isIpLiteral("epdg.epc.mnc012.mcc232.pub.3gppnetwork.org"))
        assertFalse(IkeV2EpdgClient.isIpLiteral("999.1.1.1"))
    }

    @Test
    fun dnsQueryAndResponseParser_parsesCompressedAAndAaaaAndRejectsNxdomain() {
        val domain = "epdg.epc.mnc012.mcc232.pub.3gppnetwork.org"
        val txId = 0x42A1
        val queryA = IkeV2EpdgClient.buildDnsQueryPacket(txId, domain, IkeV2EpdgClient.DNS_TYPE_A)
        assertTrue(queryA.size > 12)

        // 构造带压缩指针 (0xC0 0x0C) 的 A 响应：1 条 CNAME + 2 条 A 记录
        val respA = ByteArrayOutputStream().apply {
            // Header: txId, flags=0x8180 (QR=1, RCODE=0), QD=1, AN=3, NS=0, AR=0
            write(0x42); write(0xA1)
            write(0x81); write(0x80)
            write(0x00); write(0x01)
            write(0x00); write(0x03)
            write(0x00); write(0x00)
            write(0x00); write(0x00)
            // Question section (直接复用 queryA 的 question)
            write(queryA, 12, queryA.size - 12)
            // Answer 1: CNAME (Type=5), name=0xC00C, rdata=0xC00C (2B)
            write(0xC0); write(0x0C)
            write(0x00); write(0x05); write(0x00); write(0x01)
            write(0x00); write(0x00); write(0x00); write(0x3C)
            write(0x00); write(0x02); write(0xC0); write(0x0C)
            // Answer 2: A 188.21.252.238
            write(0xC0); write(0x0C)
            write(0x00); write(0x01); write(0x00); write(0x01)
            write(0x00); write(0x00); write(0x00); write(0x3C)
            write(0x00); write(0x04)
            write(188); write(21); write(252); write(238)
            // Answer 3: A 188.21.252.239
            write(0xC0); write(0x0C)
            write(0x00); write(0x01); write(0x00); write(0x01)
            write(0x00); write(0x00); write(0x00); write(0x3C)
            write(0x00); write(0x04)
            write(188); write(21); write(252); write(239)
        }.toByteArray()

        val parsedA = IkeV2EpdgClient.parseDnsResponseAddresses(respA, txId, IkeV2EpdgClient.DNS_TYPE_A)
        assertEquals(listOf("188.21.252.238", "188.21.252.239"), parsedA.map { it.hostAddress })
        // 事务 ID 不匹配必须忽略
        assertTrue(IkeV2EpdgClient.parseDnsResponseAddresses(respA, txId xor 1, IkeV2EpdgClient.DNS_TYPE_A).isEmpty())
        // RCODE=3 (NXDOMAIN) 必须返回空
        val nxdomain = respA.copyOf().also { it[3] = (it[3].toInt() or 0x03).toByte() }
        assertTrue(IkeV2EpdgClient.parseDnsResponseAddresses(nxdomain, txId, IkeV2EpdgClient.DNS_TYPE_A).isEmpty())

        // 构造 AAAA 响应
        val queryAAAA = IkeV2EpdgClient.buildDnsQueryPacket(0x1234, domain, IkeV2EpdgClient.DNS_TYPE_AAAA)
        val ipv6Bytes = InetAddress.getByName("2001:db8::232").address
        val respAAAA = ByteArrayOutputStream().apply {
            write(0x12); write(0x34)
            write(0x81); write(0x80)
            write(0x00); write(0x01)
            write(0x00); write(0x01)
            write(0x00); write(0x00)
            write(0x00); write(0x00)
            write(queryAAAA, 12, queryAAAA.size - 12)
            write(0xC0); write(0x0C)
            write(0x00); write(0x1C); write(0x00); write(0x01)
            write(0x00); write(0x00); write(0x00); write(0x3C)
            write(0x00); write(0x10)
            write(ipv6Bytes)
        }.toByteArray()
        val parsedAAAA = IkeV2EpdgClient.parseDnsResponseAddresses(respAAAA, 0x1234, IkeV2EpdgClient.DNS_TYPE_AAAA)
        assertEquals(listOf(InetAddress.getByName("2001:db8::232").hostAddress), parsedAAAA.map { it.hostAddress })
    }

    @Test
    fun sendIkeSaInitWithFallback_fallsBackToNatTPortWithNonEspMarkerWhenPrimaryTimesOut() {
        val loopback = InetAddress.getByName("127.0.0.1")
        val spiI = byteArrayOf(0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88.toByte())
        val spiR = byteArrayOf(0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08)

        val silentPrimaryServer = DatagramSocket(0, loopback)
        val natTServer = DatagramSocket(0, loopback)
        val clientSocket = DatagramSocket(0, loopback)
        val receivedAtNatT = AtomicReference<ByteArray>()
        val builtPorts = mutableListOf<Int>()

        val mockServerThread = Thread {
            try {
                natTServer.soTimeout = 3000
                val buf = ByteArray(2048)
                val dp = DatagramPacket(buf, buf.size)
                natTServer.receive(dp)
                val reqWire = buf.copyOfRange(0, dp.length)
                receivedAtNatT.set(reqWire)

                // 先发一个错误 SPIi 的干扰包，验证客户端会忽略它
                val bogusIke = ByteArray(28)
                IkeCrypto.writeIkeHeader(bogusIke, ByteArray(8) { 0x7F }, spiR, 0, 34, 0x20, 0, bogusIke.size)
                val bogusWire = ByteArray(4) + bogusIke
                natTServer.send(DatagramPacket(bogusWire, bogusWire.size, dp.address, dp.port))

                // 再发合法的 NAT-T IKE_SA_INIT 响应（带 4 字节 Non-ESP Marker）
                val validIkeResp = ByteArray(28)
                IkeCrypto.writeIkeHeader(validIkeResp, spiI, spiR, 0, 34, 0x20, 0, validIkeResp.size)
                val validWire = ByteArray(4) + validIkeResp
                natTServer.send(DatagramPacket(validWire, validWire.size, dp.address, dp.port))
            } catch (_: Throwable) {
            }
        }
        mockServerThread.start()

        try {
            val client = IkeV2EpdgClient()
            val result = client.sendIkeSaInitWithFallback(
                socket = clientSocket,
                remoteAddr = loopback,
                primaryPort = silentPrimaryServer.localPort,
                primaryUseNonEspMarker = false,
                fallbackPort = natTServer.localPort,
                fallbackUseNonEspMarker = true,
                expectedSpiI = spiI,
                dhGroup = IkeCrypto.DH_GROUP_14,
                buildMessageForPort = { port ->
                    builtPorts.add(port)
                    ByteArray(32).also { pkt ->
                        IkeCrypto.writeIkeHeader(pkt, spiI, ByteArray(8), 0, 34, 0x08, 0, pkt.size)
                        pkt[28] = ((port ushr 8) and 0xFF).toByte()
                        pkt[29] = (port and 0xFF).toByte()
                    }
                },
                timeoutMs = 150,
                log = {}
            )

            assertNotNull("主端口超时后应自动回退到 NAT-T 端口并收到响应", result)
            assertEquals(listOf(silentPrimaryServer.localPort, natTServer.localPort), builtPorts)
            assertEquals(natTServer.localPort, result!!.usedPort)
            assertTrue(result.usedNonEspMarker)
            // 验证回退端口发出的包带有 4 字节全 0 Non-ESP Marker，且正文与 sentMessage1 一致
            val wireAtNatT = receivedAtNatT.get()
            assertNotNull(wireAtNatT)
            assertArrayEquals(byteArrayOf(0, 0, 0, 0), wireAtNatT.copyOfRange(0, 4))
            assertArrayEquals(result.sentMessage1, wireAtNatT.copyOfRange(4, wireAtNatT.size))
            // 验证返回的 IKE 响应已剥离 4 字节 Non-ESP Marker
            assertEquals(28, result.rawIkeMessage.size)
            assertArrayEquals(spiI, result.rawIkeMessage.copyOfRange(0, 8))
            assertArrayEquals(spiR, result.rawIkeMessage.copyOfRange(8, 16))
        } finally {
            mockServerThread.join(1000)
            silentPrimaryServer.close()
            natTServer.close()
            clientSocket.close()
        }
    }
}
