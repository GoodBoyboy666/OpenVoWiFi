package com.furwolf.openvowifi.ike

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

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
}
