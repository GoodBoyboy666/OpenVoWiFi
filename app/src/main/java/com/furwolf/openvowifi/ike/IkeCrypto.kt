package com.furwolf.openvowifi.ike

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * RFC 7296 IKEv2 密码学原语：
 * - DH Groups: 2 (1024 MODP), 14 (2048 MODP), 15 (3072 MODP), 16 (4096 MODP), 19 (ECP-256), 20 (ECP-384)
 * - PRF / PRF+: HMAC-SHA1, HMAC-SHA256, HMAC-SHA384, HMAC-SHA512
 * - 加密与完整性: AES-CBC (128/256) + HMAC-SHA1/256/384/512, AES-GCM-16 (128/256)
 */
object IkeCrypto {

    // IKEv2 Transform IDs
    const val ENCR_AES_CBC = 12
    const val ENCR_AES_GCM_16 = 20

    const val PRF_HMAC_SHA1 = 2
    const val PRF_HMAC_SHA2_256 = 5
    const val PRF_HMAC_SHA2_384 = 6
    const val PRF_HMAC_SHA2_512 = 7

    const val INTEG_AUTH_HMAC_SHA1_96 = 2
    const val INTEG_AUTH_HMAC_SHA2_256_128 = 12
    const val INTEG_AUTH_HMAC_SHA2_384_192 = 13
    const val INTEG_AUTH_HMAC_SHA2_512_256 = 14

    const val DH_GROUP_2 = 2
    const val DH_GROUP_14 = 14
    const val DH_GROUP_15 = 15
    const val DH_GROUP_16 = 16
    const val DH_GROUP_19 = 19
    const val DH_GROUP_20 = 20

    val random = SecureRandom()

    data class NegotiatedIkeSuite(
        val encrId: Int,
        val encrKeyBits: Int,
        val prfId: Int,
        val integId: Int, // 0 for AEAD (AES-GCM)
        val dhGroup: Int
    ) {
        val isAead: Boolean get() = encrId == ENCR_AES_GCM_16
        val encrKeyBytes: Int get() = encrKeyBits / 8

        override fun toString(): String {
            val encrName = when (encrId) {
                ENCR_AES_CBC -> "AES-CBC-$encrKeyBits"
                ENCR_AES_GCM_16 -> "AES-GCM-16-$encrKeyBits"
                else -> "ENCR($encrId,$encrKeyBits)"
            }
            val prfName = when (prfId) {
                PRF_HMAC_SHA1 -> "PRF-SHA1"
                PRF_HMAC_SHA2_256 -> "PRF-SHA256"
                PRF_HMAC_SHA2_384 -> "PRF-SHA384"
                PRF_HMAC_SHA2_512 -> "PRF-SHA512"
                else -> "PRF($prfId)"
            }
            val integName = when (integId) {
                0 -> if (isAead) "AEAD" else "NONE"
                INTEG_AUTH_HMAC_SHA1_96 -> "HMAC-SHA1-96"
                INTEG_AUTH_HMAC_SHA2_256_128 -> "HMAC-SHA256-128"
                INTEG_AUTH_HMAC_SHA2_384_192 -> "HMAC-SHA384-192"
                INTEG_AUTH_HMAC_SHA2_512_256 -> "HMAC-SHA512-256"
                else -> "INTEG($integId)"
            }
            return "$encrName / $prfName / $integName / DH$dhGroup"
        }
    }

    data class IkeSaKeys(
        val suite: NegotiatedIkeSuite,
        val skD: ByteArray,
        val skAi: ByteArray,
        val skAr: ByteArray,
        val skEi: ByteArray,
        val skEr: ByteArray,
        val skPi: ByteArray,
        val skPr: ByteArray
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is IkeSaKeys) return false
            return suite == other.suite &&
                skD.contentEquals(other.skD) &&
                skAi.contentEquals(other.skAi) &&
                skAr.contentEquals(other.skAr) &&
                skEi.contentEquals(other.skEi) &&
                skEr.contentEquals(other.skEr) &&
                skPi.contentEquals(other.skPi) &&
                skPr.contentEquals(other.skPr)
        }

        override fun hashCode(): Int {
            var result = suite.hashCode()
            result = 31 * result + skD.contentHashCode()
            result = 31 * result + skAi.contentHashCode()
            result = 31 * result + skAr.contentHashCode()
            result = 31 * result + skEi.contentHashCode()
            result = 31 * result + skEr.contentHashCode()
            result = 31 * result + skPi.contentHashCode()
            result = 31 * result + skPr.contentHashCode()
            return result
        }
    }

    data class NegotiatedChildSuite(
        val encrId: Int,
        val encrKeyBits: Int,
        val integId: Int // 0 for AES-GCM
    ) {
        val isAead: Boolean get() = encrId == ENCR_AES_GCM_16
        val encrKeyBytes: Int get() = encrKeyBits / 8

        override fun toString(): String {
            val encrName = when (encrId) {
                ENCR_AES_CBC -> "ESP-AES-CBC-$encrKeyBits"
                ENCR_AES_GCM_16 -> "ESP-AES-GCM-16-$encrKeyBits"
                else -> "ESP-ENCR($encrId,$encrKeyBits)"
            }
            val integName = when (integId) {
                0 -> if (isAead) "AEAD" else "NONE"
                INTEG_AUTH_HMAC_SHA1_96 -> "HMAC-SHA1-96"
                INTEG_AUTH_HMAC_SHA2_256_128 -> "HMAC-SHA256-128"
                INTEG_AUTH_HMAC_SHA2_384_192 -> "HMAC-SHA384-192"
                INTEG_AUTH_HMAC_SHA2_512_256 -> "HMAC-SHA512-256"
                else -> "INTEG($integId)"
            }
            return "$encrName / $integName"
        }
    }

    data class ChildSaKeys(
        val suite: NegotiatedChildSuite,
        val spiI: ByteArray, // 入站 SPI (ePDG -> 我们)
        val spiR: ByteArray, // 出站 SPI (我们 -> ePDG)
        val encrI: ByteArray, // 出站加密密钥 (+4B salt if GCM)
        val integI: ByteArray, // 出站完整性密钥
        val encrR: ByteArray, // 入站解密密钥 (+4B salt if GCM)
        val integR: ByteArray // 入站完整性密钥
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is ChildSaKeys) return false
            return suite == other.suite &&
                spiI.contentEquals(other.spiI) &&
                spiR.contentEquals(other.spiR) &&
                encrI.contentEquals(other.encrI) &&
                integI.contentEquals(other.integI) &&
                encrR.contentEquals(other.encrR) &&
                integR.contentEquals(other.integR)
        }

        override fun hashCode(): Int {
            var result = suite.hashCode()
            result = 31 * result + spiI.contentHashCode()
            result = 31 * result + spiR.contentHashCode()
            result = 31 * result + encrI.contentHashCode()
            result = 31 * result + integI.contentHashCode()
            result = 31 * result + encrR.contentHashCode()
            result = 31 * result + integR.contentHashCode()
            return result
        }
    }

    /**
     * 派生 Child SA (ESP) 密钥材料 (RFC 7296 Section 2.17):
     * KEYMAT = prf+(SK_d, Ni | Nr)
     */
    fun deriveChildSaKeys(
        ikeKeys: IkeSaKeys,
        childSuite: NegotiatedChildSuite,
        ni: ByteArray,
        nr: ByteArray,
        spiI: ByteArray,
        spiR: ByteArray
    ): ChildSaKeys {
        val seed = ByteArray(ni.size + nr.size)
        System.arraycopy(ni, 0, seed, 0, ni.size)
        System.arraycopy(nr, 0, seed, ni.size, nr.size)

        val encrLen = childSuite.encrKeyBytes + if (childSuite.isAead) 4 else 0
        val integLen = if (childSuite.isAead) 0 else integKeyLength(childSuite.integId)
        val total = (encrLen + integLen) * 2
        val km = prfPlus(ikeKeys.suite.prfId, ikeKeys.skD, seed, total)

        val encrI = km.copyOfRange(0, encrLen)
        var pos = encrLen
        val integI = km.copyOfRange(pos, pos + integLen); pos += integLen
        val encrR = km.copyOfRange(pos, pos + encrLen); pos += encrLen
        val integR = km.copyOfRange(pos, pos + integLen)

        return ChildSaKeys(childSuite, spiI, spiR, encrI, integI, encrR, integR)
    }

    class DhKeyPair(
        val publicKeyBytes: ByteArray,
        private val modpPrime: BigInteger? = null,
        private val modpPriv: BigInteger? = null,
        private val modpSize: Int = 0,
        private val ecPair: KeyPair? = null,
        private val ecCoordLen: Int = 0
    ) {
        fun computeSharedSecret(peerPublicBytes: ByteArray): ByteArray {
            if (modpPrime != null && modpPriv != null) {
                val peerPub = BigInteger(1, peerPublicBytes)
                val shared = peerPub.modPow(modpPriv, modpPrime)
                return toFixedLengthUnsigned(shared, modpSize)
            }
            if (ecPair != null) {
                val x = peerPublicBytes.copyOfRange(0, ecCoordLen)
                val y = peerPublicBytes.copyOfRange(ecCoordLen, ecCoordLen * 2)
                val localPub = ecPair.public as ECPublicKey
                val peerSpec = ECPublicKeySpec(
                    ECPoint(BigInteger(1, x), BigInteger(1, y)),
                    localPub.params
                )
                val peerPubKey = KeyFactory.getInstance("EC").generatePublic(peerSpec)
                val ka = KeyAgreement.getInstance("ECDH")
                ka.init(ecPair.private)
                ka.doPhase(peerPubKey, true)
                val rawSecret = ka.generateSecret()
                return toFixedLengthUnsigned(BigInteger(1, rawSecret), ecCoordLen)
            }
            throw IllegalStateException("无效的 DH 密钥对")
        }
    }

    fun generateDhKeyPair(group: Int): DhKeyPair {
        return when (group) {
            DH_GROUP_2 -> generateModp(MODP_1024_P, 128)
            DH_GROUP_14 -> generateModp(MODP_2048_P, 256)
            DH_GROUP_15 -> generateModp(MODP_3072_P, 384)
            DH_GROUP_16 -> generateModp(MODP_4096_P, 512)
            DH_GROUP_19 -> generateEcp("secp256r1", 32)
            DH_GROUP_20 -> generateEcp("secp384r1", 48)
            else -> throw UnsupportedOperationException("暂不支持 DH Group $group")
        }
    }

    private fun generateModp(primeHex: String, byteLen: Int): DhKeyPair {
        val p = BigInteger(primeHex, 16)
        val g = BigInteger.valueOf(2)
        val privBytes = ByteArray(minOf(byteLen, 64))
        random.nextBytes(privBytes)
        privBytes[0] = (privBytes[0].toInt() or 0x80).toByte()
        val priv = BigInteger(1, privBytes)
        val pub = g.modPow(priv, p)
        return DhKeyPair(
            publicKeyBytes = toFixedLengthUnsigned(pub, byteLen),
            modpPrime = p,
            modpPriv = priv,
            modpSize = byteLen
        )
    }

    private fun generateEcp(curveName: String, coordLen: Int): DhKeyPair {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec(curveName), random)
        val kp = kpg.generateKeyPair()
        val pub = kp.public as ECPublicKey
        val x = toFixedLengthUnsigned(pub.w.affineX, coordLen)
        val y = toFixedLengthUnsigned(pub.w.affineY, coordLen)
        val pubBytes = ByteArray(coordLen * 2)
        System.arraycopy(x, 0, pubBytes, 0, coordLen)
        System.arraycopy(y, 0, pubBytes, coordLen, coordLen)
        return DhKeyPair(
            publicKeyBytes = pubBytes,
            ecPair = kp,
            ecCoordLen = coordLen
        )
    }

    fun prf(prfId: Int, key: ByteArray, data: ByteArray): ByteArray {
        val alg = when (prfId) {
            PRF_HMAC_SHA1 -> "HmacSHA1"
            PRF_HMAC_SHA2_256 -> "HmacSHA256"
            PRF_HMAC_SHA2_384 -> "HmacSHA384"
            PRF_HMAC_SHA2_512 -> "HmacSHA512"
            else -> throw UnsupportedOperationException("不支持的 PRF: $prfId")
        }
        val mac = Mac.getInstance(alg)
        mac.init(SecretKeySpec(key, alg))
        return mac.doFinal(data)
    }

    fun prfLength(prfId: Int): Int = when (prfId) {
        PRF_HMAC_SHA1 -> 20
        PRF_HMAC_SHA2_256 -> 32
        PRF_HMAC_SHA2_384 -> 48
        PRF_HMAC_SHA2_512 -> 64
        else -> throw UnsupportedOperationException("不支持的 PRF: $prfId")
    }

    fun integKeyLength(integId: Int): Int = when (integId) {
        0 -> 0
        INTEG_AUTH_HMAC_SHA1_96 -> 20
        INTEG_AUTH_HMAC_SHA2_256_128 -> 32
        INTEG_AUTH_HMAC_SHA2_384_192 -> 48
        INTEG_AUTH_HMAC_SHA2_512_256 -> 64
        else -> throw UnsupportedOperationException("不支持的 INTEG: $integId")
    }

    fun integIcvLength(integId: Int): Int = when (integId) {
        0 -> 16 // AES-GCM-16 tag length
        INTEG_AUTH_HMAC_SHA1_96 -> 12
        INTEG_AUTH_HMAC_SHA2_256_128 -> 16
        INTEG_AUTH_HMAC_SHA2_384_192 -> 24
        INTEG_AUTH_HMAC_SHA2_512_256 -> 32
        else -> throw UnsupportedOperationException("不支持的 INTEG: $integId")
    }

    fun computeIntegrityIcv(integId: Int, key: ByteArray, data: ByteArray): ByteArray {
        val integSpec = when (integId) {
            INTEG_AUTH_HMAC_SHA1_96 -> "HmacSHA1" to 12
            INTEG_AUTH_HMAC_SHA2_256_128 -> "HmacSHA256" to 16
            INTEG_AUTH_HMAC_SHA2_384_192 -> "HmacSHA384" to 24
            INTEG_AUTH_HMAC_SHA2_512_256 -> "HmacSHA512" to 32
            else -> throw UnsupportedOperationException("不支持的 INTEG: $integId")
        }
        val alg = integSpec.first
        val truncLen = integSpec.second
        val mac = Mac.getInstance(alg)
        mac.init(SecretKeySpec(key, alg))
        return mac.doFinal(data).copyOfRange(0, truncLen)
    }

    fun prfPlus(prfId: Int, key: ByteArray, seed: ByteArray, outLen: Int): ByteArray {
        val out = ByteArrayOutputStream()
        var prev = ByteArray(0)
        var counter = 1
        while (out.size() < outLen) {
            val input = ByteArray(prev.size + seed.size + 1)
            System.arraycopy(prev, 0, input, 0, prev.size)
            System.arraycopy(seed, 0, input, prev.size, seed.size)
            input[input.size - 1] = counter.toByte()
            prev = prf(prfId, key, input)
            out.write(prev)
            counter++
        }
        return out.toByteArray().copyOfRange(0, outLen)
    }

    /**
     * 派生 IKE SA 密钥材料 (RFC 7296 Section 2.14)
     */
    fun deriveIkeSaKeys(
        suite: NegotiatedIkeSuite,
        ni: ByteArray,
        nr: ByteArray,
        sharedSecret: ByteArray,
        spiI: ByteArray,
        spiR: ByteArray
    ): IkeSaKeys {
        val niNr = ByteArray(ni.size + nr.size)
        System.arraycopy(ni, 0, niNr, 0, ni.size)
        System.arraycopy(nr, 0, niNr, ni.size, nr.size)

        val skeyseed = prf(suite.prfId, niNr, sharedSecret)

        val seed = ByteArray(ni.size + nr.size + 16)
        System.arraycopy(ni, 0, seed, 0, ni.size)
        System.arraycopy(nr, 0, seed, ni.size, nr.size)
        System.arraycopy(spiI, 0, seed, ni.size + nr.size, 8)
        System.arraycopy(spiR, 0, seed, ni.size + nr.size + 8, 8)

        val prfLen = prfLength(suite.prfId)
        val integLen = if (suite.isAead) 0 else integKeyLength(suite.integId)
        // AEAD AES-GCM 需要额外 4 字节 salt
        val encrLen = suite.encrKeyBytes + if (suite.isAead) 4 else 0

        val totalLen = prfLen + integLen * 2 + encrLen * 2 + prfLen * 2
        val km = prfPlus(suite.prfId, skeyseed, seed, totalLen)

        val skD = km.copyOfRange(0, prfLen)
        var pos = prfLen
        val skAi = km.copyOfRange(pos, pos + integLen); pos += integLen
        val skAr = km.copyOfRange(pos, pos + integLen); pos += integLen
        val skEi = km.copyOfRange(pos, pos + encrLen); pos += encrLen
        val skEr = km.copyOfRange(pos, pos + encrLen); pos += encrLen
        val skPi = km.copyOfRange(pos, pos + prfLen); pos += prfLen
        val skPr = km.copyOfRange(pos, pos + prfLen)

        return IkeSaKeys(suite, skD, skAi, skAr, skEi, skEr, skPi, skPr)
    }

    /**
     * 加密内层 IKEv2 载荷并封装成完整 IKE 报文 (含 28B IKE Header + SK 载荷 + ICV/GCM Tag)
     */
    fun buildEncryptedIkeMessage(
        keys: IkeSaKeys,
        spiI: ByteArray,
        spiR: ByteArray,
        exchangeType: Int,
        flags: Int,
        messageId: Int,
        firstInnerPayloadType: Int,
        innerPlaintext: ByteArray
    ): ByteArray {
        val suite = keys.suite
        val padded = padIkePlaintext(innerPlaintext, if (suite.isAead) 4 else 16)

        return if (suite.isAead) {
            val key = keys.skEi.copyOfRange(0, suite.encrKeyBytes)
            val salt = keys.skEi.copyOfRange(suite.encrKeyBytes, suite.encrKeyBytes + 4)
            val iv = ByteArray(8)
            random.nextBytes(iv)
            val nonce = ByteArray(12)
            System.arraycopy(salt, 0, nonce, 0, 4)
            System.arraycopy(iv, 0, nonce, 4, 8)

            val skPayloadLen = 4 + 8 + padded.size + 16
            val totalLen = 28 + skPayloadLen

            // AAD = 28B IKE Header + 4B SK Payload Header
            val aad = ByteArray(32)
            writeIkeHeader(aad, spiI, spiR, 46, exchangeType, flags, messageId, totalLen)
            aad[28] = firstInnerPayloadType.toByte()
            aad[29] = 0
            aad[30] = ((skPayloadLen ushr 8) and 0xFF).toByte()
            aad[31] = (skPayloadLen and 0xFF).toByte()

            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(aad)
            val ctAndTag = cipher.doFinal(padded)

            val packet = ByteArray(totalLen)
            System.arraycopy(aad, 0, packet, 0, 32)
            System.arraycopy(iv, 0, packet, 32, 8)
            System.arraycopy(ctAndTag, 0, packet, 40, ctAndTag.size)
            packet
        } else {
            val iv = ByteArray(16)
            random.nextBytes(iv)
            val cipher = Cipher.getInstance("AES/CBC/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keys.skEi, "AES"), IvParameterSpec(iv))
            val ct = cipher.doFinal(padded)

            val icvLen = integIcvLength(suite.integId)
            val skPayloadLen = 4 + 16 + ct.size + icvLen
            val totalLen = 28 + skPayloadLen

            val packet = ByteArray(totalLen)
            writeIkeHeader(packet, spiI, spiR, 46, exchangeType, flags, messageId, totalLen)
            packet[28] = firstInnerPayloadType.toByte()
            packet[29] = 0
            packet[30] = ((skPayloadLen ushr 8) and 0xFF).toByte()
            packet[31] = (skPayloadLen and 0xFF).toByte()
            System.arraycopy(iv, 0, packet, 32, 16)
            System.arraycopy(ct, 0, packet, 48, ct.size)

            val icvInput = packet.copyOfRange(0, totalLen - icvLen)
            val icv = computeIntegrityIcv(suite.integId, keys.skAi, icvInput)
            System.arraycopy(icv, 0, packet, totalLen - icvLen, icvLen)
            packet
        }
    }

    /**
     * 解密收到的 SK (Payload 46) 或 SKF (Payload 53) 报文，返回去填充后的明文
     * @param skHeaderEndOffset 整个 IKE 报文中 SK/SKF 明文头的结束偏移 (SK 为 32，SKF 为 36)
     */
    fun decryptSkOrSkfPayload(
        keys: IkeSaKeys,
        fullPacket: ByteArray,
        skHeaderEndOffset: Int
    ): ByteArray {
        val suite = keys.suite
        return if (suite.isAead) {
            val key = keys.skEr.copyOfRange(0, suite.encrKeyBytes)
            val salt = keys.skEr.copyOfRange(suite.encrKeyBytes, suite.encrKeyBytes + 4)
            val iv = fullPacket.copyOfRange(skHeaderEndOffset, skHeaderEndOffset + 8)
            val nonce = ByteArray(12)
            System.arraycopy(salt, 0, nonce, 0, 4)
            System.arraycopy(iv, 0, nonce, 4, 8)

            val aad = fullPacket.copyOfRange(0, skHeaderEndOffset)
            val ctAndTag = fullPacket.copyOfRange(skHeaderEndOffset + 8, fullPacket.size)

            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(aad)
            val padded = cipher.doFinal(ctAndTag)
            unpadIkePlaintext(padded)
        } else {
            val icvLen = integIcvLength(suite.integId)
            val dataLen = fullPacket.size - icvLen
            if (dataLen <= skHeaderEndOffset + 16) {
                throw IllegalArgumentException("加密报文长度过短: ${fullPacket.size}")
            }
            val expectedIcv = fullPacket.copyOfRange(dataLen, fullPacket.size)
            val computedIcv = computeIntegrityIcv(
                suite.integId,
                keys.skAr,
                fullPacket.copyOfRange(0, dataLen)
            )
            if (!computedIcv.contentEquals(expectedIcv)) {
                throw SecurityException("IKEv2 ICV 完整性校验失败")
            }

            val iv = fullPacket.copyOfRange(skHeaderEndOffset, skHeaderEndOffset + 16)
            val ct = fullPacket.copyOfRange(skHeaderEndOffset + 16, dataLen)
            val cipher = Cipher.getInstance("AES/CBC/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keys.skEr, "AES"), IvParameterSpec(iv))
            val padded = cipher.doFinal(ct)
            unpadIkePlaintext(padded)
        }
    }

    fun writeIkeHeader(
        buf: ByteArray,
        spiI: ByteArray,
        spiR: ByteArray,
        nextPayload: Int,
        exchangeType: Int,
        flags: Int,
        messageId: Int,
        totalLength: Int
    ) {
        System.arraycopy(spiI, 0, buf, 0, 8)
        System.arraycopy(spiR, 0, buf, 8, 8)
        buf[16] = nextPayload.toByte()
        buf[17] = 0x20.toByte() // IKEv2 (major=2, minor=0)
        buf[18] = exchangeType.toByte()
        buf[19] = flags.toByte()
        buf[20] = ((messageId ushr 24) and 0xFF).toByte()
        buf[21] = ((messageId ushr 16) and 0xFF).toByte()
        buf[22] = ((messageId ushr 8) and 0xFF).toByte()
        buf[23] = (messageId and 0xFF).toByte()
        buf[24] = ((totalLength ushr 24) and 0xFF).toByte()
        buf[25] = ((totalLength ushr 16) and 0xFF).toByte()
        buf[26] = ((totalLength ushr 8) and 0xFF).toByte()
        buf[27] = (totalLength and 0xFF).toByte()
    }

    fun sha1(vararg chunks: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-1")
        for (c in chunks) md.update(c)
        return md.digest()
    }

    private fun padIkePlaintext(data: ByteArray, blockSize: Int): ByteArray {
        val padLen = (blockSize - ((data.size + 1) % blockSize)) % blockSize
        val out = ByteArray(data.size + padLen + 1)
        System.arraycopy(data, 0, out, 0, data.size)
        out[out.size - 1] = padLen.toByte()
        return out
    }

    private fun unpadIkePlaintext(padded: ByteArray): ByteArray {
        if (padded.isEmpty()) throw IllegalArgumentException("解密后明文为空")
        val padLen = padded[padded.size - 1].toInt() and 0xFF
        val plainLen = padded.size - 1 - padLen
        if (plainLen < 0) throw IllegalArgumentException("非法的 IKE 填充长度: $padLen / ${padded.size}")
        return padded.copyOfRange(0, plainLen)
    }

    private fun toFixedLengthUnsigned(v: BigInteger, length: Int): ByteArray {
        val raw = v.toByteArray()
        val out = ByteArray(length)
        if (raw.size == length) {
            System.arraycopy(raw, 0, out, 0, length)
        } else if (raw.size > length) {
            // 去掉 BigInteger 符号位前导 0x00
            System.arraycopy(raw, raw.size - length, out, 0, length)
        } else {
            System.arraycopy(raw, 0, out, length - raw.size, raw.size)
        }
        return out
    }

    // RFC 2409 Group 2 (1024-bit MODP)
    private const val MODP_1024_P =
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381" +
        "FFFFFFFFFFFFFFFF"

    // RFC 3526 Group 14 (2048-bit MODP)
    private const val MODP_2048_P =
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
        "15728E5A8AACAA68FFFFFFFFFFFFFFFF"

    // RFC 3526 Group 15 (3072-bit MODP)
    private const val MODP_3072_P =
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
        "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64" +
        "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7" +
        "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B" +
        "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C" +
        "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31" +
        "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"

    // RFC 3526 Group 16 (4096-bit MODP)
    private const val MODP_4096_P =
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
        "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64" +
        "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7" +
        "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B" +
        "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C" +
        "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31" +
        "43DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7" +
        "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA" +
        "2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6" +
        "287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED" +
        "1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9" +
        "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199" +
        "FFFFFFFFFFFFFFFF"
}
