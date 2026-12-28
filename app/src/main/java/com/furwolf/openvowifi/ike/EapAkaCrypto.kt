package com.furwolf.openvowifi.ike

import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * RFC 4187 (EAP-AKA, Type=23) & RFC 5448 (EAP-AKA', Type=50)
 * 完整报文编解码与密钥派生（含 FIPS 186-2 SHA-1 G(t, c) 伪随机函数）
 */
object EapAkaCrypto {

    const val EAP_CODE_REQUEST = 1
    const val EAP_CODE_RESPONSE = 2
    const val EAP_CODE_SUCCESS = 3
    const val EAP_CODE_FAILURE = 4

    const val EAP_TYPE_IDENTITY = 1
    const val EAP_TYPE_AKA = 23
    const val EAP_TYPE_AKA_PRIME = 50

    const val SUBTYPE_AKA_CHALLENGE = 1
    const val SUBTYPE_AKA_SYNC_FAILURE = 4
    const val SUBTYPE_AKA_IDENTITY = 5
    const val SUBTYPE_AKA_NOTIFICATION = 12

    const val AT_RAND = 1
    const val AT_AUTN = 2
    const val AT_RES = 3
    const val AT_AUTS = 4
    const val AT_MAC = 11
    const val AT_NOTIFICATION = 12
    const val AT_IDENTITY = 14
    const val AT_KDF_INPUT = 23

    data class EapPacket(
        val code: Int,
        val identifier: Int,
        val type: Int = 0,
        val subtype: Int = 0,
        val attributes: Map<Int, ByteArray> = emptyMap(),
        val raw: ByteArray
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is EapPacket) return false
            if (code != other.code || identifier != other.identifier || type != other.type || subtype != other.subtype) return false
            if (attributes.size != other.attributes.size) return false
            if (!attributes.keys.all { key -> attributes[key].contentEquals(other.attributes[key]) }) return false
            return raw.contentEquals(other.raw)
        }

        override fun hashCode(): Int {
            var result = code
            result = 31 * result + identifier
            result = 31 * result + type
            result = 31 * result + subtype
            val attrsHash = attributes.keys.sumOf { key -> key.hashCode() xor attributes.getValue(key).contentHashCode() }
            result = 31 * result + attrsHash
            result = 31 * result + raw.contentHashCode()
            return result
        }
    }

    data class EapAkaKeys(
        val kEncr: ByteArray,
        val kAut: ByteArray,
        val msk: ByteArray,
        val emsk: ByteArray,
        val isPrime: Boolean
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is EapAkaKeys) return false
            return kEncr.contentEquals(other.kEncr) &&
                kAut.contentEquals(other.kAut) &&
                msk.contentEquals(other.msk) &&
                emsk.contentEquals(other.emsk) &&
                isPrime == other.isPrime
        }

        override fun hashCode(): Int {
            var result = kEncr.contentHashCode()
            result = 31 * result + kAut.contentHashCode()
            result = 31 * result + msk.contentHashCode()
            result = 31 * result + emsk.contentHashCode()
            result = 31 * result + isPrime.hashCode()
            return result
        }
    }

    fun parseEap(data: ByteArray): EapPacket {
        if (data.size < 4) throw IllegalArgumentException("EAP 报文过短: ${data.size}")
        val code = data[0].toInt() and 0xFF
        val id = data[1].toInt() and 0xFF
        val len = ((data[2].toInt() and 0xFF) shl 8) or (data[3].toInt() and 0xFF)
        if (code == EAP_CODE_SUCCESS || code == EAP_CODE_FAILURE || data.size < 5) {
            return EapPacket(code = code, identifier = id, raw = data)
        }
        val type = data[4].toInt() and 0xFF
        if ((type != EAP_TYPE_AKA && type != EAP_TYPE_AKA_PRIME) || data.size < 8) {
            return EapPacket(code = code, identifier = id, type = type, raw = data)
        }
        val subtype = data[5].toInt() and 0xFF
        val attrs = LinkedHashMap<Int, ByteArray>()
        var pos = 8
        val end = minOf(len, data.size)
        while (pos + 2 <= end) {
            val attrType = data[pos].toInt() and 0xFF
            val attrLenWords = data[pos + 1].toInt() and 0xFF
            val attrLenBytes = attrLenWords * 4
            if (attrLenBytes < 4 || pos + attrLenBytes > end) break
            attrs[attrType] = data.copyOfRange(pos + 2, pos + attrLenBytes)
            pos += attrLenBytes
        }
        return EapPacket(code, id, type, subtype, attrs, data)
    }

    fun extractRand(pkt: EapPacket): ByteArray? {
        val v = pkt.attributes[AT_RAND] ?: return null
        return if (v.size >= 18) v.copyOfRange(2, 18) else null
    }

    fun extractAutn(pkt: EapPacket): ByteArray? {
        val v = pkt.attributes[AT_AUTN] ?: return null
        return if (v.size >= 18) v.copyOfRange(2, 18) else null
    }

    fun extractMac(pkt: EapPacket): ByteArray? {
        val v = pkt.attributes[AT_MAC] ?: return null
        return if (v.size >= 18) v.copyOfRange(2, 18) else null
    }

    fun extractKdfInput(pkt: EapPacket): ByteArray? {
        val v = pkt.attributes[AT_KDF_INPUT] ?: return null
        if (v.size < 2) return null
        val actualLen = ((v[0].toInt() and 0xFF) shl 8) or (v[1].toInt() and 0xFF)
        if (2 + actualLen > v.size) return null
        return v.copyOfRange(2, 2 + actualLen)
    }

    fun extractNotificationCode(pkt: EapPacket): Int? {
        val v = pkt.attributes[AT_NOTIFICATION] ?: return null
        if (v.size < 2) return null
        return ((v[0].toInt() and 0xFF) shl 8) or (v[1].toInt() and 0xFF)
    }

    /**
     * 派生 EAP-AKA (RFC 4187) 密钥：MK = SHA1(Identity || IK || CK) + FIPS 186-2 PRF
     */
    fun deriveEapAkaKeys(identity: String, ck: ByteArray, ik: ByteArray): EapAkaKeys {
        val md = MessageDigest.getInstance("SHA-1")
        md.update(identity.toByteArray(Charsets.US_ASCII))
        md.update(ik)
        md.update(ck)
        val mk = md.digest() // 20 bytes

        val keyMaterial = fips1862Prf(mk, 160)
        return EapAkaKeys(
            kEncr = keyMaterial.copyOfRange(0, 16),
            kAut = keyMaterial.copyOfRange(16, 32),
            msk = keyMaterial.copyOfRange(32, 96),
            emsk = keyMaterial.copyOfRange(96, 160),
            isPrime = false
        )
    }

    /**
     * 派生 EAP-AKA' (RFC 5448 / 3GPP TS 33.402) 密钥
     */
    fun deriveEapAkaPrimeKeys(
        identity: String,
        ck: ByteArray,
        ik: ByteArray,
        autn: ByteArray,
        networkName: ByteArray
    ): EapAkaKeys {
        // 1. 派生 CK' || IK' (3GPP TS 33.402 Annex A.2)
        val sqnXorAk = autn.copyOfRange(0, 6)
        val s = ByteArrayOutputStream()
        s.write(0x20) // FC = 0x20
        s.write(networkName)
        s.write((networkName.size ushr 8) and 0xFF)
        s.write(networkName.size and 0xFF)
        s.write(sqnXorAk)
        s.write(0x00)
        s.write(0x06)

        val ckIk = ByteArray(ck.size + ik.size)
        System.arraycopy(ck, 0, ckIk, 0, ck.size)
        System.arraycopy(ik, 0, ckIk, ck.size, ik.size)

        val derived = hmacSha256(ckIk, s.toByteArray()) // 32 bytes
        val ckPrime = derived.copyOfRange(0, 16)
        val ikPrime = derived.copyOfRange(16, 32)

        // 2. MK = PRF'(IK' || CK', "EAP-AKA'" || Identity) -> 208 bytes
        val ikCkPrime = ByteArray(32)
        System.arraycopy(ikPrime, 0, ikCkPrime, 0, 16)
        System.arraycopy(ckPrime, 0, ikCkPrime, 16, 16)

        val seed = ("EAP-AKA'$identity").toByteArray(Charsets.US_ASCII)
        val keyMaterial = prfPrimeSha256(ikCkPrime, seed)

        return EapAkaKeys(
            kEncr = keyMaterial.copyOfRange(0, 16),
            kAut = keyMaterial.copyOfRange(16, 48),
            msk = keyMaterial.copyOfRange(80, 144),
            emsk = keyMaterial.copyOfRange(144, 208),
            isPrime = true
        )
    }

    /**
     * 校验 ePDG 下发 EAP-AKA/AKA' 报文中的 AT_MAC
     */
    fun verifyAtMac(pkt: EapPacket, keys: EapAkaKeys): Boolean {
        val expectedMac = extractMac(pkt) ?: return false
        val copy = pkt.raw.copyOf()
        // 找到 AT_MAC 位置并将其 16 字节值清零
        val macOffset = findAtMacValueOffset(copy) ?: return false
        for (i in 0 until 16) copy[macOffset + i] = 0
        val computed = computeAtMac(copy, keys)
        return computed.contentEquals(expectedMac)
    }

    /**
     * 构造 EAP-Response / Identity (用于标准 EAP-Request/Identity)
     */
    fun buildEapIdentityResponse(identifier: Int, identity: String): ByteArray {
        val idBytes = identity.toByteArray(Charsets.US_ASCII)
        val totalLen = 5 + idBytes.size
        val out = ByteArray(totalLen)
        out[0] = EAP_CODE_RESPONSE.toByte()
        out[1] = identifier.toByte()
        out[2] = ((totalLen ushr 8) and 0xFF).toByte()
        out[3] = (totalLen and 0xFF).toByte()
        out[4] = EAP_TYPE_IDENTITY.toByte()
        System.arraycopy(idBytes, 0, out, 5, idBytes.size)
        return out
    }

    /**
     * 构造 EAP-Response / AKA-Identity (Subtype=5)
     */
    fun buildAkaIdentityResponse(identifier: Int, eapType: Int, identity: String): ByteArray {
        val idBytes = identity.toByteArray(Charsets.US_ASCII)
        val attrBodyLen = 2 + idBytes.size
        val attrTotalLen = ((2 + attrBodyLen + 3) / 4) * 4
        val totalLen = 8 + attrTotalLen

        val out = ByteArray(totalLen)
        out[0] = EAP_CODE_RESPONSE.toByte()
        out[1] = identifier.toByte()
        out[2] = ((totalLen ushr 8) and 0xFF).toByte()
        out[3] = (totalLen and 0xFF).toByte()
        out[4] = eapType.toByte()
        out[5] = SUBTYPE_AKA_IDENTITY.toByte()
        out[6] = 0
        out[7] = 0
        // AT_IDENTITY (Type=14)
        out[8] = AT_IDENTITY.toByte()
        out[9] = (attrTotalLen / 4).toByte()
        out[10] = ((idBytes.size ushr 8) and 0xFF).toByte()
        out[11] = (idBytes.size and 0xFF).toByte()
        System.arraycopy(idBytes, 0, out, 12, idBytes.size)
        return out
    }

    /**
     * 构造 EAP-Response / AKA-Challenge (Subtype=1, 含 AT_RES + AT_MAC)
     */
    fun buildAkaChallengeResponse(
        identifier: Int,
        eapType: Int,
        res: ByteArray,
        keys: EapAkaKeys
    ): ByteArray {
        val resAttrTotalLen = ((4 + res.size + 3) / 4) * 4
        val macAttrTotalLen = 20 // 2B header + 2B reserved + 16B MAC
        val totalLen = 8 + resAttrTotalLen + macAttrTotalLen

        val out = ByteArray(totalLen)
        out[0] = EAP_CODE_RESPONSE.toByte()
        out[1] = identifier.toByte()
        out[2] = ((totalLen ushr 8) and 0xFF).toByte()
        out[3] = (totalLen and 0xFF).toByte()
        out[4] = eapType.toByte()
        out[5] = SUBTYPE_AKA_CHALLENGE.toByte()
        out[6] = 0
        out[7] = 0

        // AT_RES (Type=3): 2B 长度单位是 BIT (RFC 4187 Section 10.8)
        val resBitLen = res.size * 8
        out[8] = AT_RES.toByte()
        out[9] = (resAttrTotalLen / 4).toByte()
        out[10] = ((resBitLen ushr 8) and 0xFF).toByte()
        out[11] = (resBitLen and 0xFF).toByte()
        System.arraycopy(res, 0, out, 12, res.size)

        // AT_MAC (Type=11): 先占位全 0 计算 MAC
        val macAttrStart = 8 + resAttrTotalLen
        out[macAttrStart] = AT_MAC.toByte()
        out[macAttrStart + 1] = 5 // 20 bytes
        out[macAttrStart + 2] = 0
        out[macAttrStart + 3] = 0

        val mac = computeAtMac(out, keys)
        System.arraycopy(mac, 0, out, macAttrStart + 4, 16)
        return out
    }

    /**
     * 构造 EAP-Response / AKA-Synchronization-Failure (Subtype=4, 含 AT_AUTS)
     * 注意: RFC 4187 10.9 中 AT_AUTS 无 2 字节保留字段 (Type 1B + Len 1B(=4) + AUTS 14B = 16B)
     */
    fun buildAkaSyncFailureResponse(identifier: Int, eapType: Int, auts: ByteArray): ByteArray {
        val out = ByteArray(24)
        out[0] = EAP_CODE_RESPONSE.toByte()
        out[1] = identifier.toByte()
        out[2] = 0
        out[3] = 24
        out[4] = eapType.toByte()
        out[5] = SUBTYPE_AKA_SYNC_FAILURE.toByte()
        out[6] = 0
        out[7] = 0
        out[8] = AT_AUTS.toByte()
        out[9] = 4 // 16 bytes
        System.arraycopy(auts, 0, out, 10, minOf(auts.size, 14))
        return out
    }

    /**
     * 构造 EAP-Response / AKA-Notification (Subtype=12)
     */
    fun buildAkaNotificationResponse(identifier: Int, eapType: Int): ByteArray {
        val out = ByteArray(8)
        out[0] = EAP_CODE_RESPONSE.toByte()
        out[1] = identifier.toByte()
        out[2] = 0
        out[3] = 8
        out[4] = eapType.toByte()
        out[5] = SUBTYPE_AKA_NOTIFICATION.toByte()
        return out
    }

    private fun computeAtMac(eapPacketWithZeroMac: ByteArray, keys: EapAkaKeys): ByteArray {
        val full = if (keys.isPrime) {
            hmacSha256(keys.kAut, eapPacketWithZeroMac)
        } else {
            hmacSha1(keys.kAut, eapPacketWithZeroMac)
        }
        return full.copyOfRange(0, 16)
    }

    private fun findAtMacValueOffset(raw: ByteArray): Int? {
        if (raw.size < 8) return null
        val len = minOf(((raw[2].toInt() and 0xFF) shl 8) or (raw[3].toInt() and 0xFF), raw.size)
        var pos = 8
        while (pos + 2 <= len) {
            val attrType = raw[pos].toInt() and 0xFF
            val attrLenBytes = (raw[pos + 1].toInt() and 0xFF) * 4
            if (attrLenBytes < 4 || pos + attrLenBytes > len) break
            if (attrType == AT_MAC && attrLenBytes >= 20) {
                return pos + 4
            }
            pos += attrLenBytes
        }
        return null
    }

    private fun hmacSha1(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))
        return mac.doFinal(data)
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun prfPrimeSha256(key: ByteArray, seed: ByteArray): ByteArray {
        val outLen = 208
        val out = ByteArrayOutputStream()
        var prev = ByteArray(0)
        var counter = 1
        while (out.size() < outLen) {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            mac.update(prev)
            mac.update(seed)
            mac.update(counter.toByte())
            prev = mac.doFinal()
            out.write(prev)
            counter++
        }
        return out.toByteArray().copyOfRange(0, outLen)
    }

    /**
     * RFC 4187 Appendix A / FIPS 186-2 Change Notice 1 SHA-1 G(t, c) PRF
     */
    fun fips1862Prf(mk20: ByteArray, outLen: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val xkey = mk20.copyOf(20)
        while (out.size() < outLen) {
            for (i in 0..1) {
                val block = ByteArray(64)
                System.arraycopy(xkey, 0, block, 0, 20) // 后 44 字节补 0
                val w = sha1CompressStandardIv(block)
                out.write(w)
                // XKEY = (1 + XKEY + w) mod 2^160
                addMod2Pow160(xkey, w)
            }
        }
        return out.toByteArray().copyOfRange(0, outLen)
    }

    private fun addMod2Pow160(xkey: ByteArray, w: ByteArray) {
        var carry = 1
        for (i in 19 downTo 0) {
            val sum = (xkey[i].toInt() and 0xFF) + (w[i].toInt() and 0xFF) + carry
            xkey[i] = (sum and 0xFF).toByte()
            carry = sum ushr 8
        }
    }

    private fun sha1CompressStandardIv(block64: ByteArray): ByteArray {
        val w = IntArray(80)
        for (i in 0 until 16) {
            val o = i * 4
            w[i] = ((block64[o].toInt() and 0xFF) shl 24) or
                ((block64[o + 1].toInt() and 0xFF) shl 16) or
                ((block64[o + 2].toInt() and 0xFF) shl 8) or
                (block64[o + 3].toInt() and 0xFF)
        }
        for (i in 16 until 80) {
            val v = w[i - 3] xor w[i - 8] xor w[i - 14] xor w[i - 16]
            w[i] = (v shl 1) or (v ushr 31)
        }

        var a = 0x67452301
        var b = 0xEFCDAB89.toInt()
        var c = 0x98BADCFE.toInt()
        var d = 0x10325476
        var e = 0xC3D2E1F0.toInt()

        for (i in 0 until 80) {
            val f: Int
            val k: Int
            when {
                i < 20 -> {
                    f = (b and c) or (b.inv() and d)
                    k = 0x5A827999
                }
                i < 40 -> {
                    f = b xor c xor d
                    k = 0x6ED9EBA1
                }
                i < 60 -> {
                    f = (b and c) or (b and d) or (c and d)
                    k = 0x8F1BBCDC.toInt()
                }
                else -> {
                    f = b xor c xor d
                    k = 0xCA62C1D6.toInt()
                }
            }
            val temp = ((a shl 5) or (a ushr 27)) + f + e + k + w[i]
            e = d
            d = c
            c = (b shl 30) or (b ushr 2)
            b = a
            a = temp
        }

        val h0 = 0x67452301 + a
        val h1 = 0xEFCDAB89.toInt() + b
        val h2 = 0x98BADCFE.toInt() + c
        val h3 = 0x10325476 + d
        val h4 = 0xC3D2E1F0.toInt() + e

        val out = ByteArray(20)
        val hs = intArrayOf(h0, h1, h2, h3, h4)
        for (i in 0 until 5) {
            out[i * 4] = (hs[i] ushr 24).toByte()
            out[i * 4 + 1] = (hs[i] ushr 16).toByte()
            out[i * 4 + 2] = (hs[i] ushr 8).toByte()
            out[i * 4 + 3] = hs[i].toByte()
        }
        return out
    }
}
