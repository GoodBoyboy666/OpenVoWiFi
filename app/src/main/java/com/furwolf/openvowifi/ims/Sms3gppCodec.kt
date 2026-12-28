package com.furwolf.openvowifi.ims

import com.furwolf.openvowifi.util.HexUtils

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

/**
 * 3GPP TS 24.011 (RP-DATA / RP-ACK / RP-ERROR) + 3GPP TS 23.040 (SMS-DELIVER / SMS-SUBMIT)
 * 完整支持：
 * - GSM 7-bit 英文/扩展字符 与 UCS-2 中文/Unicode
 * - 收发长短信 (Concatenated / Multipart SMS, UDH IEI 0x00 / 0x08)
 * - 验证码自动提取辅助
 */
object Sms3gppCodec {

    data class ConcatInfo(
        val refNum: Int,
        val totalParts: Int,
        val partSeq: Int // 1-based
    )

    sealed class DecodedRpMessage {
        data class MtSms(
            val rpMsgRef: Int,
            val smsc: String,
            val sender: String,
            val timestamp: String,
            val text: String,
            val dcs: Int,
            val concat: ConcatInfo? = null
        ) : DecodedRpMessage()

        data class Malformed(
            val rpMsgRef: Int,
            val cause: Int = 96,
            val reason: String,
            val rawHex: String
        ) : DecodedRpMessage()

        data class RpAck(val rpMsgRef: Int) : DecodedRpMessage()
        data class RpError(val rpMsgRef: Int, val cause: Int) : DecodedRpMessage()
        data class Unknown(val mti: Int, val rawHex: String) : DecodedRpMessage()
    }

    fun decodeRpMessage(data: ByteArray): DecodedRpMessage {
        if (data.size < 2) return DecodedRpMessage.Unknown(-1, HexUtils.bytesToHex(data))
        val mti = data[0].toInt() and 0x07
        val rpMr = data[1].toInt() and 0xFF

        return when (mti) {
            1 -> decodeRpDataNetworkToMs(data, rpMr)
            3 -> DecodedRpMessage.RpAck(rpMr)
            5 -> {
                val causeLen = if (data.size > 2) data[2].toInt() and 0xFF else 0
                val cause = if (causeLen >= 1 && data.size > 3) data[3].toInt() and 0x7F else -1
                DecodedRpMessage.RpError(rpMr, cause)
            }
            else -> DecodedRpMessage.Unknown(mti, HexUtils.bytesToHex(data))
        }
    }

    fun buildRpError(rpMsgRef: Int, cause: Int = 96): ByteArray = byteArrayOf(
        0x04,
        (rpMsgRef and 0xFF).toByte(),
        0x01,
        (cause and 0x7F).toByte()
    )

    fun buildRpAck(rpMsgRef: Int): ByteArray = byteArrayOf(
        0x02,
        rpMsgRef.toByte(),
        0x41,
        0x02,
        0x00,
        0x00
    )

    /**
     * 编码一条或多条（长短信自动拆分）MO SMS 的 RP-DATA 列表
     * 返回 List<Pair<rpMr, rpDataBytes>>
     */
    fun encodeMoSmsParts(
        nextRpMr: () -> Int,
        nextTpMr: () -> Int,
        concatRef: Int,
        smscNumber: String,
        destNumber: String,
        text: String
    ): List<Pair<Int, ByteArray>> {
        val gsm7 = tryEncodeGsm7Septets(text)
        val tpdus: List<ByteArray> = if (gsm7 != null) {
            if (gsm7.size <= 160) {
                listOf(encodeSingleGsm7SubmitTpdu(nextTpMr(), destNumber, gsm7, udh = null))
            } else {
                // 长短信每片最多 153 septets，尽量不把 0x1B 转义符拆断在边界
                val chunks = splitGsm7Septets(gsm7, 153)
                val total = minOf(chunks.size, 255)
                chunks.take(total).mapIndexed { idx, part ->
                    val udh = byteArrayOf(0x05, 0x00, 0x03, (concatRef and 0xFF).toByte(), total.toByte(), (idx + 1).toByte())
                    encodeSingleGsm7SubmitTpdu(nextTpMr(), destNumber, part, udh = udh)
                }
            }
        } else {
            if (text.length <= 70) {
                val ucs2 = text.toByteArray(Charsets.UTF_16BE)
                listOf(encodeSingleUcs2SubmitTpdu(nextTpMr(), destNumber, ucs2, udh = null))
            } else {
                val chunks = splitUcs2ByCodePoints(text, maxBytesPerPart = 134)
                val total = minOf(chunks.size, 255)
                chunks.take(total).mapIndexed { idx, part ->
                    val udh = byteArrayOf(0x05, 0x00, 0x03, (concatRef and 0xFF).toByte(), total.toByte(), (idx + 1).toByte())
                    encodeSingleUcs2SubmitTpdu(nextTpMr(), destNumber, part, udh = udh)
                }
            }
        }

        val smscEncoded = encodeSmscAddressValue(smscNumber)
        return tpdus.map { tpdu ->
            val rpMr = nextRpMr() and 0xFF
            val out = ByteArrayOutputStream()
            out.write(0x00) // RP-DATA (MS -> Network)
            out.write(rpMr)
            out.write(0x00) // RP-Originator-Address len = 0
            out.write(smscEncoded.size)
            out.write(smscEncoded)
            out.write(tpdu.size)
            out.write(tpdu)
            rpMr to out.toByteArray()
        }
    }

    /**
     * 从短信正文中提取常见 4~8 位数字验证码（用于通知栏/聊天气泡快捷复制）
     */
    fun extractOtpCode(text: String): String? {
        val keywords = Regex("""(验证码|校验码|动态码|动态密码|确认码|code|otp|pin|passcode|verification|security)""", RegexOption.IGNORE_CASE)
        if (!keywords.containsMatchIn(text)) return null
        // 优先匹配紧跟在关键词后的 4-8 位数字，或独立 4-8 位数字
        val near = Regex("""(?:验证码|校验码|动态码|code|otp|pin|passcode)[：:\s是为is]*?(\d{4,8})\b""", RegexOption.IGNORE_CASE)
            .find(text)?.groupValues?.get(1)
        if (near != null) return near
        val standalone = Regex("""(?<!\d)(\d{4,8})(?!\d)""").find(text)?.groupValues?.get(1)
        return standalone
    }

    internal fun splitUcs2ByCodePoints(text: String, maxBytesPerPart: Int): List<ByteArray> {
        val parts = mutableListOf<ByteArray>()
        var start = 0
        var index = 0
        while (index < text.length) {
            val next = index + Character.charCount(Character.codePointAt(text, index))
            if ((next - start) * 2 > maxBytesPerPart) {
                parts.add(text.substring(start, index).toByteArray(Charsets.UTF_16BE))
                start = index
            }
            index = next
        }
        if (start < index) parts.add(text.substring(start, index).toByteArray(Charsets.UTF_16BE))
        return parts
    }

    private fun decodeRpDataNetworkToMs(data: ByteArray, rpMr: Int): DecodedRpMessage {
        return try {
            var pos = 2
            require(pos < data.size) { "Missing RP-OA length" }
            val oaLen = data[pos++].toInt() and 0xFF
            require(pos + oaLen <= data.size) { "Truncated RP-OA" }
            val smsc = if (oaLen >= 2) {
                val tonNpi = data[pos].toInt() and 0xFF
                val digits = decodeSwappedBcd(data, pos + 1, oaLen - 1)
                if ((tonNpi and 0x70) == 0x10) "+$digits" else digits
            } else {
                ""
            }
            pos += oaLen

            require(pos < data.size) { "Missing RP-DA length" }
            val daLen = data[pos++].toInt() and 0xFF
            require(pos + daLen <= data.size) { "Truncated RP-DA" }
            pos += daLen

            require(pos < data.size) { "Missing RP-UD length" }
            val udLen = data[pos++].toInt() and 0xFF
            require(udLen > 0 && pos + udLen <= data.size) { "Empty or truncated RP-UD" }
            val tpdu = data.copyOfRange(pos, pos + udLen)
            decodeSmsDeliverTpdu(rpMr, smsc, tpdu, data)
        } catch (e: Throwable) {
            DecodedRpMessage.Malformed(
                rpMsgRef = rpMr,
                cause = 96,
                reason = e.message ?: e.javaClass.simpleName,
                rawHex = HexUtils.bytesToHex(data)
            )
        }
    }

    private fun decodeSmsDeliverTpdu(rpMr: Int, smsc: String, tpdu: ByteArray, data: ByteArray): DecodedRpMessage {
        var p = 0
        val flags = tpdu[p++].toInt() and 0xFF
        when (val mti = flags and 0x03) {
            0 -> Unit
            2 -> return DecodedRpMessage.Unknown(mti = 102, rawHex = HexUtils.bytesToHex(data))
            else -> throw IllegalArgumentException("Invalid TP-MTI: $mti")
        }
        val hasUdh = (flags and 0x40) != 0

        require(p + 2 <= tpdu.size) { "Truncated TP-OA header" }
        val oaDigitsLen = tpdu[p++].toInt() and 0xFF
        val oaTonNpi = tpdu[p++].toInt() and 0xFF
        val oaByteLen = (oaDigitsLen + 1) / 2
        require(p + oaByteLen <= tpdu.size) { "Truncated TP-OA" }
        val sender = if ((oaTonNpi and 0x70) == 0x50) {
            val septets = (oaDigitsLen * 4) / 7
            decodeGsm7Bit(tpdu, p, septets, 0)
        } else {
            val digits = decodeSwappedBcd(tpdu, p, oaByteLen)
            if ((oaTonNpi and 0x70) == 0x10) "+$digits" else digits
        }
        p += oaByteLen

        require(p + 1 + 1 + 7 + 1 <= tpdu.size) { "Truncated PID, DCS, SCTS or UDL" }
        p++ // TP-PID
        val dcs = tpdu[p++].toInt() and 0xFF
        val timestamp = decodeScts(tpdu, p)
        p += 7

        val udl = tpdu[p++].toInt() and 0xFF
        val udBytes = tpdu.copyOfRange(p, tpdu.size)

        val concat = if (hasUdh) parseConcatFromUdh(udBytes) else null
        val text = decodeUserData(udBytes, udl, dcs, hasUdh)
        return DecodedRpMessage.MtSms(rpMr, smsc, sender, timestamp, text, dcs, concat)
    }

    private fun udhOctets(ud: ByteArray): Int {
        require(ud.isNotEmpty()) { "Missing UDHL" }
        val length = 1 + (ud[0].toInt() and 0xFF)
        require(length <= ud.size) { "Truncated UDH" }
        return length
    }

    private fun parseConcatFromUdh(ud: ByteArray): ConcatInfo? {
        val end = udhOctets(ud)
        var concat: ConcatInfo? = null
        var i = 1
        while (i < end) {
            require(i + 2 <= end) { "Truncated UDH element header" }
            val iei = ud[i].toInt() and 0xFF
            val len = ud[i + 1].toInt() and 0xFF
            require(i + 2 + len <= end) { "Truncated UDH element" }
            if (iei == 0x00 || iei == 0x08) {
                require(len == (if (iei == 0x00) 3 else 4)) { "Invalid concat IE length" }
                val first = ud[i + 2].toInt() and 0xFF
                val ref = if (len == 3) first else (first shl 8) or (ud[i + 3].toInt() and 0xFF)
                val total = ud[i + len].toInt() and 0xFF
                val seq = ud[i + len + 1].toInt() and 0xFF
                if (concat == null && total > 1 && seq in 1..total) concat = ConcatInfo(ref, total, seq)
            }
            i += 2 + len
        }
        return concat
    }

    private fun decodeUserData(ud: ByteArray, udl: Int, dcs: Int, hasUdh: Boolean): String {
        val codingGroup = (dcs ushr 4) and 0x0F
        val alphabet = when {
            codingGroup in 0..3 || codingGroup == 0x0F -> (dcs ushr 2) and 0x03
            codingGroup in 0x0C..0x0D -> 0
            codingGroup == 0x0E -> 2
            else -> (dcs ushr 2) and 0x03
        }

        val udhSkip = if (hasUdh) udhOctets(ud) else 0
        if (alphabet == 1 || alphabet == 2) {
            require(udl <= ud.size) { "Truncated TP-UD" }
            require(udhSkip <= udl) { "UDH exceeds TP-UDL" }
            val textLen = udl - udhSkip
            if (alphabet == 1) return String(ud, udhSkip, textLen, Charsets.UTF_8)
            require(textLen % 2 == 0) { "Odd UCS-2 payload length" }
            val decoded = Charsets.UTF_16BE.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(ud, udhSkip, textLen)).toString()
            var idx = 0
            while (idx < decoded.length) {
                val ch = decoded[idx]
                if (Character.isHighSurrogate(ch)) {
                    require(idx + 1 < decoded.length && Character.isLowSurrogate(decoded[idx + 1])) {
                        "Unpaired high surrogate in UTF-16BE"
                    }
                    idx += 2
                } else {
                    require(!Character.isLowSurrogate(ch)) { "Unpaired low surrogate in UTF-16BE" }
                    idx++
                }
            }
            return decoded
        }

        val requiredBytes = (udl * 7 + 7) / 8
        require(requiredBytes <= ud.size) { "Truncated GSM-7 TP-UD" }
        val skipSeptets = (udhSkip * 8 + 6) / 7
        require(skipSeptets <= udl) { "UDH exceeds TP-UDL septets" }
        return decodeGsm7Bit(ud, 0, udl, skipSeptets)
    }

    private fun writeSubmitHeader(out: ByteArrayOutputStream, hasUdh: Boolean, tpMr: Int, destNumber: String) {
        out.write(if (hasUdh) 0x51 else 0x11) // UDHI | VPF=Rel | SMS-SUBMIT
        out.write(tpMr and 0xFF)
        val isIntl = destNumber.trim().startsWith("+")
        val cleanDigits = destNumber.filter { it.isDigit() }
        out.write(cleanDigits.length)
        out.write(if (isIntl) 0x91 else 0x81)
        out.write(encodeSwappedBcd(cleanDigits))
        out.write(0x00) // TP-PID
    }

    private fun encodeSingleGsm7SubmitTpdu(tpMr: Int, destNumber: String, septets: IntArray, udh: ByteArray?): ByteArray {
        val out = ByteArrayOutputStream()
        writeSubmitHeader(out, hasUdh = udh != null, tpMr = tpMr, destNumber = destNumber)
        out.write(0x00) // TP-DCS = GSM-7
        out.write(0xA7) // TP-VP = 24h
        if (udh == null) {
            out.write(septets.size)
            out.write(packGsm7Septets(septets, startBitOffset = 0))
        } else {
            val udhSeptets = ((udh.size * 8) + 6) / 7
            val startBit = udhSeptets * 7
            out.write(udhSeptets + septets.size)
            val packed = packGsm7Septets(septets, startBitOffset = startBit)
            System.arraycopy(udh, 0, packed, 0, udh.size)
            out.write(packed)
        }
        return out.toByteArray()
    }

    private fun encodeSingleUcs2SubmitTpdu(tpMr: Int, destNumber: String, ucs2Bytes: ByteArray, udh: ByteArray?): ByteArray {
        val out = ByteArrayOutputStream()
        writeSubmitHeader(out, hasUdh = udh != null, tpMr = tpMr, destNumber = destNumber)
        out.write(0x08) // TP-DCS = UCS-2
        out.write(0xA7) // TP-VP = 24h
        if (udh == null) {
            out.write(ucs2Bytes.size)
            out.write(ucs2Bytes)
        } else {
            out.write(udh.size + ucs2Bytes.size)
            out.write(udh)
            out.write(ucs2Bytes)
        }
        return out.toByteArray()
    }

    private fun splitGsm7Septets(septets: IntArray, maxPerPart: Int): List<IntArray> {
        val parts = mutableListOf<IntArray>()
        var i = 0
        while (i < septets.size) {
            var len = minOf(maxPerPart, septets.size - i)
            // 避免把 0x1B 转义前导码单独留在片尾
            if (i + len < septets.size && len > 1 && septets[i + len - 1] == 0x1B) {
                len--
            }
            parts.add(septets.copyOfRange(i, i + len))
            i += len
        }
        return parts
    }

    private fun encodeSmscAddressValue(smsc: String): ByteArray {
        val isIntl = smsc.trim().startsWith("+")
        val clean = smsc.filter { it.isDigit() }
        if (clean.isEmpty()) return ByteArray(0)
        val bcd = encodeSwappedBcd(clean)
        val out = ByteArray(1 + bcd.size)
        out[0] = (if (isIntl) 0x91 else 0x81).toByte()
        System.arraycopy(bcd, 0, out, 1, bcd.size)
        return out
    }

    private fun encodeSwappedBcd(digits: String): ByteArray {
        val len = (digits.length + 1) / 2
        val out = ByteArray(len)
        for (i in 0 until len) {
            val d1 = digits[i * 2] - '0'
            val d2 = if (i * 2 + 1 < digits.length) digits[i * 2 + 1] - '0' else 0x0F
            out[i] = ((d2 shl 4) or (d1 and 0x0F)).toByte()
        }
        return out
    }

    private fun decodeSwappedBcd(data: ByteArray, offset: Int, byteLen: Int): String {
        val sb = StringBuilder()
        val end = minOf(offset + byteLen, data.size)
        for (i in offset until end) {
            val b = data[i].toInt() and 0xFF
            val lo = b and 0x0F
            val hi = (b ushr 4) and 0x0F
            if (lo in 0..9) sb.append(lo) else if (lo == 0x0F) break
            if (hi in 0..9) sb.append(hi) else if (hi == 0x0F) break
        }
        return sb.toString()
    }

    private fun decodeScts(data: ByteArray, o: Int): String {
        fun bcd2(b: Byte): String {
            val v = b.toInt() and 0xFF
            return "${v and 0x0F}${(v ushr 4) and 0x0F}"
        }
        return "20${bcd2(data[o])}-${bcd2(data[o + 1])}-${bcd2(data[o + 2])} ${bcd2(data[o + 3])}:${bcd2(data[o + 4])}:${bcd2(data[o + 5])}"
    }

    private const val GSM7_BASIC =
        "@£\$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\u001BÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?" +
        "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà"

    private val GSM7_EXT_DECODE = mapOf(
        0x0A to '\u000C', 0x14 to '^', 0x28 to '{', 0x29 to '}', 0x2F to '\\',
        0x3C to '[', 0x3D to '~', 0x3E to ']', 0x40 to '|', 0x65 to '€'
    )

    private val GSM7_EXT_ENCODE = GSM7_EXT_DECODE.entries.associate { (k, v) -> v to k }

    private fun decodeGsm7Bit(data: ByteArray, offset: Int, totalSeptets: Int, skipSeptets: Int): String {
        val sb = StringBuilder()
        var escaped = false
        for (i in skipSeptets until totalSeptets) {
            val bitPos = i * 7
            val byteIdx = offset + (bitPos / 8)
            val bitOffset = bitPos % 8
            if (byteIdx >= data.size) break

            var septet = (data[byteIdx].toInt() and 0xFF) ushr bitOffset
            if (bitOffset > 1 && byteIdx + 1 < data.size) {
                septet = septet or ((data[byteIdx + 1].toInt() and 0xFF) shl (8 - bitOffset))
            }
            septet = septet and 0x7F

            if (escaped) {
                sb.append(GSM7_EXT_DECODE[septet] ?: ' ')
                escaped = false
            } else if (septet == 0x1B) {
                escaped = true
            } else if (septet < GSM7_BASIC.length) {
                sb.append(GSM7_BASIC[septet])
            }
        }
        return sb.toString()
    }

    private fun tryEncodeGsm7Septets(text: String): IntArray? {
        val list = ArrayList<Int>(text.length)
        for (ch in text) {
            val idx = GSM7_BASIC.indexOf(ch)
            if (idx >= 0 && idx != 0x1B) {
                list.add(idx)
            } else {
                val ext = GSM7_EXT_ENCODE[ch] ?: return null
                list.add(0x1B)
                list.add(ext)
            }
        }
        return list.toIntArray()
    }

    private fun packGsm7Septets(septets: IntArray, startBitOffset: Int): ByteArray {
        val totalBits = startBitOffset + septets.size * 7
        val outLen = (totalBits + 7) / 8
        val out = ByteArray(outLen)
        for (i in septets.indices) {
            val bitPos = startBitOffset + i * 7
            val byteIdx = bitPos / 8
            val bitOffset = bitPos % 8
            val v = septets[i] and 0x7F
            out[byteIdx] = (out[byteIdx].toInt() or ((v shl bitOffset) and 0xFF)).toByte()
            if (bitOffset > 1 && byteIdx + 1 < outLen) {
                out[byteIdx + 1] = (out[byteIdx + 1].toInt() or (v ushr (8 - bitOffset))).toByte()
            }
        }
        return out
    }
}
