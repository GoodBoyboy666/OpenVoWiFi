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

        data class RpAck(val rpMsgRef: Int) : DecodedRpMessage()
        data class RpError(val rpMsgRef: Int, val cause: Int) : DecodedRpMessage()
        data class DecodeError(val rpMsgRef: Int, val reason: String, val rawHex: String) : DecodedRpMessage()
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

    fun buildRpAck(rpMsgRef: Int): ByteArray = byteArrayOf(
        0x02,
        rpMsgRef.toByte(),
        0x41,
        0x02,
        0x00,
        0x00
    )

    /**
     * 3GPP TS 24.011 RP-ERROR (MS -> Network, MTI=4)
     * 默认 cause=96 (Invalid mandatory information)，促使运营商重发损坏短信
     */
    fun buildRpError(rpMsgRef: Int, cause: Int = 96): ByteArray = byteArrayOf(
        0x04,
        rpMsgRef.toByte(),
        0x01,
        (cause and 0x7F).toByte()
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
            val ucs2 = text.toByteArray(Charsets.UTF_16BE)
            if (ucs2.size <= 140) {
                listOf(encodeSingleUcs2SubmitTpdu(nextTpMr(), destNumber, ucs2, udh = null))
            } else {
                // 按 Unicode 码点切分（每片最多 134 字节 / 67 个 UTF-16 码元），绝不劈开 4 字节 emoji 代理对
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

    private fun decodeRpDataNetworkToMs(data: ByteArray, rpMr: Int): DecodedRpMessage {
        return try {
            var pos = 2
            require(pos < data.size) { "RP-DATA 截短: 缺少 RP-OA 长度" }
            val oaLen = data[pos++].toInt() and 0xFF
            require(pos + oaLen <= data.size) { "RP-DATA 截短: RP-OA 越界 ($oaLen)" }
            val smsc = if (oaLen >= 2) {
                val tonNpi = data[pos].toInt() and 0xFF
                val digits = decodeSwappedBcd(data, pos + 1, oaLen - 1)
                if ((tonNpi and 0x70) == 0x10) "+$digits" else digits
            } else {
                ""
            }
            pos += oaLen

            require(pos < data.size) { "RP-DATA 截短: 缺少 RP-DA 长度" }
            val daLen = data[pos++].toInt() and 0xFF
            require(pos + daLen <= data.size) { "RP-DATA 截短: RP-DA 越界 ($daLen)" }
            pos += daLen

            require(pos < data.size) { "RP-DATA 截短: 缺少 RP-UD 长度" }
            val udLen = data[pos++].toInt() and 0xFF
            require(udLen > 0 && pos + udLen <= data.size) {
                "RP-DATA 截短: RP-UD 声明 ${udLen}B 但剩余 ${data.size - pos}B"
            }
            val tpdu = data.copyOfRange(pos, pos + udLen)
            decodeSmsDeliverTpdu(rpMr, smsc, tpdu)
        } catch (e: Throwable) {
            DecodedRpMessage.DecodeError(
                rpMsgRef = rpMr,
                reason = e.message ?: e.javaClass.simpleName,
                rawHex = HexUtils.bytesToHex(data)
            )
        }
    }

    private fun decodeSmsDeliverTpdu(rpMr: Int, smsc: String, tpdu: ByteArray): DecodedRpMessage.MtSms {
        var p = 0
        require(tpdu.size >= 12) { "SMS-DELIVER TPDU 过短: ${tpdu.size}B" }
        val flags = tpdu[p++].toInt() and 0xFF
        val hasUdh = (flags and 0x40) != 0

        val oaDigitsLen = tpdu[p++].toInt() and 0xFF
        val oaTonNpi = tpdu[p++].toInt() and 0xFF
        val oaByteLen = (oaDigitsLen + 1) / 2
        require(p + oaByteLen <= tpdu.size) { "TP-OA 地址截短: 需要 ${oaByteLen}B" }
        val sender = if ((oaTonNpi and 0x70) == 0x50) {
            val septets = (oaDigitsLen * 4) / 7
            decodeGsm7Bit(tpdu, p, septets, 0)
        } else {
            val digits = decodeSwappedBcd(tpdu, p, oaByteLen)
            if ((oaTonNpi and 0x70) == 0x10) "+$digits" else digits
        }
        p += oaByteLen

        require(p + 10 <= tpdu.size) { "SMS-DELIVER 缺少 PID/DCS/SCTS/UDL 头字段" }
        p++ // TP-PID
        val dcs = tpdu[p++].toInt() and 0xFF
        val timestamp = decodeScts(tpdu, p)
        p += 7

        val udl = tpdu[p++].toInt() and 0xFF
        val udBytes = tpdu.copyOfRange(p, tpdu.size)

        if (hasUdh) {
            require(udBytes.isNotEmpty()) { "声明包含 UDH 但 TP-UD 为空" }
            val udhl = udBytes[0].toInt() and 0xFF
            require(1 + udhl <= udBytes.size) { "UDH 截短: 声明 ${1 + udhl}B 但 TP-UD 仅 ${udBytes.size}B" }
        }

        val concat = if (hasUdh) parseConcatFromUdh(udBytes) else null
        val text = decodeUserData(udBytes, udl, dcs, hasUdh)
        return DecodedRpMessage.MtSms(rpMr, smsc, sender, timestamp, text, dcs, concat)
    }

    private fun parseConcatFromUdh(ud: ByteArray): ConcatInfo? {
        if (ud.size < 6) return null
        val udhl = ud[0].toInt() and 0xFF
        val end = minOf(1 + udhl, ud.size)
        var i = 1
        while (i + 2 <= end) {
            val iei = ud[i].toInt() and 0xFF
            val len = ud[i + 1].toInt() and 0xFF
            if (i + 2 + len > end) break
            if (iei == 0x00 && len == 3) {
                val ref = ud[i + 2].toInt() and 0xFF
                val total = ud[i + 3].toInt() and 0xFF
                val seq = ud[i + 4].toInt() and 0xFF
                if (total > 1 && seq in 1..total) return ConcatInfo(ref, total, seq)
            } else if (iei == 0x08 && len == 4) {
                val ref = ((ud[i + 2].toInt() and 0xFF) shl 8) or (ud[i + 3].toInt() and 0xFF)
                val total = ud[i + 4].toInt() and 0xFF
                val seq = ud[i + 5].toInt() and 0xFF
                if (total > 1 && seq in 1..total) return ConcatInfo(ref, total, seq)
            }
            i += 2 + len
        }
        return null
    }

    private fun decodeUserData(ud: ByteArray, udl: Int, dcs: Int, hasUdh: Boolean): String {
        val codingGroup = (dcs ushr 4) and 0x0F
        val alphabet = when {
            codingGroup in 0..3 || codingGroup == 0x0F -> (dcs ushr 2) and 0x03
            codingGroup in 0x0C..0x0D -> 0
            codingGroup == 0x0E -> 2
            else -> (dcs ushr 2) and 0x03
        }

        return when (alphabet) {
            2 -> {
                require(udl <= ud.size) { "UCS-2 TP-UD 截短: 声明 ${udl}B 但实际 ${ud.size}B" }
                val udhSkip = if (hasUdh) 1 + (ud[0].toInt() and 0xFF) else 0
                require(udhSkip <= udl) { "UCS-2 UDH 长度 ($udhSkip) 超过 TP-UDL ($udl)" }
                val textLen = udl - udhSkip
                require(textLen % 2 == 0) { "UCS-2 正文字节数为奇数: ${textLen}B" }
                if (textLen == 0) {
                    ""
                } else {
                    decodeStrictUtf16Be(ud, udhSkip, textLen)
                }
            }
            1 -> {
                require(udl <= ud.size) { "8-bit TP-UD 截短: 声明 ${udl}B 但实际 ${ud.size}B" }
                val udhSkip = if (hasUdh) 1 + (ud[0].toInt() and 0xFF) else 0
                require(udhSkip <= udl) { "8-bit UDH 长度 ($udhSkip) 超过 TP-UDL ($udl)" }
                if (udhSkip == udl) "" else String(ud.copyOfRange(udhSkip, udl), Charsets.UTF_8)
            }
            else -> {
                val requiredOctets = (udl * 7 + 7) / 8
                require(ud.size >= requiredOctets) {
                    "GSM-7 TP-UD 截短: udl=$udl 需要 ${requiredOctets}B 但实际 ${ud.size}B"
                }
                val skipSeptets = if (hasUdh) {
                    val udhOctets = 1 + (ud[0].toInt() and 0xFF)
                    ((udhOctets * 8) + 6) / 7
                } else {
                    0
                }
                require(skipSeptets <= udl) { "GSM-7 UDH 占 $skipSeptets septets 超过 TP-UDL ($udl)" }
                decodeGsm7Bit(ud, 0, udl, skipSeptets)
            }
        }
    }

    private fun decodeStrictUtf16Be(data: ByteArray, offset: Int, length: Int): String {
        val decoder = Charsets.UTF_16BE.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        val decoded = decoder.decode(ByteBuffer.wrap(data, offset, length)).toString()
        // 额外显式校验不存在孤立高低代理码元
        var i = 0
        while (i < decoded.length) {
            val ch = decoded[i]
            if (Character.isHighSurrogate(ch)) {
                require(i + 1 < decoded.length && Character.isLowSurrogate(decoded[i + 1])) {
                    "非法 UTF-16BE 序列: 孤立高代理码元"
                }
                i += 2
            } else {
                require(!Character.isLowSurrogate(ch)) {
                    "非法 UTF-16BE 序列: 孤立低代理码元"
                }
                i++
            }
        }
        return decoded
    }

    /**
     * 按 Unicode 码点切分 UCS-2 (UTF-16BE) 长短信，保证每个分片 <= maxBytesPerPart 且不拆分代理对 (emoji)
     */
    internal fun splitUcs2ByCodePoints(text: String, maxBytesPerPart: Int = 134): List<ByteArray> {
        require(maxBytesPerPart >= 4 && maxBytesPerPart % 2 == 0) { "非法的 UCS-2 分片上限: $maxBytesPerPart" }
        val parts = mutableListOf<ByteArray>()
        val sb = StringBuilder()
        var currentBytes = 0
        var i = 0
        while (i < text.length) {
            val cp = text.codePointAt(i)
            val charCount = Character.charCount(cp)
            val cpBytes = charCount * 2
            if (currentBytes + cpBytes > maxBytesPerPart && sb.isNotEmpty()) {
                parts.add(sb.toString().toByteArray(Charsets.UTF_16BE))
                sb.setLength(0)
                currentBytes = 0
            }
            sb.append(text, i, i + charCount)
            currentBytes += cpBytes
            i += charCount
        }
        if (sb.isNotEmpty()) {
            parts.add(sb.toString().toByteArray(Charsets.UTF_16BE))
        }
        return parts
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
