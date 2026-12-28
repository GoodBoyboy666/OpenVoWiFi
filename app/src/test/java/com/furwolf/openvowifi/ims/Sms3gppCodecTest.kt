package com.furwolf.openvowifi.ims

import com.furwolf.openvowifi.util.HexUtils
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

class Sms3gppCodecTest {

    private fun buildMtSmsRpData(
        rpMr: Int,
        dcs: Int,
        udl: Int,
        udBytes: ByteArray,
        hasUdh: Boolean = false
    ): ByteArray {
        val tpdu = ByteArrayOutputStream().apply {
            write(if (hasUdh) 0x44 else 0x04) // SMS-DELIVER
            write(0x04) // OA 4 digits
            write(0x81) // TON/NPI
            write(0x21); write(0x43) // "1234"
            write(0x00) // TP-PID
            write(dcs)
            // TP-SCTS (7 bytes)
            write(byteArrayOf(0x62, 0x21, 0x82.toByte(), 0x12, 0x00, 0x00, 0x00))
            write(udl and 0xFF)
            write(udBytes)
        }.toByteArray()

        return ByteArrayOutputStream().apply {
            write(0x01) // RP-DATA (Network -> MS)
            write(rpMr and 0xFF)
            write(0x03); write(0x91); write(0x44); write(0x07) // SMSC +4470
            write(0x00) // RP-DA len = 0
            write(tpdu.size)
            write(tpdu)
        }.toByteArray()
    }

    @Test
    fun decodeCorruptedOrTruncatedSmsDeliver_returnsMalformed() {
        // 1. 截短的 UCS-2 正文（声明 udl=10，但实际只给 6 字节）
        val truncatedUcs2 = buildMtSmsRpData(
            rpMr = 0x11,
            dcs = 0x08,
            udl = 10,
            udBytes = "验证码".toByteArray(Charsets.UTF_16BE) // 6B
        )
        val res1 = Sms3gppCodec.decodeRpMessage(truncatedUcs2)
        assertTrue("截短 UCS-2 应返回 Malformed，实际=$res1", res1 is Sms3gppCodec.DecodedRpMessage.Malformed)
        assertEquals(0x11, (res1 as Sms3gppCodec.DecodedRpMessage.Malformed).rpMsgRef)
        assertEquals(96, res1.cause)

        // 2. 奇数字节的 UCS-2 正文
        val oddUcs2 = buildMtSmsRpData(
            rpMr = 0x12,
            dcs = 0x08,
            udl = 5,
            udBytes = byteArrayOf(0x00, 0x41, 0x00, 0x42, 0x00)
        )
        val res2 = Sms3gppCodec.decodeRpMessage(oddUcs2)
        assertTrue("奇数长度 UCS-2 应返回 Malformed，实际=$res2", res2 is Sms3gppCodec.DecodedRpMessage.Malformed)

        // 3. 孤立高代理码元（非法 UTF-16BE）
        val loneHighSurrogate = buildMtSmsRpData(
            rpMr = 0x13,
            dcs = 0x08,
            udl = 4,
            udBytes = byteArrayOf(0x00, 0x41, 0xD8.toByte(), 0x3D)
        )
        val res3 = Sms3gppCodec.decodeRpMessage(loneHighSurrogate)
        assertTrue("孤立高代理码元应返回 Malformed，实际=$res3", res3 is Sms3gppCodec.DecodedRpMessage.Malformed)

        // 4. RP-UD 长度越界截短
        val truncatedRp = truncatedUcs2.copyOfRange(0, truncatedUcs2.size - 4)
        val res4 = Sms3gppCodec.decodeRpMessage(truncatedRp)
        assertTrue("RP-UD 截短应返回 Malformed，实际=$res4", res4 is Sms3gppCodec.DecodedRpMessage.Malformed)

        // 5. GSM-7 TP-UD 截短（声明 16 septets 需 14B，但只给 4B）
        val truncatedGsm7 = buildMtSmsRpData(
            rpMr = 0x14,
            dcs = 0x00,
            udl = 16,
            udBytes = byteArrayOf(0x41, 0x42, 0x43, 0x44)
        )
        val res5 = Sms3gppCodec.decodeRpMessage(truncatedGsm7)
        assertTrue("截短 GSM-7 应返回 Malformed，实际=$res5", res5 is Sms3gppCodec.DecodedRpMessage.Malformed)

        // 6. TP-MTI=2 (SMS-STATUS-REPORT) 不应误解析为普通短信或损坏短信，应返回 Unknown(102)
        val statusReportTpdu = byteArrayOf(0x02, 0x01, 0x04, 0x81.toByte(), 0x21, 0x43)
        val statusReportRp = ByteArrayOutputStream().apply {
            write(0x01); write(0x15)
            write(0x03); write(0x91); write(0x44); write(0x07)
            write(0x00)
            write(statusReportTpdu.size)
            write(statusReportTpdu)
        }.toByteArray()
        val res6 = Sms3gppCodec.decodeRpMessage(statusReportRp)
        assertTrue("SMS-STATUS-REPORT 应返回 Unknown(102)，实际=$res6", res6 is Sms3gppCodec.DecodedRpMessage.Unknown && res6.mti == 102)
    }

    @Test
    fun decodeValidUcs2WithEmoji_succeeds() {
        val text = "验证码 123456 😀"
        val utf16 = text.toByteArray(Charsets.UTF_16BE)
        val rpData = buildMtSmsRpData(rpMr = 0x20, dcs = 0x08, udl = utf16.size, udBytes = utf16)
        val decoded = Sms3gppCodec.decodeRpMessage(rpData)
        assertTrue(decoded is Sms3gppCodec.DecodedRpMessage.MtSms)
        val mt = decoded as Sms3gppCodec.DecodedRpMessage.MtSms
        assertEquals(0x20, mt.rpMsgRef)
        assertEquals(text, mt.text)
    }

    @Test
    fun buildRpError_encodesCause96() {
        val err = Sms3gppCodec.buildRpError(rpMsgRef = 0x2A, cause = 96)
        assertArrayEquals(byteArrayOf(0x04, 0x2A, 0x01, 0x60), err)
    }

    @Test
    fun encodeLongUcs2SmsWithEmojiAt67CodeUnitBoundary_doesNotSplitSurrogatePair() {
        // 66 个 BMP 中文字符 (132 字节) + 1 个 4 字节 emoji (跨在 134 字节边界) + 后续正文
        val original = "测".repeat(66) + "😀" + "后面的正常文字🚀结束"
        var rpMr = 1
        var tpMr = 1
        val parts = Sms3gppCodec.encodeMoSmsParts(
            nextRpMr = { rpMr++ },
            nextTpMr = { tpMr++ },
            concatRef = 0x42,
            smscNumber = "+447785016005",
            destNumber = "+447700900001",
            text = original
        )

        assertEquals(2, parts.size)

        val strictDecoder = Charsets.UTF_16BE.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)

        val rebuilt = StringBuilder()
        for ((_, rpData) in parts) {
            // 解析 RP-DATA (MS->Network): [0]=0x00, [1]=rpMr, [2]=oaLen(0), [3]=daLen, ... tpduLen, tpdu
            val daLen = rpData[3].toInt() and 0xFF
            val tpduLenOffset = 4 + daLen
            val tpduLen = rpData[tpduLenOffset].toInt() and 0xFF
            val tpdu = rpData.copyOfRange(tpduLenOffset + 1, tpduLenOffset + 1 + tpduLen)

            // SMS-SUBMIT: [0]=flags, [1]=tpMr, [2]=daDigits, [3]=tonNpi, [4..4+daBytes-1]=da, pid, dcs, vp, udl, udh(6B), ucs2
            val daDigits = tpdu[2].toInt() and 0xFF
            val daByteLen = (daDigits + 1) / 2
            val udlPos = 4 + daByteLen + 3 // pid + dcs + vp
            val udl = tpdu[udlPos].toInt() and 0xFF
            val udhLen = 1 + (tpdu[udlPos + 1].toInt() and 0xFF)
            val textBytes = tpdu.copyOfRange(udlPos + 1 + udhLen, udlPos + 1 + udl)

            assertTrue("每片 UCS-2 字节数不应超过 134B，实际=${textBytes.size}", textBytes.size <= 134)
            assertEquals("每片 UCS-2 字节数必须为偶数", 0, textBytes.size % 2)
            // 严格解码：如果代理对被劈开，strictDecoder 会直接抛 MalformedInputException
            val partText = strictDecoder.decode(ByteBuffer.wrap(textBytes)).toString()
            assertTrue("分片正文不应出现 U+FFFD 乱码: ${HexUtils.bytesToHex(textBytes)}", !partText.contains('\uFFFD'))
            rebuilt.append(partText)
        }

        assertEquals(original, rebuilt.toString())
    }
}
