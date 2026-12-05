package com.furwolf.openvowifi.sim

import com.furwolf.openvowifi.util.HexUtils

import android.content.Context
import android.se.omapi.Channel
import android.se.omapi.SEService
import android.se.omapi.Session
import java.io.Closeable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

data class SimProfileInfo(
    val readerName: String,
    val imsi: String,
    val mcc: String,
    val mnc: String,
    val mncLength: Int,
    val hasIsim: Boolean = false,
    val isimImpi: String? = null,
    val isimDomain: String? = null,
    val isimImpu: String? = null,
    val smscNumber: String? = null
) {
    val mnc3: String get() = mnc.padStart(3, '0')
    val defaultEpdgFqdn: String get() = "epdg.epc.mnc$mnc3.mcc$mcc.pub.3gppnetwork.org"
    val defaultEapAkaNai: String get() = "0$imsi@nai.epc.mnc$mnc3.mcc$mcc.3gppnetwork.org"
    val defaultEapAkaPrimeNai: String get() = "6$imsi@nai.epc.mnc$mnc3.mcc$mcc.3gppnetwork.org"

    // 3GPP TS 23.003 IMS 身份（优先用 ISIM 卡内值，无 ISIM 则从 USIM IMSI 自动派生）
    val imsDomain: String get() = isimDomain?.takeIf { it.isNotBlank() } ?: "ims.mnc$mnc3.mcc$mcc.3gppnetwork.org"
    val imsImpi: String get() = isimImpi?.takeIf { it.isNotBlank() } ?: "$imsi@$imsDomain"
    val imsImpu: String get() = isimImpu?.takeIf { it.isNotBlank() } ?: "sip:$imsi@$imsDomain"
}

sealed class AkaAuthResult {
    data class Success(val res: ByteArray, val ck: ByteArray, val ik: ByteArray) : AkaAuthResult()
    data class SyncFailure(val auts: ByteArray) : AkaAuthResult()
    data class Error(val sw: String, val rawHex: String, val message: String) : AkaAuthResult()
}

/**
 * 基于 Android OMAPI 的通用 USIM / ISIM 客户端（适配任意已激活的 eSIM Profile）：
 * - 打开 USIM 逻辑通道 (A0000000871002)，读取 EF_IMSI (6F07)、EF_AD (6FAD)、EF_SMSP (6F42)
 * - 自动尝试打开 ISIM 逻辑通道 (A0000000871004)，读取 EF_IMPI (6F02)、EF_DOMAIN (6F03)、EF_IMPU (6F04)
 * - 支持对 USIM（ePDG EAP-AKA）与 ISIM/USIM（IMS-AKA）执行硬件 AUTHENTICATE (00 88 00 81)
 */
class OmapiUsimClient(private val context: Context) : Closeable {

    private var executor: ExecutorService? = null
    private var seService: SEService? = null
    private var session: Session? = null
    private var usimChannel: Channel? = null
    private var isimChannel: Channel? = null
    var activeReaderName: String = ""
        private set

    companion object {
        private val AID_USIM_PREFIX = HexUtils.hexToBytes("A0000000871002")
        private val AID_ISIM_PREFIX = HexUtils.hexToBytes("A0000000871004")
        private val THREE_DIGIT_MNC_MCCS = setOf(
            "302", "310", "311", "312", "313", "316", "334", "338", "342", "344",
            "346", "348", "350", "352", "354", "356", "358", "360", "365", "366",
            "376", "708", "722", "732"
        )
    }

    @Synchronized
    fun connect(preferredReader: String? = null, log: (String) -> Unit): Boolean {
        close()
        val latch = CountDownLatch(1)
        val exec = Executors.newSingleThreadExecutor()
        executor = exec

        val svc = SEService(context, exec) { latch.countDown() }
        seService = svc

        if (!latch.await(5, TimeUnit.SECONDS) || !svc.isConnected) {
            log("❌ OMAPI SEService 连接超时")
            close()
            return false
        }

        val simReaders = svc.readers.filter { r ->
            r.isSecureElementPresent &&
                (r.name.startsWith("SIM", ignoreCase = true) || r.name.startsWith("UICC", ignoreCase = true))
        }

        if (simReaders.isEmpty()) {
            log("❌ 未发现在位的 SIM OMAPI Reader")
            close()
            return false
        }

        val orderedReaders = if (!preferredReader.isNullOrBlank()) {
            simReaders.sortedByDescending { it.name.equals(preferredReader, ignoreCase = true) }
        } else {
            simReaders
        }

        for (reader in orderedReaders) {
            try {
                val sess = reader.openSession()
                val ch = openAppChannel(sess, AID_USIM_PREFIX)
                if (ch != null) {
                    session = sess
                    usimChannel = ch
                    activeReaderName = reader.name
                    log("✅ OMAPI 已连接 ${reader.name} 并打开 USIM 逻辑通道")

                    // 顺便探测是否存在独立的 ISIM 应用（可选，很多卡为 USIM-only）
                    isimChannel = try {
                        openAppChannel(sess, AID_ISIM_PREFIX)?.also {
                            log("✅ 检测到独立 ISIM 应用，已打开 ISIM 逻辑通道")
                        }
                    } catch (_: Throwable) {
                        null
                    }
                    if (isimChannel == null) {
                        log("ℹ️ 当前 Profile 无独立 ISIM，IMS 将自动复用 USIM 鉴权与派生身份")
                    }
                    return true
                } else {
                    sess.close()
                }
            } catch (e: SecurityException) {
                log("❌ ${reader.name} 打开 USIM 被拦截 (SecurityException): ${e.message}")
            } catch (e: Throwable) {
                log("⚠️ ${reader.name} 打开 USIM 失败: ${e.javaClass.simpleName}: ${e.message}")
            }
        }

        close()
        return false
    }

    private fun openAppChannel(sess: Session, aid: ByteArray): Channel? {
        return try {
            sess.openLogicalChannel(aid, 0x00.toByte())
        } catch (e: SecurityException) {
            throw e
        } catch (_: Throwable) {
            sess.openLogicalChannel(aid, 0x04.toByte())
        }
    }

    @Synchronized
    fun readProfileInfo(log: (String) -> Unit): SimProfileInfo? {
        val ch = usimChannel ?: run {
            log("❌ USIM 通道未打开")
            return null
        }

        val imsiRaw = selectAndReadBinary(ch, byteArrayOf(0x6F, 0x07), 9, log)
            ?: run {
                log("❌ 读取 EF_IMSI (6F07) 失败")
                return null
            }

        val imsi = decodeImsi(imsiRaw)
        if (imsi.length < 6) {
            log("❌ EF_IMSI 解码异常: raw=${HexUtils.bytesToHex(imsiRaw)} -> '$imsi'")
            return null
        }

        // 读取 EF_AD (6FAD) 判断 MNC 长度 (2位还是3位)
        val adRaw = selectAndReadBinary(ch, byteArrayOf(0x6F, 0xAD.toByte()), 4, log)
        val mcc = imsi.substring(0, 3)
        var mncLen = if (adRaw != null && adRaw.size >= 4) {
            val v = adRaw[3].toInt() and 0x0F
            if (v == 2 || v == 3) v else 0
        } else {
            0
        }
        if (mncLen == 0) {
            mncLen = if (mcc in THREE_DIGIT_MNC_MCCS) 3 else 2
            log("ℹ️ EF_AD 未提供 MNC 长度，按 MCC($mcc) 推断 MNC 长度=$mncLen")
        } else {
            log("✅ 从 EF_AD (6FAD) 读取到 MNC 长度=$mncLen")
        }

        val mnc = imsi.substring(3, 3 + mncLen)

        // 尝试从 USIM EF_SMSP (6F42) 读取短信中心号码 SMSC
        val smsc = readSmscFromEfSmsp(ch)
        if (!smsc.isNullOrBlank()) {
            log("✅ 从 EF_SMSP (6F42) 读取到 SMSC: $smsc")
        }

        // 若存在 ISIM，读取 EF_IMPI (6F02)、EF_DOMAIN (6F03)、EF_IMPU (6F04)
        var isimImpi: String? = null
        var isimDomain: String? = null
        var isimImpu: String? = null
        val iCh = isimChannel
        if (iCh != null) {
            isimImpi = readIsimTlvString(iCh, byteArrayOf(0x6F, 0x02), isRecordFile = false)
            isimDomain = readIsimTlvString(iCh, byteArrayOf(0x6F, 0x03), isRecordFile = false)
            isimImpu = readIsimTlvString(iCh, byteArrayOf(0x6F, 0x04), isRecordFile = true)
            if (!isimDomain.isNullOrBlank()) {
                log("✅ 从 ISIM 读取到 DOMAIN=$isimDomain")
            }
        }

        return SimProfileInfo(
            readerName = activeReaderName,
            imsi = imsi,
            mcc = mcc,
            mnc = mnc,
            mncLength = mncLen,
            hasIsim = iCh != null,
            isimImpi = isimImpi,
            isimDomain = isimDomain,
            isimImpu = isimImpu,
            smscNumber = smsc
        )
    }

    /**
     * ePDG EAP-AKA 鉴权（始终走 USIM）
     */
    @Synchronized
    fun authenticateAka(rand: ByteArray, autn: ByteArray, log: (String) -> Unit): AkaAuthResult {
        val ch = usimChannel ?: return AkaAuthResult.Error("N/A", "", "USIM 通道未打开")
        return executeAuthenticate(ch, "USIM", rand, autn, log)
    }

    /**
     * IMS-AKA 鉴权（若存在 ISIM 则优先走 ISIM，否则自动回退到 USIM）
     */
    @Synchronized
    fun authenticateImsAka(rand: ByteArray, autn: ByteArray, log: (String) -> Unit): AkaAuthResult {
        val iCh = isimChannel
        if (iCh != null) {
            val res = executeAuthenticate(iCh, "ISIM", rand, autn, log)
            if (res !is AkaAuthResult.Error) return res
            log("⚠️ ISIM 鉴权返回错误 (${res.sw})，自动回退尝试 USIM 鉴权...")
        }
        val uCh = usimChannel ?: return AkaAuthResult.Error("N/A", "", "USIM 通道未打开")
        return executeAuthenticate(uCh, "USIM", rand, autn, log)
    }

    private fun executeAuthenticate(
        ch: Channel,
        tagLabel: String,
        rand: ByteArray,
        autn: ByteArray,
        log: (String) -> Unit
    ): AkaAuthResult {
        if (rand.size != 16 || autn.size != 16) {
            return AkaAuthResult.Error("N/A", "", "RAND/AUTN 长度非法: ${rand.size}/${autn.size}")
        }

        val apdu = ByteArray(5 + 34 + 1)
        apdu[0] = 0x00
        apdu[1] = 0x88.toByte()
        apdu[2] = 0x00
        apdu[3] = 0x81.toByte() // 3G/IMS AKA security context
        apdu[4] = 0x22
        apdu[5] = 0x10
        System.arraycopy(rand, 0, apdu, 6, 16)
        apdu[22] = 0x10
        System.arraycopy(autn, 0, apdu, 23, 16)
        apdu[39] = 0x00

        val resp = transmitWithAutoGetResponse(ch, apdu)
        val sw = HexUtils.getStatusWord(resp)
        if (sw != "9000" || resp.size < 4) {
            return AkaAuthResult.Error(sw, HexUtils.bytesToHex(resp), "$tagLabel AUTHENTICATE 返回非 9000: SW=$sw")
        }

        val data = resp.copyOfRange(0, resp.size - 2)
        val tag = data[0].toInt() and 0xFF
        return when (tag) {
            0xDB -> {
                try {
                    var pos = 1
                    val resLen = data[pos++].toInt() and 0xFF
                    val res = data.copyOfRange(pos, pos + resLen)
                    pos += resLen
                    val ckLen = data[pos++].toInt() and 0xFF
                    val ck = data.copyOfRange(pos, pos + ckLen)
                    pos += ckLen
                    val ikLen = data[pos++].toInt() and 0xFF
                    val ik = data.copyOfRange(pos, pos + ikLen)
                    log("✅ $tagLabel AKA 鉴权成功 (0xDB): RES=${res.size}B, CK=${ck.size}B, IK=${ik.size}B")
                    AkaAuthResult.Success(res, ck, ik)
                } catch (e: Throwable) {
                    AkaAuthResult.Error(sw, HexUtils.bytesToHex(resp), "解析 0xDB 响应失败: ${e.message}")
                }
            }
            0xDC -> {
                try {
                    val autsLen = data[1].toInt() and 0xFF
                    val auts = data.copyOfRange(2, 2 + autsLen)
                    log("⚠️ $tagLabel 返回 SQN 同步失败 (0xDC): AUTS=${auts.size}B")
                    AkaAuthResult.SyncFailure(auts)
                } catch (e: Throwable) {
                    AkaAuthResult.Error(sw, HexUtils.bytesToHex(resp), "解析 0xDC 响应失败: ${e.message}")
                }
            }
            else -> AkaAuthResult.Error(sw, HexUtils.bytesToHex(resp), "未知 $tagLabel 响应标签: 0x${String.format("%02X", tag)}")
        }
    }

    private fun readIsimTlvString(ch: Channel, fileId: ByteArray, isRecordFile: Boolean): String? {
        return try {
            if (!selectFile(ch, fileId)) return null
            val raw = if (isRecordFile) {
                readRecord(ch, 1)
            } else {
                readBinaryAuto(ch, 128)
            } ?: return null
            // ISIM TLV 格式: Tag 0x80 + Len + UTF-8/ASCII 字符串
            if (raw.size >= 3 && (raw[0].toInt() and 0xFF) == 0x80) {
                val len = raw[1].toInt() and 0xFF
                if (2 + len <= raw.size) {
                    return String(raw.copyOfRange(2, 2 + len), Charsets.UTF_8).trim()
                }
            }
            null
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * 从 USIM EF_SMSP (6F42) 记录 1 解析 SC-Address (SMSC 号码)
     */
    private fun readSmscFromEfSmsp(ch: Channel): String? {
        return try {
            if (!selectFile(ch, byteArrayOf(0x6F, 0x42))) return null
            val rec = readRecord(ch, 1) ?: return null
            // EF_SMSP 末尾固定 28 字节：ParamInd(1) + DestAddr(12) + SCAddr(12) + PID(1) + DCS(1) + VP(1)
            if (rec.size < 28) return null
            val base = rec.size - 28
            val paramInd = rec[base].toInt() and 0xFF
            // bit 1 == 0 表示 SC Address 有效
            if ((paramInd and 0x02) != 0) return null
            val scStart = base + 13
            val scLen = rec[scStart].toInt() and 0xFF
            if (scLen < 2 || scLen > 11 || scStart + 1 + scLen > rec.size) return null
            val tonNpi = rec[scStart + 1].toInt() and 0xFF
            val digits = decodeSwappedBcd(rec, scStart + 2, scLen - 1)
            if (digits.isEmpty()) return null
            if ((tonNpi and 0x70) == 0x10) "+$digits" else digits
        } catch (_: Throwable) {
            null
        }
    }

    private fun selectFile(ch: Channel, fileId: ByteArray): Boolean {
        val selectAttempts = listOf(
            byteArrayOf(0x00, 0xA4.toByte(), 0x00, 0x04, 0x02, fileId[0], fileId[1]),
            byteArrayOf(0x00, 0xA4.toByte(), 0x00, 0x0C, 0x02, fileId[0], fileId[1]),
            byteArrayOf(0x00, 0xA4.toByte(), 0x08, 0x04, 0x02, fileId[0], fileId[1])
        )
        for (sel in selectAttempts) {
            try {
                val r = transmitWithAutoGetResponse(ch, sel)
                if (HexUtils.getStatusWord(r) == "9000") return true
            } catch (_: Throwable) {
            }
        }
        return false
    }

    private fun readRecord(ch: Channel, recordNum: Int): ByteArray? {
        var resp = transmitWithAutoGetResponse(ch, byteArrayOf(0x00, 0xB2.toByte(), recordNum.toByte(), 0x04, 0x00))
        var sw = HexUtils.getStatusWord(resp)
        if (sw.startsWith("6C") && resp.size >= 2) {
            val le = resp[resp.size - 1]
            resp = transmitWithAutoGetResponse(ch, byteArrayOf(0x00, 0xB2.toByte(), recordNum.toByte(), 0x04, le))
            sw = HexUtils.getStatusWord(resp)
        }
        if (sw != "9000" || resp.size <= 2) return null
        return resp.copyOfRange(0, resp.size - 2)
    }

    private fun readBinaryAuto(ch: Channel, maxLen: Int): ByteArray? {
        var resp = transmitWithAutoGetResponse(ch, byteArrayOf(0x00, 0xB0.toByte(), 0x00, 0x00, maxLen.toByte()))
        var sw = HexUtils.getStatusWord(resp)
        if (sw.startsWith("6C") && resp.size >= 2) {
            val le = resp[resp.size - 1]
            resp = transmitWithAutoGetResponse(ch, byteArrayOf(0x00, 0xB0.toByte(), 0x00, 0x00, le))
            sw = HexUtils.getStatusWord(resp)
        }
        if (sw != "9000" || resp.size <= 2) return null
        return resp.copyOfRange(0, resp.size - 2)
    }

    private fun selectAndReadBinary(
        ch: Channel,
        fileId: ByteArray,
        expectedLen: Int,
        log: (String) -> Unit
    ): ByteArray? {
        if (!selectFile(ch, fileId)) return null
        val res = readBinaryAuto(ch, expectedLen)
        if (res == null) {
            log("⚠️ READ BINARY ${HexUtils.bytesToHex(fileId)} 失败")
        }
        return res
    }

    private fun transmitWithAutoGetResponse(ch: Channel, apdu: ByteArray): ByteArray {
        var resp = ch.transmit(apdu)
        if (resp.size >= 2 && resp[resp.size - 2] == 0x61.toByte()) {
            val le = resp[resp.size - 1]
            resp = ch.transmit(byteArrayOf(0x00, 0xC0.toByte(), 0x00, 0x00, le))
        }
        return resp
    }

    private fun decodeImsi(raw: ByteArray): String {
        if (raw.size < 2) return ""
        val byteLen = raw[0].toInt() and 0xFF
        val maxIdx = minOf(byteLen, raw.size - 1)
        val sb = StringBuilder()
        val firstDigit = (raw[1].toInt() ushr 4) and 0x0F
        if (firstDigit in 0..9) sb.append(firstDigit)
        for (i in 2..maxIdx) {
            val b = raw[i].toInt() and 0xFF
            val lo = b and 0x0F
            val hi = (b ushr 4) and 0x0F
            if (lo in 0..9) sb.append(lo)
            if (hi in 0..9) sb.append(hi)
        }
        return sb.toString()
    }

    private fun decodeSwappedBcd(data: ByteArray, offset: Int, len: Int): String {
        val sb = StringBuilder()
        for (i in 0 until len) {
            val b = data[offset + i].toInt() and 0xFF
            val lo = b and 0x0F
            val hiNibble = (b ushr 4) and 0x0F
            if (lo in 0..9) sb.append(lo) else if (lo == 0x0F) break
            if (hiNibble in 0..9) sb.append(hiNibble) else if (hiNibble == 0x0F) break
        }
        return sb.toString()
    }

    @Synchronized
    override fun close() {
        try { isimChannel?.close() } catch (_: Throwable) {}
        try { usimChannel?.close() } catch (_: Throwable) {}
        try { session?.closeChannels() } catch (_: Throwable) {}
        try { session?.close() } catch (_: Throwable) {}
        try { seService?.shutdown() } catch (_: Throwable) {}
        try { executor?.shutdownNow() } catch (_: Throwable) {}
        isimChannel = null
        usimChannel = null
        session = null
        seService = null
        executor = null
    }
}
