package com.furwolf.openvowifi.sim

import com.furwolf.openvowifi.util.HexUtils

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.se.omapi.Channel
import android.se.omapi.Reader
import android.se.omapi.SEService
import android.se.omapi.Session
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import android.util.Base64
import dagger.hilt.android.qualifiers.ApplicationContext
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class SimProbeEngine @Inject constructor(
    @ApplicationContext private val context: Context
) {

    private data class TelephonyTarget(val label: String, val tm: TelephonyManager)
    private data class AppAuthTarget(val appName: String, val appType: Int)
    private class AidEntry(val label: String, val aid: ByteArray)

    data class Summary(
        var hasCarrierPrivileges: Boolean = false,
        var iccAuthAllowed: Boolean = false,
        var omapiConnected: Boolean = false,
        var omapiIsdrAllowed: Boolean = false,
        var omapiUsimOpened: Boolean = false,
        var omapiUsimAuthReachedCard: Boolean = false
    )

    companion object {
        // GlobalPlatform ARA-M AID
        private val AID_ARA_M = hexToBytes("A00000015141434C00")
        // GSMA SGP.22 ISD-R AID (EasyEUICC 等 LPA 使用)
        private val AID_ISDR = hexToBytes("A0000005591010FFFFFFFF8900000100")
        // 3GPP USIM / ISIM 部分匹配前缀
        private val AID_USIM_PREFIX = hexToBytes("A0000000871002")
        private val AID_ISIM_PREFIX = hexToBytes("A0000000871004")

        // GP SEAC GET DATA (ALL ARA-M rules)
        private val APDU_ARAM_GET_ALL = hexToBytes("80CAFF4000")
        // GP SEAC GET DATA (NEXT)
        private val APDU_ARAM_GET_NEXT = hexToBytes("80CAFF6000")
        // SGP.22 ES10c GetEuiccData (Tag 5A = EID)，纯只读
        private val APDU_ISDR_GET_EID = hexToBytes("80E2910006BF3E035C015A00")

        // 构造无害的假 3G/AKA 鉴权挑战（16B RAND + 16B AUTN，不会改变卡状态或锁卡）
        private fun buildFakeAkaChallengePayload(): ByteArray {
            val payload = ByteArray(34)
            payload[0] = 0x10 // RAND len = 16
            for (i in 1..16) payload[i] = 0x11
            payload[17] = 0x10 // AUTN len = 16
            for (i in 18..33) payload[i] = 0x22
            return payload
        }

        // 3GPP TS 31.102 AUTHENTICATE (3G/AKA context, P2=0x81)
        private fun buildFakeAkaAuthenticateApdu(): ByteArray {
            val data = buildFakeAkaChallengePayload()
            val apdu = ByteArray(5 + data.size + 1)
            apdu[0] = 0x00 // CLA (OMAPI 会自动填入逻辑通道号)
            apdu[1] = 0x88.toByte() // INS = AUTHENTICATE
            apdu[2] = 0x00 // P1
            apdu[3] = 0x81.toByte() // P2 = 3G/AKA security context
            apdu[4] = data.size.toByte() // Lc = 0x22 (34)
            System.arraycopy(data, 0, apdu, 5, data.size)
            apdu[apdu.size - 1] = 0x00 // Le
            return apdu
        }

        fun hexToBytes(hex: String): ByteArray = HexUtils.hexToBytes(hex)
        fun bytesToHex(bytes: ByteArray?): String = HexUtils.bytesToHex(bytes)
        fun getStatusWord(resp: ByteArray?): String = HexUtils.getStatusWord(resp)
    }

    fun runAllProbes(log: (String) -> Unit) {
        val summary = Summary()

        log("========================================")
        log("SIM / OMAPI VoWiFi 兼容性诊断")
        log("========================================")
        printDeviceAndAppInfo(log)

        log("\n----------------------------------------")
        log("[测试 1] Android Carrier Privileges & Telephony 鉴权")
        log("----------------------------------------")
        probeTelephony(summary, log)

        log("\n----------------------------------------")
        log("[测试 2] Android OMAPI (SecureElement) 探测")
        log("----------------------------------------")
        probeOmapi(summary, log)

        log("\n========================================")
        log("【综合结论】")
        log("========================================")
        log("1. Android Carrier Privileges : ${if (summary.hasCarrierPrivileges) "✅ 支持" else "❌ 无"}")
        log("2. getIccAuthentication 调用   : ${if (summary.iccAuthAllowed) "✅ 可调用" else "❌ 无权限"}")
        log("3. OMAPI 服务连接              : ${if (summary.omapiConnected) "✅ 正常" else "❌ 失败"}")
        log("4. OMAPI -> ISD-R             : ${if (summary.omapiIsdrAllowed) "✅ 可访问" else "❌ 被 ARA-M 拦截"}")
        log("5. OMAPI -> USIM/ISIM 通道     : ${if (summary.omapiUsimOpened) "✅ 打开成功" else "❌ 无法打开"}")
        log("6. OMAPI -> USIM AKA 鉴权通道  : ${if (summary.omapiUsimAuthReachedCard) "✅ 可正常调用" else "❌ 不可用"}")

        log("")
        when {
            summary.omapiUsimAuthReachedCard -> {
                log("👉 结论：当前卡片已放行 OMAPI USIM AKA 鉴权，可直接点击「上线 VoWiFi」使用短信与语音通话功能。")
            }
            summary.hasCarrierPrivileges -> {
                log("👉 结论：当前应用已获得 Android Carrier Privileges，但 OMAPI USIM 通道未放行。")
            }
            summary.omapiIsdrAllowed -> {
                log("👉 结论：当前卡片的 ARA-M 仅放行了 ISD-R（写卡管理），未开放 USIM 鉴权通道，暂无法免 Root 建立 VoWiFi。")
            }
            else -> {
                log("👉 结论：当前应用签名未命中卡片 ARA-M 访问规则。")
                log("   请使用卡片 ARA-M 白名单对应的签名证书打包，或将上方 SHA-1 写入支持自定义 ARA-M 的 eUICC 卡片。")
            }
        }
    }

    private fun printDeviceAndAppInfo(log: (String) -> Unit) {
        log("设备型号 : ${Build.MANUFACTURER} ${Build.MODEL}")
        log("系统版本 : Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
        log("应用包名 : ${context.packageName}")

        try {
            val pkgInfo = context.packageManager.getPackageInfo(
                context.packageName,
                PackageManager.GET_SIGNING_CERTIFICATES
            )
            val signers = pkgInfo.signingInfo?.apkContentsSigners
            if (!signers.isNullOrEmpty()) {
                val certBytes = signers[0].toByteArray()
                val sha1 = bytesToHex(MessageDigest.getInstance("SHA-1").digest(certBytes))
                val sha256 = bytesToHex(MessageDigest.getInstance("SHA-256").digest(certBytes))
                log("当前App签名 SHA-1   : $sha1")
                log("当前App签名 SHA-256 : $sha256")
                log("(若使用支持自定义 ARA-M 的 eUICC 卡片，可将上方 SHA-1 写入访问规则)")
            }
        } catch (e: Throwable) {
            log("读取应用签名失败: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION", "HardwareIds")
    private fun probeTelephony(summary: Summary, log: (String) -> Unit) {
        val defaultTm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
        if (defaultTm == null) {
            log("无法获取 TelephonyManager")
            return
        }

        val subManager = context.getSystemService(Context.TELEPHONY_SUBSCRIPTION_SERVICE) as? SubscriptionManager
        val targets = mutableListOf<TelephonyTarget>()

        try {
            val subs = subManager?.activeSubscriptionInfoList
            if (!subs.isNullOrEmpty()) {
                for (sub in subs) {
                    val label = "卡槽${sub.simSlotIndex + 1} (subId=${sub.subscriptionId}, ${sub.carrierName})"
                    targets.add(TelephonyTarget(label, defaultTm.createForSubscriptionId(sub.subscriptionId)))
                }
            }
        } catch (e: SecurityException) {
            log("提示: 未授予 READ_PHONE_STATE，跳过多卡枚举，仅测默认卡槽 (可点击上方按钮授权后重测)")
        } catch (e: Throwable) {
            log("枚举卡槽异常: ${e.javaClass.simpleName}: ${e.message}")
        }

        if (targets.isEmpty()) {
            targets.add(TelephonyTarget("默认卡槽 (default)", defaultTm))
        }

        val fakeChallengeBase64 = Base64.encodeToString(
            buildFakeAkaChallengePayload(),
            Base64.NO_WRAP
        )

        for ((label, tm) in targets) {
            log("\n>>> 检测 $label")
            try {
                val op = tm.simOperator ?: ""
                val opName = tm.simOperatorName ?: ""
                log("  simState        : ${tm.simState} (5=READY)")
                log("  simOperator     : ${op.ifEmpty { "(empty)" }} ($opName)")
            } catch (e: Throwable) {
                log("  基础状态读取异常 : ${e.javaClass.simpleName}: ${e.message}")
            }

            val hasPriv = try {
                tm.hasCarrierPrivileges()
            } catch (e: Throwable) {
                log("  hasCarrierPrivileges 异常: ${e.javaClass.simpleName}: ${e.message}")
                false
            }
            log("  hasCarrierPrivileges() : $hasPriv")
            if (hasPriv) summary.hasCarrierPrivileges = true

            // 尝试读取 IMSI
            try {
                val imsi = tm.subscriberId
                log("  subscriberId (IMSI)    : ${if (imsi.isNullOrEmpty()) "null/empty" else "${imsi.take(6)}****** (成功读取!)"}")
            } catch (e: SecurityException) {
                log("  subscriberId (IMSI)    : SecurityException (无权限)")
            } catch (e: Throwable) {
                log("  subscriberId (IMSI)    : ${e.javaClass.simpleName}: ${e.message}")
            }

            // 尝试调用 getIccAuthentication (USIM & ISIM)
            val appTypes = listOf(
                AppAuthTarget("USIM", TelephonyManager.APPTYPE_USIM),
                AppAuthTarget("ISIM", TelephonyManager.APPTYPE_ISIM)
            )
            for ((appName, appType) in appTypes) {
                try {
                    val resp = tm.getIccAuthentication(
                        appType,
                        TelephonyManager.AUTHTYPE_EAP_AKA,
                        fakeChallengeBase64
                    )
                    // 注意：如果没抛 SecurityException，说明权限校验通过了！
                    // 因为发的是假 RAND/AUTN，真卡计算 MAC 失败时系统通常返回 null 或同步失败数据
                    summary.iccAuthAllowed = true
                    log("  getIccAuthentication($appName, EAP_AKA): 权限通过! 返回=${resp ?: "null (假挑战MAC校验失败属正常)"}")
                } catch (e: SecurityException) {
                    log("  getIccAuthentication($appName, EAP_AKA): SecurityException (被权限拦截)")
                } catch (e: Throwable) {
                    log("  getIccAuthentication($appName, EAP_AKA): ${e.javaClass.simpleName}: ${e.message}")
                }
            }
        }
    }

    private fun probeOmapi(summary: Summary, log: (String) -> Unit) {
        val latch = CountDownLatch(1)
        val executor = Executors.newSingleThreadExecutor()
        var seService: SEService? = null

        try {
            seService = SEService(context, executor) {
                latch.countDown()
            }

            val connected = latch.await(5, TimeUnit.SECONDS)
            if (!connected || !seService.isConnected) {
                log("OMAPI SEService 连接超时或失败 (部分国产精简ROM可能移除了 SecureElement 服务)")
                return
            }

            summary.omapiConnected = true
            val readers: Array<Reader> = seService.readers
            log("发现 OMAPI Reader 数量: ${readers.size}")
            if (readers.isEmpty()) {
                log("未发现任何 SecureElement Reader")
                return
            }

            for (reader in readers) {
                log("\n>>> Reader: ${reader.name} | 在位(isSecureElementPresent)=${reader.isSecureElementPresent}")
                if (!reader.isSecureElementPresent) continue
                if (!reader.name.startsWith("SIM", ignoreCase = true) &&
                    !reader.name.startsWith("UICC", ignoreCase = true)
                ) {
                    log("  (非 SIM Reader，跳过)")
                    continue
                }

                var session: Session? = null
                try {
                    session = reader.openSession()
                    log("  Session 打开成功, ATR = ${bytesToHex(session.atr)}")

                    // 2a. 尝试读取 ARA-M 规则内容
                    probeAramRules(session, log)

                    // 2b. 测试 ISD-R (EasyEUICC 用)
                    probeIsdr(session, summary, log)

                    // 2c. 尝试探测 EF_DIR 获取真实 AID，再测试 USIM / ISIM 通道与 AUTHENTICATE
                    val discoveredAids = probeEfDir(session, log)
                    probeUsimAndIsim(session, discoveredAids, summary, log)

                } catch (e: Throwable) {
                    log("  打开 Session 失败: ${e.javaClass.simpleName}: ${e.message}")
                } finally {
                    try {
                        session?.closeChannels()
                        session?.close()
                    } catch (_: Throwable) {
                    }
                }
            }
        } catch (e: Throwable) {
            log("OMAPI 探测异常: ${e.javaClass.simpleName}: ${e.message}")
        } finally {
            try {
                seService?.shutdown()
            } catch (_: Throwable) {
            }
            executor.shutdownNow()
        }
    }

    private fun probeAramRules(session: Session, log: (String) -> Unit) {
        log("  [2a] 尝试访问 ARA-M (${bytesToHex(AID_ARA_M)})...")
        var channel: Channel? = null
        try {
            channel = session.openLogicalChannel(AID_ARA_M)
            if (channel == null) {
                log("    打开通道返回 null")
                return
            }
            log("    通道打开成功! selectResp=${bytesToHex(channel.selectResponse)}")
            val resp = channel.transmit(APDU_ARAM_GET_ALL)
            val sw = getStatusWord(resp)
            log("    GET DATA ALL -> SW=$sw, data=${bytesToHex(resp)}")
            if (sw == "6310") {
                val next = channel.transmit(APDU_ARAM_GET_NEXT)
                log("    GET DATA NEXT -> SW=${getStatusWord(next)}, data=${bytesToHex(next)}")
            }
        } catch (e: SecurityException) {
            log("    被拦截: SecurityException (${e.message})")
        } catch (e: Throwable) {
            log("    失败: ${e.javaClass.simpleName}: ${e.message}")
        } finally {
            try { channel?.close() } catch (_: Throwable) {}
        }
    }

    private fun probeIsdr(session: Session, summary: Summary, log: (String) -> Unit) {
        log("  [2b] 尝试访问 ISD-R (${bytesToHex(AID_ISDR)})...")
        var channel: Channel? = null
        try {
            channel = session.openLogicalChannel(AID_ISDR)
            if (channel == null) {
                log("    打开通道返回 null (未找到 ISD-R 或被拒绝)")
                return
            }
            summary.omapiIsdrAllowed = true
            log("    ✅ ISD-R 通道打开成功! selectResp=${bytesToHex(channel.selectResponse)}")
            val eidResp = channel.transmit(APDU_ISDR_GET_EID)
            log("    GetEID 响应 -> SW=${getStatusWord(eidResp)}, raw=${bytesToHex(eidResp)}")
        } catch (e: SecurityException) {
            log("    ❌ 被拦截: SecurityException (${e.message})")
        } catch (e: Throwable) {
            log("    失败: ${e.javaClass.simpleName}: ${e.message}")
        } finally {
            try { channel?.close() } catch (_: Throwable) {}
        }
    }

    private fun probeEfDir(session: Session, log: (String) -> Unit): List<AidEntry> {
        val found = mutableListOf<AidEntry>()
        log("  [2c-1] 尝试通过默认通道读取 EF_DIR (2F00) 发现真实 AID...")
        var channel: Channel? = null
        try {
            channel = session.openLogicalChannel(null)
            if (channel == null) {
                log("    默认通道返回 null")
                return found
            }
            // SELECT EF_DIR (2F00)
            val selResp = channel.transmit(hexToBytes("00A40804022F00"))
            val sw = getStatusWord(selResp)
            log("    SELECT 2F00 -> SW=$sw")
            if (sw == "9000" || sw.startsWith("61")) {
                for (rec in 1..6) {
                    val readCmd = byteArrayOf(0x00, 0xB2.toByte(), rec.toByte(), 0x04, 0x00)
                    val recResp = channel.transmit(readCmd)
                    val recSw = getStatusWord(recResp)
                    if (recSw == "9000" && recResp.size > 2) {
                        val aid = extractAidFromEfDirRecord(recResp)
                        if (aid != null) {
                            val hex = bytesToHex(aid)
                            log("    发现 EF_DIR 记录#$rec AID: $hex")
                            found.add(AidEntry("EF_DIR#$rec", aid))
                        }
                    } else if (recSw == "6A83") {
                        break // Record not found
                    }
                }
            }
        } catch (e: SecurityException) {
            log("    默认通道被拦截: SecurityException (${e.message})")
        } catch (e: Throwable) {
            log("    读取 EF_DIR 失败: ${e.javaClass.simpleName}: ${e.message}")
        } finally {
            try { channel?.close() } catch (_: Throwable) {}
        }
        return found
    }

    private fun probeUsimAndIsim(
        session: Session,
        discoveredAids: List<AidEntry>,
        summary: Summary,
        log: (String) -> Unit
    ) {
        log("  [2c-2] 尝试打开 USIM / ISIM 通道并发送无害 AKA 测试指令...")
        val candidates = mutableListOf<AidEntry>()
        // 优先测试从 EF_DIR 发现的真实 USIM/ISIM AID
        for (entry in discoveredAids) {
            val hex = bytesToHex(entry.aid)
            if (hex.startsWith("A0000000871002") || hex.startsWith("A0000000871004")) {
                candidates.add(entry)
            }
        }
        // 补充标准部分匹配前缀
        candidates.add(AidEntry("USIM前缀", AID_USIM_PREFIX))
        candidates.add(AidEntry("ISIM前缀", AID_ISIM_PREFIX))

        val authApdu = buildFakeAkaAuthenticateApdu()

        for (candidate in candidates) {
            val label = candidate.label
            val aid = candidate.aid
            var channel: Channel? = null
            try {
                log("    尝试 [$label] AID=${bytesToHex(aid)}...")
                channel = try {
                    session.openLogicalChannel(aid, 0x00.toByte())
                } catch (e: Throwable) {
                    // 部分手机/卡片 P2=0x04 才能选中
                    if (e is SecurityException) throw e
                    session.openLogicalChannel(aid, 0x04.toByte())
                }

                if (channel == null) {
                    log("      返回 null (未匹配到此 AID)")
                    continue
                }

                summary.omapiUsimOpened = true
                log("      ✅ 通道打开成功! selectResp=${bytesToHex(channel.selectResponse)}")

                // 发送测试 AUTHENTICATE APDU
                val resp = channel.transmit(authApdu)
                val sw = getStatusWord(resp)
                log("      AUTHENTICATE(假RAND/AUTN) -> SW=$sw, raw=${bytesToHex(resp)}")

                when {
                    sw == "9862" -> {
                        summary.omapiUsimAuthReachedCard = true
                        log("      ✅ SW=9862 (测试挑战 MAC 校验失败属正常现象，确认 USIM AKA 引擎可正常访问)")
                    }
                    sw.startsWith("61") || sw == "9000" -> {
                        summary.omapiUsimAuthReachedCard = true
                        log("      🎯 SIM 卡返回了正常/同步响应 ($sw) -> 证明 AKA 引擎可直接调用!")
                    }
                    sw == "6982" || sw == "6985" -> {
                        log("      ⚠️ 卡片拒绝执行 ($sw: 安全状态或条件不满足)")
                    }
                    else -> {
                        log("      ℹ️ 卡片返回状态字: $sw")
                    }
                }
            } catch (e: SecurityException) {
                log("      ❌ 被拦截: SecurityException (${e.message})")
            } catch (e: Throwable) {
                log("      失败: ${e.javaClass.simpleName}: ${e.message}")
            } finally {
                try { channel?.close() } catch (_: Throwable) {}
            }
        }
    }

    /**
     * 从 EF_DIR 记录 (61 <len> [4F <aidLen> <AID> ...]) 中提取 AID
     */
    private fun extractAidFromEfDirRecord(record: ByteArray): ByteArray? {
        if (record.size < 6) return null
        var i = 0
        // 去掉末尾 2 字节 SW
        val end = record.size - 2
        while (i < end - 2) {
            if (record[i] == 0x61.toByte()) {
                val tplLen = record[i + 1].toInt() and 0xFF
                var j = i + 2
                val tplEnd = minOf(j + tplLen, end)
                while (j < tplEnd - 2) {
                    val tag = record[j].toInt() and 0xFF
                    val len = record[j + 1].toInt() and 0xFF
                    if (tag == 0x4F && j + 2 + len <= tplEnd) {
                        return record.copyOfRange(j + 2, j + 2 + len)
                    }
                    j += 2 + len
                }
                break
            }
            i++
        }
        return null
    }
}
