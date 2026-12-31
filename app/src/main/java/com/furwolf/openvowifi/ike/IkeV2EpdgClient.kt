package com.furwolf.openvowifi.ike

import com.furwolf.openvowifi.sim.AkaAuthResult
import com.furwolf.openvowifi.sim.OmapiUsimClient
import com.furwolf.openvowifi.sim.SimProfileInfo
import com.furwolf.openvowifi.util.HexUtils

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * 纯 Kotlin 实现的 ePDG IKEv2 客户端 (RFC 7296 + RFC 7383 分片重组 + 3GPP TS 24.302)
 * 对接 OmapiUsimClient 完成真实 USIM EAP-AKA / EAP-AKA' 鉴权并获取 IMS 内网 IP 与 P-CSCF 地址。
 */
class IkeV2EpdgClient {

    companion object {
        // Exchange Types
        private const val EXCH_IKE_SA_INIT = 34
        private const val EXCH_IKE_AUTH = 35
        private const val EXCH_INFORMATIONAL = 37

        // Flags
        private const val FLAG_INITIATOR = 0x08

        // Payload Types
        private const val PL_NONE = 0
        private const val PL_SA = 33
        private const val PL_KE = 34
        private const val PL_IDI = 35
        private const val PL_IDR = 36
        private const val PL_CERT = 37
        private const val PL_AUTH = 39
        private const val PL_NONCE = 40
        private const val PL_NOTIFY = 41
        private const val PL_DELETE = 42
        private const val PL_TSI = 44
        private const val PL_TSR = 45
        private const val PL_SK = 46
        private const val PL_CP = 47
        private const val PL_EAP = 48
        private const val PL_SKF = 53 // RFC 7383 IKEv2 Fragmentation

        // Notify Types
        private const val N_NO_PROPOSAL_CHOSEN = 14
        private const val N_INVALID_KE_PAYLOAD = 17
        private const val N_AUTHENTICATION_FAILED = 24
        private const val N_INTERNAL_ADDRESS_FAILURE = 36
        private const val N_FAILED_CP_REQUIRED = 37
        private const val N_TS_UNACCEPTABLE = 38
        private const val N_INITIAL_CONTACT = 16384
        private const val N_NAT_DETECTION_SOURCE_IP = 16388
        private const val N_NAT_DETECTION_DESTINATION_IP = 16389
        private const val N_COOKIE = 16390
        private const val N_MOBIKE_SUPPORTED = 16396
        private const val N_EAP_ONLY_AUTHENTICATION = 16417
        private const val N_IKEV2_FRAGMENTATION_SUPPORTED = 16430
        private const val N_SIGNATURE_HASH_ALGORITHMS = 16431

        // Configuration Payload Attribute Types (RFC 7296 / RFC 7651 / 3GPP TS 24.302)
        private const val CFG_INTERNAL_IP4_ADDRESS = 1
        private const val CFG_INTERNAL_IP4_NETMASK = 2
        private const val CFG_INTERNAL_IP4_DNS = 3
        private const val CFG_INTERNAL_IP6_ADDRESS = 8
        private const val CFG_INTERNAL_IP6_DNS = 10
        private const val CFG_P_CSCF_IP4_ADDRESS = 20
        private const val CFG_P_CSCF_IP6_ADDRESS = 21

        private const val FLAG_RESPONSE = 0x20
        private const val AUTH_METHOD_SHARED_KEY_MIC = 2

        internal const val PORT_IKE = 500
        internal const val PORT_NAT_T = 4500
        internal const val MAX_EPDG_ADDRESS_CANDIDATES = 3
        private const val IKE_SA_INIT_TIMEOUT_MS = 4500
        private const val IKE_AUTH_TIMEOUT_MS = 7000
        private const val DNS_FALLBACK_TIMEOUT_MS = 2500
        private val FALLBACK_DNS_SERVERS = listOf("1.1.1.1", "8.8.8.8")
        internal const val DNS_TYPE_A = 1
        internal const val DNS_TYPE_AAAA = 28

        internal fun normalizeEpdgHost(rawHost: String): String =
            rawHost.trim().removeSurrounding("[", "]").trimEnd('.')

        internal fun isIpLiteral(host: String): Boolean {
            if (host.isEmpty()) return false
            if (host.contains(':')) return true
            val parts = host.split('.')
            if (parts.size != 4) return false
            return parts.all { part ->
                val v = part.toIntOrNull()
                v != null && v in 0..255 && part == v.toString()
            }
        }

        /**
         * 去重并挑选最多 [maxCandidates] 个候选 ePDG 地址：
         * - 优先 IPv4，若同时存在 IPv4 与 IPv6 且上限 >= 2，则至少保留 1 个 IPv6 作为双栈兜底。
         */
        internal fun selectCandidateEpdgAddresses(
            resolved: List<InetAddress>,
            maxCandidates: Int = MAX_EPDG_ADDRESS_CANDIDATES
        ): List<InetAddress> {
            if (resolved.isEmpty() || maxCandidates <= 0) return emptyList()
            val deduped = LinkedHashMap<String, InetAddress>()
            for (addr in resolved) {
                val key = addr.hostAddress ?: continue
                if (!deduped.containsKey(key)) {
                    deduped[key] = addr
                }
            }
            val unique = deduped.values.toList()
            val ipv4 = unique.filterIsInstance<Inet4Address>()
            val ipv6 = unique.filter { it !is Inet4Address }
            return when {
                ipv4.isEmpty() -> ipv6.take(maxCandidates)
                ipv6.isEmpty() -> ipv4.take(maxCandidates)
                maxCandidates == 1 -> listOf(ipv4[0])
                ipv4.size >= maxCandidates -> ipv4.take(maxCandidates - 1) + ipv6.take(1)
                else -> (ipv4 + ipv6).take(maxCandidates)
            }
        }

        internal fun buildDnsQueryPacket(txId: Int, domain: String, qType: Int): ByteArray {
            val out = ByteArrayOutputStream()
            // Header: ID, Flags=0x0100 (RD=1), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
            out.write((txId ushr 8) and 0xFF)
            out.write(txId and 0xFF)
            out.write(0x01); out.write(0x00)
            out.write(0x00); out.write(0x01)
            out.write(0x00); out.write(0x00)
            out.write(0x00); out.write(0x00)
            out.write(0x00); out.write(0x00)
            // Question QNAME
            for (label in domain.trimEnd('.').split('.')) {
                if (label.isEmpty()) continue
                val bytes = label.toByteArray(Charsets.US_ASCII)
                require(bytes.size <= 63) { "DNS label 过长: $label" }
                out.write(bytes.size)
                out.write(bytes)
            }
            out.write(0x00)
            // QTYPE & QCLASS=IN(1)
            out.write((qType ushr 8) and 0xFF)
            out.write(qType and 0xFF)
            out.write(0x00); out.write(0x01)
            return out.toByteArray()
        }

        internal fun parseDnsResponseAddresses(
            response: ByteArray,
            expectedTxId: Int,
            expectedQType: Int
        ): List<InetAddress> {
            if (response.size < 12) return emptyList()
            val txId = readUInt16Static(response, 0)
            if (txId != (expectedTxId and 0xFFFF)) return emptyList()
            val flags = readUInt16Static(response, 2)
            val isResponse = (flags and 0x8000) != 0
            val rcode = flags and 0x000F
            if (!isResponse || rcode != 0) return emptyList()

            val qdCount = readUInt16Static(response, 4)
            val anCount = readUInt16Static(response, 6)
            var pos = 12

            repeat(qdCount) {
                pos = skipDnsName(response, pos)
                if (pos < 0 || pos + 4 > response.size) return emptyList()
                pos += 4 // QTYPE + QCLASS
            }

            val results = mutableListOf<InetAddress>()
            repeat(anCount) {
                pos = skipDnsName(response, pos)
                if (pos < 0 || pos + 10 > response.size) return results
                val rType = readUInt16Static(response, pos)
                val rClass = readUInt16Static(response, pos + 2)
                val rdLen = readUInt16Static(response, pos + 8)
                pos += 10
                if (pos + rdLen > response.size) return results
                if (rClass == 1 && rType == expectedQType) {
                    if (rType == DNS_TYPE_A && rdLen == 4) {
                        results.add(InetAddress.getByAddress(response.copyOfRange(pos, pos + 4)))
                    } else if (rType == DNS_TYPE_AAAA && rdLen == 16) {
                        results.add(InetAddress.getByAddress(response.copyOfRange(pos, pos + 16)))
                    }
                }
                pos += rdLen
            }
            return results
        }

        private fun skipDnsName(data: ByteArray, startOffset: Int): Int {
            var pos = startOffset
            var steps = 0
            while (pos < data.size && steps < 128) {
                steps++
                val len = data[pos].toInt() and 0xFF
                if (len == 0) return pos + 1
                if ((len and 0xC0) == 0xC0) {
                    return if (pos + 2 <= data.size) pos + 2 else -1
                }
                if ((len and 0xC0) != 0) return -1
                pos += 1 + len
            }
            return -1
        }

        internal fun computeMskAuthMac(
            prfId: Int,
            skP: ByteArray,
            realMessage: ByteArray,
            peerNonce: ByteArray,
            idBody: ByteArray,
            msk: ByteArray
        ): ByteArray {
            val prfIdHash = IkeCrypto.prf(prfId, skP, idBody)
            val signedOctets = realMessage + peerNonce + prfIdHash
            val authKey = IkeCrypto.prf(prfId, msk, "Key Pad for IKEv2".toByteArray(Charsets.US_ASCII))
            return IkeCrypto.prf(prfId, authKey, signedOctets)
        }

        internal fun verifyResponderMskAuth(
            prfId: Int,
            skPr: ByteArray,
            realMessage2: ByteArray,
            ni: ByteArray,
            responderIdBody: ByteArray,
            msk: ByteArray,
            authPayloadBody: ByteArray
        ): Boolean {
            if (msk.size != 64 || responderIdBody.size < 4 || authPayloadBody.size <= 4) return false
            if ((authPayloadBody[0].toInt() and 0xFF) != AUTH_METHOD_SHARED_KEY_MIC) return false
            val expectedAuthMac = computeMskAuthMac(prfId, skPr, realMessage2, ni, responderIdBody, msk)
            val actualAuthMac = authPayloadBody.copyOfRange(4, authPayloadBody.size)
            return MessageDigest.isEqual(actualAuthMac, expectedAuthMac)
        }
    }

    data class LiveEpdgTunnel(
        val socket: DatagramSocket,
        val remoteAddr: InetAddress,
        val remotePort: Int,
        val useNonEspMarkerForIke: Boolean,
        val spiI: ByteArray,
        val spiR: ByteArray,
        val ikeKeys: IkeCrypto.IkeSaKeys,
        val childKeys: IkeCrypto.ChildSaKeys,
        val nextIkeMsgId: Int,
        val internalIpv4: List<String>,
        val internalIpv6: List<String>,
        val pcscfIpv4: List<String>,
        val pcscfIpv6: List<String>
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is LiveEpdgTunnel) return false
            return socket == other.socket &&
                remoteAddr == other.remoteAddr &&
                remotePort == other.remotePort &&
                useNonEspMarkerForIke == other.useNonEspMarkerForIke &&
                spiI.contentEquals(other.spiI) &&
                spiR.contentEquals(other.spiR) &&
                ikeKeys == other.ikeKeys &&
                childKeys == other.childKeys &&
                nextIkeMsgId == other.nextIkeMsgId &&
                internalIpv4 == other.internalIpv4 &&
                internalIpv6 == other.internalIpv6 &&
                pcscfIpv4 == other.pcscfIpv4 &&
                pcscfIpv6 == other.pcscfIpv6
        }

        override fun hashCode(): Int {
            var result = socket.hashCode()
            result = 31 * result + remoteAddr.hashCode()
            result = 31 * result + remotePort
            result = 31 * result + useNonEspMarkerForIke.hashCode()
            result = 31 * result + spiI.contentHashCode()
            result = 31 * result + spiR.contentHashCode()
            result = 31 * result + ikeKeys.hashCode()
            result = 31 * result + childKeys.hashCode()
            result = 31 * result + nextIkeMsgId
            result = 31 * result + internalIpv4.hashCode()
            result = 31 * result + internalIpv6.hashCode()
            result = 31 * result + pcscfIpv4.hashCode()
            result = 31 * result + pcscfIpv6.hashCode()
            return result
        }
    }

    data class EpdgResult(
        val success: Boolean,
        val internalIpv4: List<String> = emptyList(),
        val internalIpv6: List<String> = emptyList(),
        val pcscfIpv4: List<String> = emptyList(),
        val pcscfIpv6: List<String> = emptyList(),
        val dnsServers: List<String> = emptyList(),
        val extraAttrs: List<String> = emptyList(),
        val negotiatedIkeSuite: String = "",
        val negotiatedChildSuite: String = "",
        val childSpiI: String = "",
        val childSpiR: String = "",
        val liveTunnel: LiveEpdgTunnel? = null,
        val failureReason: String = ""
    )

    internal data class Payload(val type: Int, val body: ByteArray) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Payload) return false
            return type == other.type && body.contentEquals(other.body)
        }

        override fun hashCode(): Int = 31 * type + body.contentHashCode()
    }

    private data class AuthAttemptConfig(
        val label: String,
        val nai: String,
        val idr: String,
        val eapOnlyNotify: Boolean
    )

    private data class AttemptOutcome(
        val result: EpdgResult,
        val rejectedAtAuth1: Boolean = false,
        val canTryNextAddress: Boolean = false,
        val cancelled: Boolean = false,
        val resolvedInitPort: Int = PORT_IKE
    )

    internal data class IkeSaInitResponse(
        val rawIkeMessage: ByteArray,
        val usedPort: Int,
        val usedNonEspMarker: Boolean,
        val sentMessage1: ByteArray
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is IkeSaInitResponse) return false
            return rawIkeMessage.contentEquals(other.rawIkeMessage) &&
                usedPort == other.usedPort &&
                usedNonEspMarker == other.usedNonEspMarker &&
                sentMessage1.contentEquals(other.sentMessage1)
        }

        override fun hashCode(): Int {
            var result = rawIkeMessage.contentHashCode()
            result = 31 * result + usedPort
            result = 31 * result + usedNonEspMarker.hashCode()
            result = 31 * result + sentMessage1.contentHashCode()
            return result
        }
    }

    fun connectAndAcquireImsConfig(
        usimClient: OmapiUsimClient,
        profile: SimProfileInfo,
        epdgHostOverride: String = "",
        apn: String = "ims",
        naiOverride: String = "",
        keepAlive: Boolean = false,
        log: (String) -> Unit,
        onSocketCreated: ((DatagramSocket) -> Unit)? = null
    ): EpdgResult {
        val epdgHost = normalizeEpdgHost(epdgHostOverride).ifEmpty { profile.defaultEpdgFqdn }
        val apnClean = apn.trim().ifEmpty { "ims" }
        val customNai = naiOverride.trim()
        val initialNai = customNai.ifEmpty { profile.defaultEapAkaNai }

        log("目标 ePDG 域名/IP : $epdgHost")
        log("目标 APN (IDr)    : $apnClean")
        log("初始 NAI (IDi)    : ${maskNaiForLog(initialNai)}")

        // 1. DNS 解析（支持多 IP 候选，默认最多尝试 3 个；系统 DNS 失败时自动回退公共 DNS 查询 A/AAAA）
        val resolvedAll = resolveEpdgAddresses(epdgHost, log, onSocketCreated)
        if (resolvedAll.isEmpty()) {
            val msg = "DNS 解析失败 ($epdgHost): 系统 DNS 与公共 DNS 兜底均未返回可用 IP"
            log("❌ $msg")
            return EpdgResult(false, failureReason = msg)
        }
        val candidateAddrs = selectCandidateEpdgAddresses(resolvedAll, MAX_EPDG_ADDRESS_CANDIDATES)
        log("DNS 解析成功 (${resolvedAll.size} 条): ${resolvedAll.joinToString { it.hostAddress ?: "?" }}")
        if (resolvedAll.size > 1) {
            log("候选 ePDG 地址 (${candidateAddrs.size}/${resolvedAll.size}，默认最多尝试 $MAX_EPDG_ADDRESS_CANDIDATES 个): ${candidateAddrs.joinToString { it.hostAddress ?: "?" }}")
        }

        val wlanDomain = "wlan.mnc${profile.mnc3}.mcc${profile.mcc}.3gppnetwork.org"
        val apnOiGprs = "$apnClean.mnc${profile.mnc3}.mcc${profile.mcc}.gprs"
        val candidates = mutableListOf<AuthAttemptConfig>()
        if (customNai.isNotEmpty()) {
            candidates.add(AuthAttemptConfig("自定义 NAI", customNai, apnClean, eapOnlyNotify = false))
            candidates.add(AuthAttemptConfig("自定义 NAI + EAP_ONLY(16417)", customNai, apnClean, eapOnlyNotify = true))
        } else {
            candidates.add(AuthAttemptConfig("默认 0@nai.epc", profile.defaultEapAkaNai, apnClean, eapOnlyNotify = false))
            candidates.add(AuthAttemptConfig("0@nai.epc + EAP_ONLY(16417)", profile.defaultEapAkaNai, apnClean, eapOnlyNotify = true))
            candidates.add(AuthAttemptConfig("0@wlan (经典 WLAN NAI)", "0${profile.imsi}@$wlanDomain", apnClean, eapOnlyNotify = false))
            candidates.add(AuthAttemptConfig("0@wlan + EAP_ONLY(16417)", "0${profile.imsi}@$wlanDomain", apnClean, eapOnlyNotify = true))
            candidates.add(AuthAttemptConfig("6@nai.epc (EAP-AKA')", profile.defaultEapAkaPrimeNai, apnClean, eapOnlyNotify = false))
            candidates.add(AuthAttemptConfig("6@wlan (WLAN EAP-AKA')", "6${profile.imsi}@$wlanDomain", apnClean, eapOnlyNotify = false))
            if (!apnClean.contains(".")) {
                candidates.add(AuthAttemptConfig("完整 APN OI ($apnOiGprs)", profile.defaultEapAkaNai, apnOiGprs, eapOnlyNotify = false))
            }
        }

        var lastResult = EpdgResult(false, failureReason = "IKEv2 建链失败")
        for (addrIdx in candidateAddrs.indices) {
            val remoteAddr = candidateAddrs[addrIdx]
            if (addrIdx > 0) {
                log("\n========================================")
                log("↻ [切换候选 ePDG IP #${addrIdx + 1}/${candidateAddrs.size}] ${remoteAddr.hostAddress}")
                log("========================================")
            } else {
                log("选用 ePDG 地址    : ${remoteAddr.hostAddress}")
            }

            val firstCfg = candidates[0]
            val firstOutcome = connectOnce(
                usimClient = usimClient,
                remoteAddr = remoteAddr,
                initialIdentity = firstCfg.nai,
                idrValue = firstCfg.idr,
                eapOnlyNotify = firstCfg.eapOnlyNotify,
                allowPrimePrefixUpgrade = customNai.isEmpty(),
                keepAlive = keepAlive,
                preferredInitPort = PORT_IKE,
                log = log,
                onSocketCreated = onSocketCreated
            )
            lastResult = firstOutcome.result
            if (firstOutcome.result.success || firstOutcome.cancelled) {
                return firstOutcome.result
            }
            if (firstOutcome.canTryNextAddress) {
                if (addrIdx + 1 < candidateAddrs.size) {
                    log("⚠️ 当前 ePDG 地址 ${remoteAddr.hostAddress} 不可达，尝试下一个候选 IP...")
                    continue
                }
                if (candidateAddrs.size > 1) {
                    log("\n❌ 已尝试全部 ${candidateAddrs.size} 个候选 ePDG IP，均未能建立连接")
                }
                return firstOutcome.result
            }
            if (!firstOutcome.rejectedAtAuth1) {
                return firstOutcome.result
            }

            // 当前 ePDG 可达，但 IKE_AUTH #1 返回 AUTHENTICATION_FAILED (24)，复用已探测成功的初始端口继续回退 NAI / IDr
            for (idx in 1 until candidates.size) {
                val cfg = candidates[idx]
                log("\n========================================")
                log("↻ [自动回退 #${idx + 1}/${candidates.size}] 尝试方案: ${cfg.label}")
                log("    IDi = ${maskNaiForLog(cfg.nai)}")
                log("    IDr = ${cfg.idr}, EAP_ONLY=${cfg.eapOnlyNotify}")
                log("========================================")
                val outcome = connectOnce(
                    usimClient = usimClient,
                    remoteAddr = remoteAddr,
                    initialIdentity = cfg.nai,
                    idrValue = cfg.idr,
                    eapOnlyNotify = cfg.eapOnlyNotify,
                    allowPrimePrefixUpgrade = customNai.isEmpty(),
                    keepAlive = keepAlive,
                    preferredInitPort = firstOutcome.resolvedInitPort,
                    log = log,
                    onSocketCreated = onSocketCreated
                )
                lastResult = outcome.result
                if (outcome.result.success || outcome.cancelled || !outcome.rejectedAtAuth1) {
                    return outcome.result
                }
            }

            log("\n❌ 已尝试全部 ${candidates.size} 组 NAI / IDr / EAP_ONLY 组合，均在 IKE_AUTH #1 返回 AUTHENTICATION_FAILED (24)")
            log("ℹ️ 这通常说明运营商后端 AAA/HSS 尚未激活该卡（如 pending activation）或未开通 VoWiFi 权限")
            return lastResult
        }

        return lastResult
    }

    private fun resolveEpdgAddresses(
        epdgHost: String,
        log: (String) -> Unit,
        onSocketCreated: ((DatagramSocket) -> Unit)?
    ): List<InetAddress> {
        val systemError = try {
            val all = InetAddress.getAllByName(epdgHost).toList()
            if (all.isNotEmpty()) return all
            null
        } catch (e: Throwable) {
            e
        }

        if (isIpLiteral(epdgHost)) {
            if (systemError != null) {
                log("⚠️ IP 地址解析异常 ($epdgHost): ${systemError.javaClass.simpleName}: ${systemError.message}")
            }
            return emptyList()
        }

        log("⚠️ 系统 DNS 解析失败 ($epdgHost): ${systemError?.javaClass?.simpleName}: ${systemError?.message}，尝试公共 DNS (1.1.1.1 / 8.8.8.8) 兜底查询...")
        for (dnsIp in FALLBACK_DNS_SERVERS) {
            val dnsAddr = try {
                InetAddress.getByName(dnsIp)
            } catch (_: Throwable) {
                continue
            }
            val found = mutableListOf<InetAddress>()
            for (qType in listOf(DNS_TYPE_A, DNS_TYPE_AAAA)) {
                val res = queryPublicDnsOnce(dnsAddr, epdgHost, qType, onSocketCreated)
                if (res == null) {
                    // 用户主动取消关闭了 socket
                    return emptyList()
                }
                found.addAll(res)
            }
            if (found.isNotEmpty()) {
                log("✅ 公共 DNS ($dnsIp) 兜底解析成功 (${found.size} 条)")
                return found
            }
        }
        return emptyList()
    }

    /**
     * 向指定公共 DNS 发起单次 UDP 查询。返回 null 表示调用方已主动取消（socket 被关闭）。
     */
    private fun queryPublicDnsOnce(
        dnsServer: InetAddress,
        domain: String,
        qType: Int,
        onSocketCreated: ((DatagramSocket) -> Unit)?
    ): List<InetAddress>? {
        val socket = DatagramSocket()
        return try {
            onSocketCreated?.invoke(socket)
            if (socket.isClosed) return null
            socket.soTimeout = DNS_FALLBACK_TIMEOUT_MS
            val txId = IkeCrypto.random.nextInt(0x10000)
            val query = buildDnsQueryPacket(txId, domain, qType)
            socket.send(DatagramPacket(query, query.size, dnsServer, 53))
            val buf = ByteArray(1500)
            val dp = DatagramPacket(buf, buf.size)
            socket.receive(dp)
            parseDnsResponseAddresses(buf.copyOfRange(0, dp.length), txId, qType)
        } catch (_: Throwable) {
            if (socket.isClosed) null else emptyList()
        } finally {
            try { socket.close() } catch (_: Throwable) {}
        }
    }

    private fun connectOnce(
        usimClient: OmapiUsimClient,
        remoteAddr: InetAddress,
        initialIdentity: String,
        idrValue: String,
        eapOnlyNotify: Boolean,
        allowPrimePrefixUpgrade: Boolean,
        keepAlive: Boolean,
        preferredInitPort: Int = PORT_IKE,
        log: (String) -> Unit,
        onSocketCreated: ((DatagramSocket) -> Unit)?
    ): AttemptOutcome {
        var identity = initialIdentity
        var keepSocketOpen = false
        val socket = DatagramSocket()
        var initPhaseCompleted = false
        try {
            onSocketCreated?.invoke(socket)
            if (socket.isClosed) {
                return AttemptOutcome(EpdgResult(false, failureReason = "连接已取消"), cancelled = true)
            }
            socket.soTimeout = IKE_SA_INIT_TIMEOUT_MS
            // 先 connect 以便系统选出出口本地 IP（随后发送/接收都显式指定端口）
            val localAddr = try {
                resolveLocalAddressFor(remoteAddr, preferredInitPort)
            } catch (e: IOException) {
                val msg = "无法路由到 ${remoteAddr.hostAddress}: ${e.message}"
                log("⚠️ $msg")
                return AttemptOutcome(EpdgResult(false, failureReason = msg), canTryNextAddress = true)
            }
            val localPort = socket.localPort
            log("本地出口地址      : ${formatHostPort(localAddr, localPort)}")

            val spiI = ByteArray(8).also { IkeCrypto.random.nextBytes(it) }
            var spiR: ByteArray
            val ni = ByteArray(32).also { IkeCrypto.random.nextBytes(it) }
            var currentDhGroup = IkeCrypto.DH_GROUP_14
            var cookie: ByteArray? = null

            // =================================================================
            // 2. IKE_SA_INIT (支持 UDP 500 -> NAT-T 4500 自动回退、COOKIE 重试与 INVALID_KE_PAYLOAD 切换 DH)
            // =================================================================
            var dhPair: IkeCrypto.DhKeyPair? = null
            var dhPairGroup = -1
            var realMessage1: ByteArray
            val realMessage2: ByteArray
            var initRespPayloads: List<Payload>
            var initPort = preferredInitPort
            var triedPort4500Fallback = (preferredInitPort == PORT_NAT_T)
            val usePort4500: Boolean

            var initAttempt = 0
            while (true) {
                initAttempt++
                if (initAttempt > 6) {
                    return AttemptOutcome(EpdgResult(false, failureReason = "IKE_SA_INIT 重试次数超限"))
                }

                if (dhPair == null || dhPairGroup != currentDhGroup) {
                    dhPair = IkeCrypto.generateDhKeyPair(currentDhGroup)
                    dhPairGroup = currentDhGroup
                }
                val activeDhPair = dhPair
                val activeCookie = cookie

                fun buildInitMessageForPort(destPort: Int): ByteArray {
                    val initPayloads = mutableListOf<Payload>()
                    if (activeCookie != null) {
                        initPayloads.add(Payload(PL_NOTIFY, buildNotifyBody(N_COOKIE, activeCookie)))
                    }
                    initPayloads.add(Payload(PL_SA, buildIkeSaProposals()))
                    initPayloads.add(Payload(PL_KE, buildKeBody(currentDhGroup, activeDhPair.publicKeyBytes)))
                    initPayloads.add(Payload(PL_NONCE, ni))
                    initPayloads.add(
                        Payload(
                            PL_NOTIFY,
                            buildNotifyBody(
                                N_NAT_DETECTION_SOURCE_IP,
                                computeNatHash(spiI, ByteArray(8), localAddr, localPort)
                            )
                        )
                    )
                    initPayloads.add(
                        Payload(
                            PL_NOTIFY,
                            buildNotifyBody(
                                N_NAT_DETECTION_DESTINATION_IP,
                                computeNatHash(spiI, ByteArray(8), remoteAddr, destPort)
                            )
                        )
                    )
                    initPayloads.add(
                        Payload(PL_NOTIFY, buildNotifyBody(N_IKEV2_FRAGMENTATION_SUPPORTED))
                    )
                    initPayloads.add(
                        Payload(
                            PL_NOTIFY,
                            buildNotifyBody(
                                N_SIGNATURE_HASH_ALGORITHMS,
                                byteArrayOf(0x00, 0x02, 0x00, 0x03, 0x00, 0x04) // SHA-256, SHA-384, SHA-512
                            )
                        )
                    )
                    return encodeIkeSaInitMessage(spiI = spiI, payloads = initPayloads)
                }

                val initRes = sendIkeSaInitWithFallback(
                    socket = socket,
                    remoteAddr = remoteAddr,
                    primaryPort = initPort,
                    primaryUseNonEspMarker = (initPort == PORT_NAT_T),
                    fallbackPort = if (!triedPort4500Fallback) PORT_NAT_T else null,
                    fallbackUseNonEspMarker = true,
                    expectedSpiI = spiI,
                    dhGroup = currentDhGroup,
                    buildMessageForPort = ::buildInitMessageForPort,
                    timeoutMs = IKE_SA_INIT_TIMEOUT_MS,
                    log = log
                ) ?: return AttemptOutcome(
                    EpdgResult(
                        false,
                        failureReason = "IKE_SA_INIT 在 UDP 500 与 NAT-T 4500 均超时无响应（请检查运营商是否屏蔽当前IP/代理是否转发UDP）"
                    ),
                    canTryNextAddress = true
                )

                initPort = initRes.usedPort
                if (initRes.usedNonEspMarker) {
                    triedPort4500Fallback = true
                }
                realMessage1 = initRes.sentMessage1
                val respRaw = initRes.rawIkeMessage

                if (respRaw.size < 28) {
                    return AttemptOutcome(EpdgResult(false, failureReason = "IKE_SA_INIT 响应长度异常: ${respRaw.size}"))
                }

                val ikeLen = readInt32Static(respRaw, 24)
                if (ikeLen !in 28..respRaw.size) {
                    return AttemptOutcome(EpdgResult(false, failureReason = "IKE_SA_INIT 声明长度异常: $ikeLen"))
                }
                spiR = respRaw.copyOfRange(8, 16)
                val firstPl = respRaw[16].toInt() and 0xFF
                initRespPayloads = parsePayloadsStatic(firstPl, respRaw, 28, ikeLen)
                    ?: return AttemptOutcome(EpdgResult(false, failureReason = "IKE_SA_INIT 载荷格式异常"))
                log("<<< 收到 IKE_SA_INIT 响应 (${respRaw.size}B, via :$initPort), SPIr=${HexUtils.bytesToHex(spiR)}, 载荷=${initRespPayloads.map { payloadName(it.type) }}")

                val notifies = initRespPayloads.filter { it.type == PL_NOTIFY }.map { parseNotify(it.body) }
                for (n in notifies) {
                    log("    Notify: ${notifyName(n.type)} (${n.type}), data=${HexUtils.bytesToHex(n.data)}")
                }

                val cookieNotify = notifies.firstOrNull { it.type == N_COOKIE }
                if (cookieNotify != null) {
                    log("↻ 服务端要求 COOKIE，自动携带 COOKIE 重发 IKE_SA_INIT (:$initPort)...")
                    cookie = cookieNotify.data
                    continue
                }

                val invalidKe = notifies.firstOrNull { it.type == N_INVALID_KE_PAYLOAD && it.data.size >= 2 }
                if (invalidKe != null) {
                    val reqGroup = ((invalidKe.data[0].toInt() and 0xFF) shl 8) or (invalidKe.data[1].toInt() and 0xFF)
                    log("↻ 服务端要求切换 DH Group -> $reqGroup，自动重试 IKE_SA_INIT (:$initPort)...")
                    currentDhGroup = reqGroup
                    continue
                }

                val fatalNotify = notifies.firstOrNull { it.type in 1..16383 }
                if (fatalNotify != null && initRespPayloads.none { it.type == PL_SA }) {
                    val reason = "IKE_SA_INIT 被拒绝: ${notifyName(fatalNotify.type)} (${fatalNotify.type})"
                    log("❌ $reason")
                    return AttemptOutcome(EpdgResult(false, failureReason = reason), resolvedInitPort = initPort)
                }

                // 若初始握手已走 NAT-T 4500，后续强制保持 4500；否则按 NAT 检测结果决定是否浮动到 4500
                val expectedSrcHash = computeNatHash(spiI, spiR, localAddr, localPort)
                val expectedDstHash = computeNatHash(spiI, spiR, remoteAddr, initPort)
                val srcMatches = notifies.any { it.type == N_NAT_DETECTION_SOURCE_IP && it.data.contentEquals(expectedSrcHash) }
                val dstMatches = notifies.any { it.type == N_NAT_DETECTION_DESTINATION_IP && it.data.contentEquals(expectedDstHash) }
                val hasNatNotify = notifies.any { it.type == N_NAT_DETECTION_SOURCE_IP || it.type == N_NAT_DETECTION_DESTINATION_IP }
                usePort4500 = initRes.usedNonEspMarker || (hasNatNotify && !(srcMatches && dstMatches))
                realMessage2 = respRaw.copyOf(ikeLen)
                if (initRes.usedNonEspMarker) {
                    log("    ✅ 已通过 NAT-T UDP $initPort 完成 IKE_SA_INIT，后续保持使用 UDP $PORT_NAT_T")
                } else {
                    log("    NAT 检测结果: srcMatch=$srcMatches, dstMatch=$dstMatches -> 后续使用 UDP ${if (usePort4500) PORT_NAT_T else PORT_IKE}")
                }
                initPhaseCompleted = true
                break
            }

            socket.soTimeout = IKE_AUTH_TIMEOUT_MS
            val finalDhPair = dhPair

            // 解析 SAr1, KEr, Nr 并派生密钥
            val sar1 = initRespPayloads.firstOrNull { it.type == PL_SA }
                ?: return AttemptOutcome(EpdgResult(false, failureReason = "IKE_SA_INIT 响应缺少 SA 载荷"))
            val ker = initRespPayloads.firstOrNull { it.type == PL_KE }
                ?: return AttemptOutcome(EpdgResult(false, failureReason = "IKE_SA_INIT 响应缺少 KE 载荷"))
            val nr = initRespPayloads.firstOrNull { it.type == PL_NONCE }?.body
                ?: return AttemptOutcome(EpdgResult(false, failureReason = "IKE_SA_INIT 响应缺少 Nonce 载荷"))

            val suite = parseChosenIkeProposal(sar1.body)
            log("✅ 协商 IKE 算法套件: $suite")

            val peerKePub = ker.body.copyOfRange(4, ker.body.size)
            val sharedSecret = finalDhPair.computeSharedSecret(peerKePub)
            val ikeKeys = IkeCrypto.deriveIkeSaKeys(suite, ni, nr, sharedSecret, spiI, spiR)
            log("✅ IKE SA 密钥派生完成 (SK_ei=${ikeKeys.skEi.size}B, SK_ai=${ikeKeys.skAi.size}B)")

            // =================================================================
            // 3. IKE_AUTH #1 (发起 EAP-AKA，附带 IDi/IDr/CP/SAi2/TSi/TSr)
            // =================================================================
            val targetPort = if (usePort4500) PORT_NAT_T else PORT_IKE
            val childSpiI = ByteArray(4).also { IkeCrypto.random.nextBytes(it) }
            val idiBody = buildIdBody(3, identity.toByteArray(Charsets.US_ASCII)) // ID_RFC822_ADDR
            val idrBody = buildIdBody(2, idrValue.toByteArray(Charsets.US_ASCII)) // ID_FQDN

            val auth1Inner = mutableListOf(
                Payload(PL_IDI, idiBody),
                Payload(PL_IDR, idrBody),
                Payload(PL_CP, buildCpRequestBody()),
                Payload(PL_SA, buildChildSaProposals(childSpiI)),
                Payload(PL_TSI, buildAllTrafficSelectors()),
                Payload(PL_TSR, buildAllTrafficSelectors()),
                Payload(PL_NOTIFY, buildNotifyBody(N_INITIAL_CONTACT)),
                Payload(PL_NOTIFY, buildNotifyBody(N_MOBIKE_SUPPORTED))
            )
            if (eapOnlyNotify) {
                auth1Inner.add(Payload(PL_NOTIFY, buildNotifyBody(N_EAP_ONLY_AUTHENTICATION)))
            }

            var msgId = 1
            log("\n>>> [Step 2] 发送 IKE_AUTH #$msgId (启动 EAP 认证 + 请求 IMS IP / P-CSCF) -> :$targetPort")
            var respPayloads = sendEncryptedAndReceive(
                socket, remoteAddr, targetPort, usePort4500,
                ikeKeys, spiI, spiR, EXCH_IKE_AUTH, msgId, auth1Inner, log
            ) ?: return AttemptOutcome(
                EpdgResult(
                    false,
                    negotiatedIkeSuite = suite.toString(),
                    failureReason = "IKE_AUTH #1 超时无响应（目标 ${formatHostPort(remoteAddr, targetPort)}，请检查 UDP $targetPort 是否放行或 MTU 分片）"
                ),
                canTryNextAddress = true,
                resolvedInitPort = initPort
            )

            // =================================================================
            // 4. EAP-AKA / EAP-AKA' 交互循环 -> 最终 AUTH -> 解析 CP(CFG_REPLY)
            // =================================================================
            var msk: ByteArray? = null
            var responderIdrBody: ByteArray? = null
            var sentFinalAuth = false
            var loopCount = 0

            while (loopCount < 8) {
                loopCount++
                log("<<< 收到 IKE_AUTH #$msgId 响应载荷: ${respPayloads.map { payloadName(it.type) }}")

                // 打印服务端 IDr 和 X.509 证书（方便确认连对了运营商 ePDG）
                respPayloads.firstOrNull { it.type == PL_IDR }?.let { idrPl ->
                    responderIdrBody = idrPl.body
                    val idStr = decodeIdBody(idrPl.body)
                    log("    服务端 IDr : $idStr")
                }
                respPayloads.filter { it.type == PL_CERT }.forEachIndexed { idx, certPl ->
                    log("    服务端证书#$idx: ${summarizeCertPayload(certPl.body)}")
                }

                // 检查 Notify
                val notifies = respPayloads.filter { it.type == PL_NOTIFY }.map { parseNotify(it.body) }
                for (n in notifies) {
                    log("    Notify: ${notifyName(n.type)} (${n.type}), data=${HexUtils.bytesToHex(n.data)}")
                }

                val cpPl = respPayloads.firstOrNull { it.type == PL_CP }
                val sar2Pl = respPayloads.firstOrNull { it.type == PL_SA }
                if (sentFinalAuth && (cpPl != null || sar2Pl != null)) {
                    val authBody = respPayloads.singleOrNull { it.type == PL_AUTH }?.body
                    val failure = responderAuthFailure(ikeKeys, realMessage2, ni, msk, responderIdrBody, authBody)
                    if (failure != null) {
                        log("❌ $failure")
                        return AttemptOutcome(EpdgResult(false, negotiatedIkeSuite = suite.toString(), failureReason = failure))
                    }
                    log("✅ 服务端最终 MSK AUTH 校验通过")
                    val baseResult = parseFinalSuccess(
                        cpBody = cpPl?.body,
                        sar2Body = sar2Pl?.body,
                        ikeKeys = ikeKeys,
                        ni = ni,
                        nr = nr,
                        childSpiI = childSpiI,
                        log = log
                    )
                    if (!baseResult.success) return AttemptOutcome(baseResult)
                    if (keepAlive && sar2Pl != null) {
                        val chosenChild = parseChosenChildProposal(sar2Pl.body)
                        val childSuite = chosenChild.first
                        val childSpiRBytes = chosenChild.second
                        val childKeys = IkeCrypto.deriveChildSaKeys(
                            ikeKeys = ikeKeys,
                            childSuite = childSuite,
                            ni = ni,
                            nr = nr,
                            spiI = childSpiI,
                            spiR = childSpiRBytes
                        )
                        keepSocketOpen = true
                        return AttemptOutcome(
                            baseResult.copy(
                                negotiatedChildSuite = childSuite.toString(),
                                liveTunnel = LiveEpdgTunnel(
                                    socket = socket,
                                    remoteAddr = remoteAddr,
                                    remotePort = targetPort,
                                    useNonEspMarkerForIke = usePort4500,
                                    spiI = spiI,
                                    spiR = spiR,
                                    ikeKeys = ikeKeys,
                                    childKeys = childKeys,
                                    nextIkeMsgId = msgId + 1,
                                    internalIpv4 = baseResult.internalIpv4,
                                    internalIpv6 = baseResult.internalIpv6,
                                    pcscfIpv4 = baseResult.pcscfIpv4,
                                    pcscfIpv6 = baseResult.pcscfIpv6
                                )
                            )
                        )
                    }
                    // 单次连通性测试模式：礼貌发送 INFORMATIONAL DELETE 释放测试隧道
                    try {
                        msgId++
                        val delBody = byteArrayOf(1, 0, 0, 0) // Protocol=IKE(1), SPI size=0, Num SPIs=0
                        log("\n>>> [清理] 发送 INFORMATIONAL DELETE 释放测试隧道...")
                        sendEncryptedAndReceive(
                            socket, remoteAddr, targetPort, usePort4500,
                            ikeKeys, spiI, spiR, EXCH_INFORMATIONAL, msgId,
                            listOf(Payload(PL_DELETE, delBody)), log
                        )
                    } catch (_: Throwable) {
                    }
                    return AttemptOutcome(baseResult)
                }

                // 检查致命错误 Notify
                val errNotify = notifies.firstOrNull { it.type in 1..16383 }
                if (errNotify != null && respPayloads.none { it.type == PL_EAP }) {
                    val reason = "ePDG 拒绝 IKE_AUTH: ${notifyName(errNotify.type)} (${errNotify.type})"
                    log("❌ $reason")
                    return AttemptOutcome(
                        result = EpdgResult(false, negotiatedIkeSuite = suite.toString(), failureReason = reason),
                        rejectedAtAuth1 = (msgId == 1 && errNotify.type == N_AUTHENTICATION_FAILED),
                        resolvedInitPort = initPort
                    )
                }

                // 处理 EAP 载荷
                val eapPl = respPayloads.firstOrNull { it.type == PL_EAP }
                    ?: return AttemptOutcome(
                        EpdgResult(
                            false,
                            negotiatedIkeSuite = suite.toString(),
                            failureReason = "IKE_AUTH 响应既无 EAP 也无 CP 载荷: ${respPayloads.map { payloadName(it.type) }}"
                        )
                    )

                val eap = EapAkaCrypto.parseEap(eapPl.body)
                log("    EAP 报文: code=${eap.code} (1=Req,3=Succ,4=Fail), id=${eap.identifier}, type=${eap.type} (23=AKA,50=AKA'), subtype=${eap.subtype}")

                when (eap.code) {
                    EapAkaCrypto.EAP_CODE_FAILURE -> {
                        val reason = "运营商返回 EAP-Failure (鉴权未通过或该卡未开通 VoWiFi 业务)"
                        log("❌ $reason")
                        return AttemptOutcome(EpdgResult(false, negotiatedIkeSuite = suite.toString(), failureReason = reason))
                    }

                    EapAkaCrypto.EAP_CODE_SUCCESS -> {
                        val validMsk = msk
                            ?: return AttemptOutcome(EpdgResult(false, negotiatedIkeSuite = suite.toString(), failureReason = "收到 EAP-Success 但尚未生成 MSK"))
                        log("✅ 收到 EAP-Success！正在用 MSK 计算最终 IKE AUTH 载荷...")

                        // RFC 7296 Section 2.15 & 2.16:
                        // InitiatorSignedOctets = RealMessage1 | Nr | prf(SK_pi, IDi')
                        val prfIdi = IkeCrypto.prf(suite.prfId, ikeKeys.skPi, idiBody)
                        val signedOctets = ByteArray(realMessage1.size + nr.size + prfIdi.size)
                        System.arraycopy(realMessage1, 0, signedOctets, 0, realMessage1.size)
                        System.arraycopy(nr, 0, signedOctets, realMessage1.size, nr.size)
                        System.arraycopy(prfIdi, 0, signedOctets, realMessage1.size + nr.size, prfIdi.size)

                        val authKey = IkeCrypto.prf(
                            suite.prfId,
                            validMsk,
                            "Key Pad for IKEv2".toByteArray(Charsets.US_ASCII)
                        )
                        val authMac = IkeCrypto.prf(suite.prfId, authKey, signedOctets)
                        val authBody = ByteArray(4 + authMac.size)
                        authBody[0] = 2 // Shared Key Message Integrity Code
                        System.arraycopy(authMac, 0, authBody, 4, authMac.size)

                        sentFinalAuth = true
                        msgId++
                        log("\n>>> [Step 4] 发送最终 IKE_AUTH #$msgId (携带 MSK AUTH)...")
                        respPayloads = sendEncryptedAndReceive(
                            socket, remoteAddr, targetPort, usePort4500,
                            ikeKeys, spiI, spiR, EXCH_IKE_AUTH, msgId,
                            listOf(Payload(PL_AUTH, authBody)), log
                        ) ?: return AttemptOutcome(EpdgResult(false, negotiatedIkeSuite = suite.toString(), failureReason = "最终 IKE_AUTH 超时无响应"))
                    }

                    EapAkaCrypto.EAP_CODE_REQUEST -> {
                        val eapResponse: ByteArray = when {
                            eap.type == EapAkaCrypto.EAP_TYPE_IDENTITY -> {
                                log("    -> 回复 EAP-Response/Identity (${maskNaiForLog(identity)})")
                                EapAkaCrypto.buildEapIdentityResponse(eap.identifier, identity)
                            }
                            (eap.type == EapAkaCrypto.EAP_TYPE_AKA || eap.type == EapAkaCrypto.EAP_TYPE_AKA_PRIME) &&
                                eap.subtype == EapAkaCrypto.SUBTYPE_AKA_IDENTITY -> {
                                if (eap.type == EapAkaCrypto.EAP_TYPE_AKA_PRIME && allowPrimePrefixUpgrade && identity.startsWith("0")) {
                                    identity = "6" + identity.substring(1)
                                }
                                log("    -> 回复 AKA-Identity (${maskNaiForLog(identity)})")
                                EapAkaCrypto.buildAkaIdentityResponse(eap.identifier, eap.type, identity)
                            }
                            (eap.type == EapAkaCrypto.EAP_TYPE_AKA || eap.type == EapAkaCrypto.EAP_TYPE_AKA_PRIME) &&
                                eap.subtype == EapAkaCrypto.SUBTYPE_AKA_CHALLENGE -> {
                                val rand = EapAkaCrypto.extractRand(eap)
                                val autn = EapAkaCrypto.extractAutn(eap)
                                if (rand == null || autn == null) {
                                    return AttemptOutcome(EpdgResult(false, negotiatedIkeSuite = suite.toString(), failureReason = "AKA-Challenge 缺少 AT_RAND 或 AT_AUTN"))
                                }
                                log("    收到真实 ${if (eap.type == 50) "EAP-AKA'" else "EAP-AKA"} 挑战:")
                                log("      RAND = ${HexUtils.bytesToHex(rand)}")
                                log("      AUTN = ${HexUtils.bytesToHex(autn)}")
                                log("    -> 调用 OMAPI USIM 执行硬件 AUTHENTICATE...")

                                when (val akaRes = usimClient.authenticateAka(rand, autn, log)) {
                                    is AkaAuthResult.SyncFailure -> {
                                        log("    -> 发送 AKA-Synchronization-Failure (携带 14B AUTS) 同步 SQN...")
                                        EapAkaCrypto.buildAkaSyncFailureResponse(eap.identifier, eap.type, akaRes.auts)
                                    }
                                    is AkaAuthResult.Error -> {
                                        val reason = "OMAPI USIM 鉴权失败: ${akaRes.message} (${akaRes.rawHex})"
                                        log("❌ $reason")
                                        return AttemptOutcome(EpdgResult(false, negotiatedIkeSuite = suite.toString(), failureReason = reason))
                                    }
                                    is AkaAuthResult.Success -> {
                                        val keys = if (eap.type == EapAkaCrypto.EAP_TYPE_AKA_PRIME) {
                                            val netName = EapAkaCrypto.extractKdfInput(eap)
                                                ?: "WLAN".toByteArray(Charsets.US_ASCII)
                                            log("      EAP-AKA' KDF_INPUT = ${String(netName, Charsets.US_ASCII)}")
                                            EapAkaCrypto.deriveEapAkaPrimeKeys(identity, akaRes.ck, akaRes.ik, autn, netName)
                                        } else {
                                            EapAkaCrypto.deriveEapAkaKeys(identity, akaRes.ck, akaRes.ik)
                                        }

                                        val macOk = EapAkaCrypto.verifyAtMac(eap, keys)
                                        if (!macOk) {
                                            log("❌ 服务端 AT_MAC 校验失败，终止建链")
                                            return AttemptOutcome(EpdgResult(false, negotiatedIkeSuite = suite.toString(), failureReason = "服务端 EAP-AKA AT_MAC 校验失败"))
                                        }
                                        log("      服务端 AT_MAC 校验: ✅ 通过")
                                        msk = keys.msk

                                        EapAkaCrypto.buildAkaChallengeResponse(
                                            identifier = eap.identifier,
                                            eapType = eap.type,
                                            res = akaRes.res,
                                            keys = keys
                                        )
                                    }
                                }
                            }
                            (eap.type == EapAkaCrypto.EAP_TYPE_AKA || eap.type == EapAkaCrypto.EAP_TYPE_AKA_PRIME) &&
                                eap.subtype == EapAkaCrypto.SUBTYPE_AKA_NOTIFICATION -> {
                                val code = EapAkaCrypto.extractNotificationCode(eap)
                                log("    ⚠️ 收到 AKA-Notification, code=$code (0x${String.format("%04X", code ?: 0)})")
                                EapAkaCrypto.buildAkaNotificationResponse(eap.identifier, eap.type)
                            }
                            else -> {
                                val reason = "不支持的 EAP 请求: type=${eap.type}, subtype=${eap.subtype}"
                                log("❌ $reason")
                                return AttemptOutcome(EpdgResult(false, negotiatedIkeSuite = suite.toString(), failureReason = reason))
                            }
                        }

                        msgId++
                        log("\n>>> [Step 3] 发送 IKE_AUTH #$msgId (携带 EAP-Response, ${eapResponse.size}B)...")
                        respPayloads = sendEncryptedAndReceive(
                            socket, remoteAddr, targetPort, usePort4500,
                            ikeKeys, spiI, spiR, EXCH_IKE_AUTH, msgId,
                            listOf(Payload(PL_EAP, eapResponse)), log
                        ) ?: return AttemptOutcome(EpdgResult(false, negotiatedIkeSuite = suite.toString(), failureReason = "IKE_AUTH #$msgId 超时无响应"))
                    }

                    else -> {
                        return AttemptOutcome(EpdgResult(false, negotiatedIkeSuite = suite.toString(), failureReason = "未知 EAP Code: ${eap.code}"))
                    }
                }
            }

            return AttemptOutcome(EpdgResult(false, negotiatedIkeSuite = suite.toString(), failureReason = "EAP 交互轮次超限"))
        } catch (e: Throwable) {
            val isCancelled = socket.isClosed
            val msg = if (isCancelled) "IKEv2 连接已取消" else "IKEv2 过程异常: ${e.javaClass.simpleName}: ${e.message}"
            if (!isCancelled) {
                log("❌ $msg")
            }
            return AttemptOutcome(
                EpdgResult(false, failureReason = msg),
                canTryNextAddress = !isCancelled && !initPhaseCompleted && e is IOException,
                cancelled = isCancelled
            )
        } finally {
            if (!keepSocketOpen) {
                try { socket.close() } catch (_: Throwable) {}
            }
        }
    }

    internal fun responderAuthFailure(
        ikeKeys: IkeCrypto.IkeSaKeys,
        realMessage2: ByteArray,
        ni: ByteArray,
        msk: ByteArray?,
        responderIdrBody: ByteArray?,
        authBody: ByteArray?
    ): String? {
        val validMsk = msk?.takeIf { it.size == 64 } ?: return "服务端最终 AUTH 校验缺少有效 MSK"
        if (responderIdrBody == null || responderIdrBody.size < 4) return "服务端 IDr 缺失或长度异常"
        if (authBody == null) return "服务端最终 AUTH 载荷缺失或重复"
        if (authBody.size <= 4 || (authBody[0].toInt() and 0xFF) != AUTH_METHOD_SHARED_KEY_MIC) {
            return "服务端最终 AUTH 长度或认证方法错误"
        }
        val ok = verifyResponderMskAuth(
            prfId = ikeKeys.suite.prfId,
            skPr = ikeKeys.skPr,
            realMessage2 = realMessage2,
            ni = ni,
            responderIdBody = responderIdrBody,
            msk = validMsk,
            authPayloadBody = authBody
        )
        return if (ok) null else "服务端最终 MSK AUTH 校验失败"
    }

    internal class EncryptedResponseAssembler(
        private val keys: IkeCrypto.IkeSaKeys,
        private val spiI: ByteArray,
        private val spiR: ByteArray,
        private val exchangeType: Int,
        private val messageId: Int,
        private val log: (String) -> Unit
    ) {
        private val fragMap = mutableMapOf<Int, ByteArray>()
        private var totalFrags = -1
        private var firstInnerFromFrag1 = PL_NONE

        fun feed(unwrapped: ByteArray): List<Payload>? {
            if (unwrapped.size < 28) {
                log("    ⚠️ IKE 报文过短 (${unwrapped.size}B)")
                return null
            }
            val ikeLen = readInt32Static(unwrapped, 24)
            if (ikeLen !in 28..unwrapped.size) {
                log("    ⚠️ IKE 长度越界 (声明 ${ikeLen}B，实收 ${unwrapped.size}B)")
                return null
            }
            val raw = if (ikeLen < unwrapped.size) unwrapped.copyOf(ikeLen) else unwrapped
            if (!raw.copyOfRange(0, 8).contentEquals(spiI) || !raw.copyOfRange(8, 16).contentEquals(spiR)) {
                log("    ⚠️ IKE SPI 不匹配")
                return null
            }
            val respExchange = raw[18].toInt() and 0xFF
            val flags = raw[19].toInt() and 0xFF
            val respMsgId = readInt32Static(raw, 20)
            if (respExchange != exchangeType || (flags and FLAG_RESPONSE) == 0 || respMsgId != messageId) {
                log("    ⚠️ IKE 响应头不匹配 (exchange=$respExchange/$exchangeType, flags=0x${flags.toString(16)}, msgId=$respMsgId/$messageId)")
                return null
            }

            val nextPl = raw[16].toInt() and 0xFF
            if (nextPl != PL_SK && nextPl != PL_SKF) {
                log("    ⚠️ 忽略非加密明文 IKE 响应 (nextPl=$nextPl)")
                return null
            }
            val headerEnd = if (nextPl == PL_SK) 32 else 36
            if (ikeLen <= headerEnd || readUInt16Static(raw, 30) != ikeLen - 28) {
                log("    ⚠️ SK/SKF 载荷长度不匹配 (nextPl=$nextPl, ikeLen=$ikeLen)")
                return null
            }
            var innerFirst = raw[28].toInt() and 0xFF
            var plain = try {
                IkeCrypto.decryptSkOrSkfPayload(keys, raw, headerEnd)
            } catch (error: Exception) {
                log("    ⚠️ IKE 响应解密或 ICV 校验失败，已忽略 (${error.javaClass.simpleName})")
                return null
            }
            if (nextPl == PL_SKF) {
                val fragNum = readUInt16Static(raw, 32)
                val total = readUInt16Static(raw, 34)
                if (total !in 1..64 || fragNum !in 1..total) {
                    log("    ⚠️ SKF 分片编号或总数越界 ($fragNum/$total)")
                    return null
                }
                log("    收到 IKEv2 分片 (SKF) $fragNum/$total (${plain.size}B 明文)")
                if (total != totalFrags) {
                    fragMap.clear()
                    firstInnerFromFrag1 = PL_NONE
                    totalFrags = total
                }
                if (fragNum == 1) firstInnerFromFrag1 = innerFirst
                fragMap[fragNum] = plain
                if (fragMap.size != total) return null

                val combined = ByteArrayOutputStream()
                for (index in 1..total) combined.write(fragMap.getValue(index))
                innerFirst = firstInnerFromFrag1
                plain = combined.toByteArray()
                fragMap.clear()
                log("    ✅ IKEv2 分片重组完成 (共 $total 片, ${plain.size}B)")
            }
            val payloads = parsePayloadsStatic(innerFirst, plain, 0, plain.size)
            if (payloads == null) {
                log("    ⚠️ IKE 内层载荷解析失败 (首类型=$innerFirst, ${plain.size}B)")
                return null
            }
            return payloads
        }
    }

    /**
     * 发送加密 IKE 报文并接收响应（自动支持 RFC 7383 SKF 分片重组）
     */
    private fun sendEncryptedAndReceive(
        socket: DatagramSocket,
        remoteAddr: InetAddress,
        port: Int,
        addNonEspMarker: Boolean,
        keys: IkeCrypto.IkeSaKeys,
        spiI: ByteArray,
        spiR: ByteArray,
        exchangeType: Int,
        messageId: Int,
        innerPayloads: List<Payload>,
        log: (String) -> Unit
    ): List<Payload>? {
        val encodedChain = encodePayloadChain(innerPayloads)
        val firstInnerType = encodedChain.first
        val innerBytes = encodedChain.second
        val packet = IkeCrypto.buildEncryptedIkeMessage(
            keys = keys,
            spiI = spiI,
            spiR = spiR,
            exchangeType = exchangeType,
            flags = FLAG_INITIATOR,
            messageId = messageId,
            firstInnerPayloadType = firstInnerType,
            innerPlaintext = innerBytes
        )

        val wireBytes = wrapUdpWire(packet, addNonEspMarker)
        val assembler = EncryptedResponseAssembler(keys, spiI, spiR, exchangeType, messageId, log)

        for (retry in 1..2) {
            socket.send(DatagramPacket(wireBytes, wireBytes.size, remoteAddr, port))
            val deadline = System.currentTimeMillis() + 7000
            while (System.currentTimeMillis() < deadline) {
                val buf = ByteArray(8192)
                val dp = DatagramPacket(buf, buf.size)
                try {
                    socket.receive(dp)
                } catch (_: SocketTimeoutException) {
                    break
                }
                if (dp.length <= 1) continue
                val unwrapped = unwrapUdpWire(buf.copyOfRange(0, dp.length), addNonEspMarker)
                val payloads = assembler.feed(unwrapped)
                if (payloads != null) return payloads
            }
            if (retry == 1) log("    ↻ 等待响应超时，重发报文 (msgId=$messageId)...")
        }
        return null
    }

    internal fun sendIkeSaInitWithFallback(
        socket: DatagramSocket,
        remoteAddr: InetAddress,
        primaryPort: Int,
        primaryUseNonEspMarker: Boolean,
        fallbackPort: Int?,
        fallbackUseNonEspMarker: Boolean,
        expectedSpiI: ByteArray,
        dhGroup: Int,
        buildMessageForPort: (port: Int) -> ByteArray,
        timeoutMs: Int,
        log: (String) -> Unit
    ): IkeSaInitResponse? {
        val primaryMsg = buildMessageForPort(primaryPort)
        val primaryMode = if (primaryUseNonEspMarker) "NAT-T" else "IKE"
        log("\n>>> [Step 1] 发送 IKE_SA_INIT ($primaryMode) -> ${formatHostPort(remoteAddr, primaryPort)} (DH=$dhGroup, ${primaryMsg.size}B)")
        val primaryResp = sendIkeSaInitAndReceive(
            socket = socket,
            remoteAddr = remoteAddr,
            port = primaryPort,
            addNonEspMarker = primaryUseNonEspMarker,
            expectedSpiI = expectedSpiI,
            ikePacket = primaryMsg,
            timeoutMs = timeoutMs,
            log = log
        )
        if (primaryResp != null) {
            return IkeSaInitResponse(
                rawIkeMessage = primaryResp,
                usedPort = primaryPort,
                usedNonEspMarker = primaryUseNonEspMarker,
                sentMessage1 = primaryMsg
            )
        }

        if (fallbackPort == null || socket.isClosed) return null

        val fallbackMode = if (fallbackUseNonEspMarker) "NAT-T" else "IKE"
        log("↻ UDP :$primaryPort 超时无响应，自动回退至 $fallbackMode UDP :$fallbackPort 重试 IKE_SA_INIT...")
        val fallbackMsg = buildMessageForPort(fallbackPort)
        log(">>> [Step 1] 发送 IKE_SA_INIT ($fallbackMode) -> ${formatHostPort(remoteAddr, fallbackPort)} (DH=$dhGroup, ${fallbackMsg.size}B)")
        val fallbackResp = sendIkeSaInitAndReceive(
            socket = socket,
            remoteAddr = remoteAddr,
            port = fallbackPort,
            addNonEspMarker = fallbackUseNonEspMarker,
            expectedSpiI = expectedSpiI,
            ikePacket = fallbackMsg,
            timeoutMs = timeoutMs,
            log = log
        ) ?: return null

        return IkeSaInitResponse(
            rawIkeMessage = fallbackResp,
            usedPort = fallbackPort,
            usedNonEspMarker = fallbackUseNonEspMarker,
            sentMessage1 = fallbackMsg
        )
    }

    private fun sendIkeSaInitAndReceive(
        socket: DatagramSocket,
        remoteAddr: InetAddress,
        port: Int,
        addNonEspMarker: Boolean,
        expectedSpiI: ByteArray,
        ikePacket: ByteArray,
        timeoutMs: Int,
        log: (String) -> Unit
    ): ByteArray? {
        val wireBytes = wrapUdpWire(ikePacket, addNonEspMarker)
        for (retry in 1..2) {
            socket.send(DatagramPacket(wireBytes, wireBytes.size, remoteAddr, port))
            val deadline = System.currentTimeMillis() + timeoutMs
            while (true) {
                val remaining = deadline - System.currentTimeMillis()
                if (remaining <= 0L) break
                socket.soTimeout = remaining.coerceAtLeast(1L).toInt()
                val buf = ByteArray(8192)
                val dp = DatagramPacket(buf, buf.size)
                try {
                    socket.receive(dp)
                } catch (_: SocketTimeoutException) {
                    break
                }
                if (dp.length <= 1) continue
                if (dp.port != port) {
                    log("    ⚠️ 忽略非目标端口 :${dp.port} (期望 :$port) 的 UDP 回包 (${dp.length}B)")
                    continue
                }
                val raw = buf.copyOfRange(0, dp.length)
                val unwrapped = unwrapUdpWire(raw, addNonEspMarker)
                if (unwrapped.size < 28) continue
                if (!unwrapped.copyOfRange(0, 8).contentEquals(expectedSpiI)) continue
                val respExchange = unwrapped[18].toInt() and 0xFF
                val respFlags = unwrapped[19].toInt() and 0xFF
                if (respExchange != EXCH_IKE_SA_INIT || (respFlags and FLAG_RESPONSE) == 0) continue
                return unwrapped
            }
            if (retry == 1) log("    ↻ UDP :$port 超时，重试一次...")
        }
        return null
    }

    private fun wrapUdpWire(ikePacket: ByteArray, addNonEspMarker: Boolean): ByteArray {
        if (!addNonEspMarker) return ikePacket
        val out = ByteArray(4 + ikePacket.size)
        System.arraycopy(ikePacket, 0, out, 4, ikePacket.size)
        return out
    }

    private fun unwrapUdpWire(raw: ByteArray, stripNonEspMarker: Boolean): ByteArray {
        if (!stripNonEspMarker) return raw
        if (raw.size >= 4 && raw[0].toInt() == 0 && raw[1].toInt() == 0 && raw[2].toInt() == 0 && raw[3].toInt() == 0) {
            return raw.copyOfRange(4, raw.size)
        }
        return raw
    }

    private fun resolveLocalAddressFor(remote: InetAddress, remotePort: Int): InetAddress =
        DatagramSocket().use { probe ->
            probe.connect(remote, remotePort)
            probe.localAddress ?: InetAddress.getByName(if (remote is Inet6Address) "::" else "0.0.0.0")
        }

    private fun formatHostPort(addr: InetAddress, port: Int): String {
        val host = addr.hostAddress ?: "?"
        return if (host.contains(':')) "[$host]:$port" else "$host:$port"
    }

    private fun computeNatHash(spiI: ByteArray, spiR: ByteArray, addr: InetAddress, port: Int): ByteArray {
        val portBytes = byteArrayOf(((port ushr 8) and 0xFF).toByte(), (port and 0xFF).toByte())
        return IkeCrypto.sha1(spiI, spiR, addr.address, portBytes)
    }

    private fun encodeIkeSaInitMessage(
        spiI: ByteArray,
        payloads: List<Payload>
    ): ByteArray {
        val encodedChain = encodePayloadChain(payloads)
        val firstType = encodedChain.first
        val body = encodedChain.second
        val totalLen = 28 + body.size
        val packet = ByteArray(totalLen)
        IkeCrypto.writeIkeHeader(
            packet,
            spiI,
            ByteArray(8),
            firstType,
            EXCH_IKE_SA_INIT,
            FLAG_INITIATOR,
            0,
            totalLen
        )
        System.arraycopy(body, 0, packet, 28, body.size)
        return packet
    }

    private fun encodePayloadChain(payloads: List<Payload>): Pair<Int, ByteArray> {
        if (payloads.isEmpty()) return PL_NONE to ByteArray(0)
        val out = ByteArrayOutputStream()
        for (i in payloads.indices) {
            val pl = payloads[i]
            val nextType = if (i + 1 < payloads.size) payloads[i + 1].type else PL_NONE
            val totalLen = 4 + pl.body.size
            out.write(nextType)
            out.write(0)
            out.write((totalLen ushr 8) and 0xFF)
            out.write(totalLen and 0xFF)
            out.write(pl.body)
        }
        return payloads[0].type to out.toByteArray()
    }

    /**
     * 构造兼容性最广的 IKE_SA_INIT SAi1 提议（CBC 套件 + AES-GCM 套件）
     */
    private fun buildIkeSaProposals(): ByteArray {
        val prop1Transforms = listOf(
            // ENCR: AES-CBC 256 & 128
            buildTransform(1, IkeCrypto.ENCR_AES_CBC, 256),
            buildTransform(1, IkeCrypto.ENCR_AES_CBC, 128),
            // PRF: SHA256, SHA1, SHA384, SHA512
            buildTransform(2, IkeCrypto.PRF_HMAC_SHA2_256),
            buildTransform(2, IkeCrypto.PRF_HMAC_SHA1),
            buildTransform(2, IkeCrypto.PRF_HMAC_SHA2_384),
            buildTransform(2, IkeCrypto.PRF_HMAC_SHA2_512),
            // INTEG: SHA256-128, SHA1-96, SHA384-192, SHA512-256
            buildTransform(3, IkeCrypto.INTEG_AUTH_HMAC_SHA2_256_128),
            buildTransform(3, IkeCrypto.INTEG_AUTH_HMAC_SHA1_96),
            buildTransform(3, IkeCrypto.INTEG_AUTH_HMAC_SHA2_384_192),
            buildTransform(3, IkeCrypto.INTEG_AUTH_HMAC_SHA2_512_256),
            // DH: 14, 19, 2, 15, 16, 20
            buildTransform(4, IkeCrypto.DH_GROUP_14),
            buildTransform(4, IkeCrypto.DH_GROUP_19),
            buildTransform(4, IkeCrypto.DH_GROUP_2),
            buildTransform(4, IkeCrypto.DH_GROUP_15),
            buildTransform(4, IkeCrypto.DH_GROUP_16),
            buildTransform(4, IkeCrypto.DH_GROUP_20)
        )
        val prop2Transforms = listOf(
            buildTransform(1, IkeCrypto.ENCR_AES_GCM_16, 256),
            buildTransform(1, IkeCrypto.ENCR_AES_GCM_16, 128),
            buildTransform(2, IkeCrypto.PRF_HMAC_SHA2_256),
            buildTransform(2, IkeCrypto.PRF_HMAC_SHA2_384),
            buildTransform(2, IkeCrypto.PRF_HMAC_SHA1),
            buildTransform(4, IkeCrypto.DH_GROUP_14),
            buildTransform(4, IkeCrypto.DH_GROUP_19),
            buildTransform(4, IkeCrypto.DH_GROUP_15),
            buildTransform(4, IkeCrypto.DH_GROUP_20)
        )
        val out = ByteArrayOutputStream()
        out.write(buildProposal(isLast = false, proposalNum = 1, protocolId = 1, spi = ByteArray(0), transforms = prop1Transforms))
        out.write(buildProposal(isLast = true, proposalNum = 2, protocolId = 1, spi = ByteArray(0), transforms = prop2Transforms))
        return out.toByteArray()
    }

    private fun buildChildSaProposals(spi: ByteArray): ByteArray {
        val prop1 = listOf(
            buildTransform(1, IkeCrypto.ENCR_AES_CBC, 256),
            buildTransform(1, IkeCrypto.ENCR_AES_CBC, 128),
            buildTransform(3, IkeCrypto.INTEG_AUTH_HMAC_SHA2_256_128),
            buildTransform(3, IkeCrypto.INTEG_AUTH_HMAC_SHA1_96),
            buildTransform(5, 0) // ESN = No ESN
        )
        val prop2 = listOf(
            buildTransform(1, IkeCrypto.ENCR_AES_GCM_16, 256),
            buildTransform(1, IkeCrypto.ENCR_AES_GCM_16, 128),
            buildTransform(5, 0)
        )
        val out = ByteArrayOutputStream()
        out.write(buildProposal(isLast = false, proposalNum = 1, protocolId = 3, spi = spi, transforms = prop1))
        out.write(buildProposal(isLast = true, proposalNum = 2, protocolId = 3, spi = spi, transforms = prop2))
        return out.toByteArray()
    }

    private fun buildProposal(
        isLast: Boolean,
        proposalNum: Int,
        protocolId: Int,
        spi: ByteArray,
        transforms: List<ByteArray>
    ): ByteArray {
        val tfBytes = ByteArrayOutputStream()
        for (i in transforms.indices) {
            val t = transforms[i].copyOf()
            t[0] = if (i + 1 < transforms.size) 3 else 0 // 3=more transforms, 0=last
            tfBytes.write(t)
        }
        val tfAll = tfBytes.toByteArray()
        val totalLen = 8 + spi.size + tfAll.size
        val out = ByteArrayOutputStream()
        out.write(if (isLast) 0 else 2) // 2=more proposals, 0=last
        out.write(0)
        out.write((totalLen ushr 8) and 0xFF)
        out.write(totalLen and 0xFF)
        out.write(proposalNum)
        out.write(protocolId)
        out.write(spi.size)
        out.write(transforms.size)
        out.write(spi)
        out.write(tfAll)
        return out.toByteArray()
    }

    private fun buildTransform(type: Int, id: Int, keyLenBits: Int? = null): ByteArray {
        val len = if (keyLenBits != null) 12 else 8
        val out = ByteArray(len)
        out[0] = 3
        out[1] = 0
        out[2] = 0
        out[3] = len.toByte()
        out[4] = type.toByte()
        out[5] = 0
        out[6] = ((id ushr 8) and 0xFF).toByte()
        out[7] = (id and 0xFF).toByte()
        if (keyLenBits != null) {
            out[8] = 0x80.toByte() // TV format, Key Length (14)
            out[9] = 14
            out[10] = ((keyLenBits ushr 8) and 0xFF).toByte()
            out[11] = (keyLenBits and 0xFF).toByte()
        }
        return out
    }

    private fun parseChosenIkeProposal(saBody: ByteArray): IkeCrypto.NegotiatedIkeSuite {
        val spiSize = saBody[6].toInt() and 0xFF
        val numTransforms = saBody[7].toInt() and 0xFF
        var pos = 8 + spiSize
        var encrId = IkeCrypto.ENCR_AES_CBC
        var encrBits = 128
        var prfId = IkeCrypto.PRF_HMAC_SHA2_256
        var integId = 0
        var dhGroup = IkeCrypto.DH_GROUP_14

        for (i in 0 until numTransforms) {
            if (pos + 8 > saBody.size) break
            val tLen = readUInt16(saBody, pos + 2)
            val tType = saBody[pos + 4].toInt() and 0xFF
            val tId = readUInt16(saBody, pos + 6)
            when (tType) {
                1 -> {
                    encrId = tId
                    if (tLen >= 12 && (saBody[pos + 8].toInt() and 0x80) != 0 && (saBody[pos + 9].toInt() and 0xFF) == 14) {
                        encrBits = readUInt16(saBody, pos + 10)
                    }
                }
                2 -> prfId = tId
                3 -> integId = tId
                4 -> dhGroup = tId
            }
            pos += tLen
        }
        return IkeCrypto.NegotiatedIkeSuite(encrId, encrBits, prfId, integId, dhGroup)
    }

    private fun buildKeBody(dhGroup: Int, pubBytes: ByteArray): ByteArray {
        val out = ByteArray(4 + pubBytes.size)
        out[0] = ((dhGroup ushr 8) and 0xFF).toByte()
        out[1] = (dhGroup and 0xFF).toByte()
        System.arraycopy(pubBytes, 0, out, 4, pubBytes.size)
        return out
    }

    private fun buildIdBody(idType: Int, value: ByteArray): ByteArray {
        val out = ByteArray(4 + value.size)
        out[0] = idType.toByte()
        System.arraycopy(value, 0, out, 4, value.size)
        return out
    }

    private fun decodeIdBody(body: ByteArray): String {
        if (body.size <= 4) return "(empty)"
        val idType = body[0].toInt() and 0xFF
        val data = body.copyOfRange(4, body.size)
        return when (idType) {
            1 -> try { InetAddress.getByAddress(data).hostAddress ?: HexUtils.bytesToHex(data) } catch (_: Throwable) { HexUtils.bytesToHex(data) }
            2, 3 -> "type=$idType (${String(data, Charsets.UTF_8)})"
            else -> "type=$idType (${HexUtils.bytesToHex(data)})"
        }
    }

    private fun buildNotifyBody(notifyType: Int, data: ByteArray = ByteArray(0)): ByteArray {
        val out = ByteArray(4 + data.size)
        out[2] = ((notifyType ushr 8) and 0xFF).toByte()
        out[3] = (notifyType and 0xFF).toByte()
        System.arraycopy(data, 0, out, 4, data.size)
        return out
    }

    private class NotifyInfo(val type: Int, val data: ByteArray)

    private fun parseNotify(body: ByteArray): NotifyInfo {
        if (body.size < 4) return NotifyInfo(0, ByteArray(0))
        val spiSize = body[1].toInt() and 0xFF
        val type = readUInt16(body, 2)
        val dataStart = minOf(4 + spiSize, body.size)
        return NotifyInfo(type, body.copyOfRange(dataStart, body.size))
    }

    private fun buildCpRequestBody(): ByteArray {
        val attrs = listOf(
            CFG_INTERNAL_IP4_ADDRESS,
            CFG_INTERNAL_IP4_DNS,
            CFG_INTERNAL_IP6_ADDRESS,
            CFG_INTERNAL_IP6_DNS,
            CFG_P_CSCF_IP4_ADDRESS,
            CFG_P_CSCF_IP6_ADDRESS
        )
        val out = ByteArrayOutputStream()
        out.write(1) // CFG_REQUEST
        out.write(0); out.write(0); out.write(0)
        for (a in attrs) {
            out.write((a ushr 8) and 0xFF)
            out.write(a and 0xFF)
            out.write(0); out.write(0) // length = 0
        }
        return out.toByteArray()
    }

    private fun buildAllTrafficSelectors(): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(2) // Number of TS = 2 (IPv4 + IPv6)
        out.write(0); out.write(0); out.write(0)
        // TS_IPV4_ADDR_RANGE (Type=7, Len=16): 0.0.0.0 - 255.255.255.255, port 0-65535
        out.write(byteArrayOf(
            7, 0, 0, 16,
            0, 0, 0xFF.toByte(), 0xFF.toByte(),
            0, 0, 0, 0,
            0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte()
        ))
        // TS_IPV6_ADDR_RANGE (Type=8, Len=40): :: - ffff:...ffff, port 0-65535
        out.write(byteArrayOf(8, 0, 0, 40, 0, 0, 0xFF.toByte(), 0xFF.toByte()))
        out.write(ByteArray(16))
        out.write(ByteArray(16) { 0xFF.toByte() })
        return out.toByteArray()
    }

    internal fun parseChosenChildProposal(saBody: ByteArray): Pair<IkeCrypto.NegotiatedChildSuite, ByteArray> {
        require(saBody.size >= 12) { "Child SA 提案长度不足 12 字节" }
        val spiSize = saBody[6].toInt() and 0xFF
        require(spiSize == 4) { "ESP SPI 必须为 4 字节，实际为 $spiSize 字节" }
        val numTransforms = saBody[7].toInt() and 0xFF
        val spiR = saBody.copyOfRange(8, 8 + spiSize)
        var pos = 8 + spiSize
        var encrId = IkeCrypto.ENCR_AES_CBC
        var encrBits = 128
        var integId = 0
        for (i in 0 until numTransforms) {
            if (pos + 8 > saBody.size) break
            val tLen = readUInt16(saBody, pos + 2)
            val tType = saBody[pos + 4].toInt() and 0xFF
            val tId = readUInt16(saBody, pos + 6)
            when (tType) {
                1 -> {
                    encrId = tId
                    if (tLen >= 12 && (saBody[pos + 8].toInt() and 0x80) != 0 && (saBody[pos + 9].toInt() and 0xFF) == 14) {
                        encrBits = readUInt16(saBody, pos + 10)
                    }
                }
                3 -> integId = tId
            }
            pos += tLen
        }
        val childSuite = IkeCrypto.NegotiatedChildSuite(encrId, encrBits, integId)
        require(childSuite.isAead || childSuite.integId != 0) { "服务端协商的 Child SA 缺少完整性保护算法" }
        return childSuite to spiR
    }

    private fun parseFinalSuccess(
        cpBody: ByteArray?,
        sar2Body: ByteArray?,
        ikeKeys: IkeCrypto.IkeSaKeys,
        ni: ByteArray,
        nr: ByteArray,
        childSpiI: ByteArray,
        log: (String) -> Unit
    ): EpdgResult {
        val suite = ikeKeys.suite
        val ipv4s = mutableListOf<String>()
        val ipv6s = mutableListOf<String>()
        val pcscf4s = mutableListOf<String>()
        val pcscf6s = mutableListOf<String>()
        val dns = mutableListOf<String>()
        val extras = mutableListOf<String>()

        if (cpBody != null && cpBody.size >= 4) {
            var pos = 4
            while (pos + 4 <= cpBody.size) {
                val attrType = readUInt16(cpBody, pos) and 0x7FFF
                val attrLen = readUInt16(cpBody, pos + 2)
                if (pos + 4 + attrLen > cpBody.size) break
                val v = cpBody.copyOfRange(pos + 4, pos + 4 + attrLen)
                pos += 4 + attrLen

                when (attrType) {
                    CFG_INTERNAL_IP4_ADDRESS -> if (v.size == 4) ipv4s.add(InetAddress.getByAddress(v).hostAddress ?: "")
                    CFG_INTERNAL_IP4_NETMASK -> if (v.size == 4) extras.add("NETMASK4=${InetAddress.getByAddress(v).hostAddress}")
                    CFG_INTERNAL_IP4_DNS -> if (v.size == 4) dns.add(InetAddress.getByAddress(v).hostAddress ?: "")
                    CFG_INTERNAL_IP6_ADDRESS -> if (v.size >= 16) {
                        val ip = InetAddress.getByAddress(v.copyOfRange(0, 16)).hostAddress ?: ""
                        val prefix = if (v.size >= 17) "/${v[16].toInt() and 0xFF}" else ""
                        ipv6s.add("$ip$prefix")
                    }
                    CFG_INTERNAL_IP6_DNS -> if (v.size == 16) dns.add(InetAddress.getByAddress(v).hostAddress ?: "")
                    CFG_P_CSCF_IP4_ADDRESS -> if (v.size == 4) pcscf4s.add(InetAddress.getByAddress(v).hostAddress ?: "")
                    CFG_P_CSCF_IP6_ADDRESS -> if (v.size == 16) pcscf6s.add(InetAddress.getByAddress(v).hostAddress ?: "")
                    else -> {
                        val parsed = when (v.size) {
                            4 -> InetAddress.getByAddress(v).hostAddress
                            16 -> InetAddress.getByAddress(v).hostAddress
                            else -> HexUtils.bytesToHex(v)
                        }
                        extras.add("Attr($attrType)=$parsed")
                    }
                }
            }
        }

        var childSpiR = ""
        var childSuiteStr = ""
        if (sar2Body != null) {
            val chosenChild = try {
                parseChosenChildProposal(sar2Body)
            } catch (error: IllegalArgumentException) {
                val reason = error.message ?: "Child SA 提案无效"
                log("❌ $reason")
                return EpdgResult(false, failureReason = reason)
            }
            val cSuite = chosenChild.first
            val spiRBytes = chosenChild.second
            childSpiR = HexUtils.bytesToHex(spiRBytes)
            childSuiteStr = cSuite.toString()
        }

        log("========================================")
        log("【ePDG 建链成功：运营商下发参数】")
        log("========================================")
        log("协商 IKE 套件   : $suite")
        log("协商 Child ESP  : $childSuiteStr")
        log("Child ESP SPI   : in=${HexUtils.bytesToHex(childSpiI)} / out=$childSpiR")
        log("IMS 内网 IPv4   : ${ipv4s.ifEmpty { listOf("(无)") }.joinToString()}")
        log("IMS 内网 IPv6   : ${ipv6s.ifEmpty { listOf("(无)") }.joinToString()}")
        log("P-CSCF IPv4     : ${pcscf4s.ifEmpty { listOf("(无)") }.joinToString()}")
        log("P-CSCF IPv6     : ${pcscf6s.ifEmpty { listOf("(无)") }.joinToString()}")
        log("DNS 服务器      : ${dns.ifEmpty { listOf("(无)") }.joinToString()}")
        if (extras.isNotEmpty()) {
            log("其他 CP 属性    : ${extras.joinToString()}")
        }

        return EpdgResult(
            success = true,
            internalIpv4 = ipv4s,
            internalIpv6 = ipv6s,
            pcscfIpv4 = pcscf4s,
            pcscfIpv6 = pcscf6s,
            dnsServers = dns,
            extraAttrs = extras,
            negotiatedIkeSuite = suite.toString(),
            negotiatedChildSuite = childSuiteStr,
            childSpiI = HexUtils.bytesToHex(childSpiI),
            childSpiR = childSpiR
        )
    }

    private fun summarizeCertPayload(body: ByteArray): String {
        if (body.size < 2) return "(empty)"
        val encoding = body[0].toInt() and 0xFF
        if (encoding != 4) return "encoding=$encoding (${body.size - 1}B)"
        return try {
            val cf = CertificateFactory.getInstance("X.509")
            val cert = cf.generateCertificate(ByteArrayInputStream(body, 1, body.size - 1)) as X509Certificate
            "X.509 Subject=[${cert.subjectX500Principal.name}]"
        } catch (e: Throwable) {
            "X.509 解析失败 (${body.size - 1}B): ${e.message}"
        }
    }

    private fun payloadName(t: Int): String = when (t) {
        PL_SA -> "SA"
        PL_KE -> "KE"
        PL_IDI -> "IDi"
        PL_IDR -> "IDr"
        PL_CERT -> "CERT"
        PL_AUTH -> "AUTH"
        PL_NONCE -> "Nonce"
        PL_NOTIFY -> "N"
        PL_DELETE -> "D"
        PL_TSI -> "TSi"
        PL_TSR -> "TSr"
        PL_SK -> "SK"
        PL_CP -> "CP"
        PL_EAP -> "EAP"
        PL_SKF -> "SKF"
        else -> "PL($t)"
    }

    private fun notifyName(t: Int): String = when (t) {
        N_NO_PROPOSAL_CHOSEN -> "NO_PROPOSAL_CHOSEN"
        N_INVALID_KE_PAYLOAD -> "INVALID_KE_PAYLOAD"
        N_AUTHENTICATION_FAILED -> "AUTHENTICATION_FAILED"
        N_INTERNAL_ADDRESS_FAILURE -> "INTERNAL_ADDRESS_FAILURE"
        N_FAILED_CP_REQUIRED -> "FAILED_CP_REQUIRED"
        N_TS_UNACCEPTABLE -> "TS_UNACCEPTABLE"
        N_INITIAL_CONTACT -> "INITIAL_CONTACT"
        N_NAT_DETECTION_SOURCE_IP -> "NAT_DETECTION_SOURCE_IP"
        N_NAT_DETECTION_DESTINATION_IP -> "NAT_DETECTION_DESTINATION_IP"
        N_COOKIE -> "COOKIE"
        16394 -> "ESP_TFC_PADDING_NOT_SUPPORTED"
        16395 -> "NON_FIRST_FRAGMENTS_ALSO"
        N_MOBIKE_SUPPORTED -> "MOBIKE_SUPPORTED"
        N_EAP_ONLY_AUTHENTICATION -> "EAP_ONLY_AUTHENTICATION"
        N_IKEV2_FRAGMENTATION_SUPPORTED -> "IKEV2_FRAGMENTATION_SUPPORTED"
        N_SIGNATURE_HASH_ALGORITHMS -> "SIGNATURE_HASH_ALGORITHMS"
        10500 -> "3GPP_PDN_CONNECTION_REJECTION"
        11000 -> "3GPP_NO_SUBSCRIPTION (可能未开通VoWiFi)"
        11001 -> "3GPP_NETWORK_FAILURE"
        else -> "NOTIFY_$t"
    }

    private fun maskNaiForLog(nai: String): String {
        val at = nai.indexOf('@')
        if (at <= 9) return nai
        val user = nai.substring(0, at)
        val domain = nai.substring(at)
        return "${user.take(6)}******${user.takeLast(3)}$domain"
    }

    private fun readUInt16(data: ByteArray, offset: Int): Int = readUInt16Static(data, offset)
}

private fun parsePayloadsStatic(firstType: Int, data: ByteArray, startOffset: Int, endOffset: Int): List<IkeV2EpdgClient.Payload>? {
    val list = mutableListOf<IkeV2EpdgClient.Payload>()
    var curType = firstType
    var pos = startOffset
    while (curType != 0 && pos + 4 <= endOffset) {
        val nextType = data[pos].toInt() and 0xFF
        val len = readUInt16Static(data, pos + 2)
        if (len < 4 || pos + len > endOffset) return null
        list.add(IkeV2EpdgClient.Payload(curType, data.copyOfRange(pos + 4, pos + len)))
        pos += len
        curType = nextType
    }
    return if (curType == 0 && pos == endOffset) list else null
}

private fun readUInt16Static(data: ByteArray, offset: Int): Int =
    ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

private fun readInt32Static(data: ByteArray, offset: Int): Int =
    ((data[offset].toInt() and 0xFF) shl 24) or
        ((data[offset + 1].toInt() and 0xFF) shl 16) or
        ((data[offset + 2].toInt() and 0xFF) shl 8) or
        (data[offset + 3].toInt() and 0xFF)
