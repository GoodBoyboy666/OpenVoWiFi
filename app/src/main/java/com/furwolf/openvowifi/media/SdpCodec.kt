package com.furwolf.openvowifi.media

import java.net.InetAddress

/**
 * 3GPP IMS 语音 SDP 编解码与协商器：
 * 支持 AMR-WB (16kHz, octet-align=1/0)、AMR-NB (8kHz, octet-align=1/0)、PCMU、PCMA 及 RFC 4733 DTMF
 */
object SdpCodec {

    enum class AudioCodecType(val sampleRate: Int, val displayName: String) {
        AMR_WB(16000, "AMR-WB 16kHz (HD)"),
        AMR_NB(8000, "AMR-NB 8kHz"),
        PCMU(8000, "G.711 PCMU"),
        PCMA(8000, "G.711 PCMA")
    }

    data class CodecChoice(
        val type: AudioCodecType,
        val payloadType: Int,
        val octetAlign: Boolean = true,
        val dtmfPayloadType: Int? = null
    )

    data class ParsedSdp(
        val remoteIp: String,
        val remotePort: Int,
        val chosenCodec: CodecChoice?,
        val hasPreconditions: Boolean,
        val direction: String // sendrecv, sendonly, recvonly, inactive
    )

    /**
     * 构造主叫 INVITE 的全功能 SDP Offer
     */
    fun buildOffer(localIp: String, localRtpPort: Int, isIpv6: Boolean): String {
        val addrType = if (isIpv6) "IP6" else "IP4"
        val sessId = (System.currentTimeMillis() / 1000L).toString()
        return buildString {
            append("v=0\r\n")
            append("o=- $sessId $sessId IN $addrType $localIp\r\n")
            append("s=VoWiFi\r\n")
            append("c=IN $addrType $localIp\r\n")
            append("t=0 0\r\n")
            append("m=audio $localRtpPort RTP/AVP 97 98 99 100 0 8 101 102\r\n")
            append("b=AS:41\r\n")
            append("a=rtpmap:97 AMR-WB/16000\r\n")
            append("a=fmtp:97 octet-align=1; mode-change-capability=2\r\n")
            append("a=rtpmap:98 AMR-WB/16000\r\n")
            append("a=fmtp:98 octet-align=0; mode-change-capability=2\r\n")
            append("a=rtpmap:99 AMR/8000\r\n")
            append("a=fmtp:99 octet-align=1; mode-change-capability=2\r\n")
            append("a=rtpmap:100 AMR/8000\r\n")
            append("a=fmtp:100 octet-align=0; mode-change-capability=2\r\n")
            append("a=rtpmap:0 PCMU/8000\r\n")
            append("a=rtpmap:8 PCMA/8000\r\n")
            append("a=rtpmap:101 telephone-event/16000\r\n")
            append("a=fmtp:101 0-15\r\n")
            append("a=rtpmap:102 telephone-event/8000\r\n")
            append("a=fmtp:102 0-15\r\n")
            append("a=ptime:20\r\n")
            append("a=maxptime:240\r\n")
            append("a=sendrecv\r\n")
        }
    }

    /**
     * 根据来电 Offer 构造精确匹配的 SDP Answer（若对方携带 QoS precondition，直接回复已满足）
     */
    fun buildAnswer(
        localIp: String,
        localRtpPort: Int,
        isIpv6: Boolean,
        remoteOffer: ParsedSdp
    ): String {
        val addrType = if (isIpv6) "IP6" else "IP4"
        val sessId = (System.currentTimeMillis() / 1000L).toString()
        val codec = remoteOffer.chosenCodec ?: CodecChoice(AudioCodecType.AMR_WB, 97, true, null)
        val ptList = buildString {
            append(codec.payloadType)
            if (codec.dtmfPayloadType != null) append(" ${codec.dtmfPayloadType}")
        }

        return buildString {
            append("v=0\r\n")
            append("o=- $sessId $sessId IN $addrType $localIp\r\n")
            append("s=VoWiFi\r\n")
            append("c=IN $addrType $localIp\r\n")
            append("t=0 0\r\n")
            append("m=audio $localRtpPort RTP/AVP $ptList\r\n")
            append("b=AS:41\r\n")
            when (codec.type) {
                AudioCodecType.AMR_WB -> {
                    append("a=rtpmap:${codec.payloadType} AMR-WB/16000\r\n")
                    append("a=fmtp:${codec.payloadType} octet-align=${if (codec.octetAlign) 1 else 0}; mode-change-capability=2\r\n")
                }
                AudioCodecType.AMR_NB -> {
                    append("a=rtpmap:${codec.payloadType} AMR/8000\r\n")
                    append("a=fmtp:${codec.payloadType} octet-align=${if (codec.octetAlign) 1 else 0}; mode-change-capability=2\r\n")
                }
                AudioCodecType.PCMU -> append("a=rtpmap:0 PCMU/8000\r\n")
                AudioCodecType.PCMA -> append("a=rtpmap:8 PCMA/8000\r\n")
            }
            if (codec.dtmfPayloadType != null) {
                append("a=rtpmap:${codec.dtmfPayloadType} telephone-event/${codec.type.sampleRate}\r\n")
                append("a=fmtp:${codec.dtmfPayloadType} 0-15\r\n")
            }
            if (remoteOffer.hasPreconditions) {
                append("a=curr:qos local sendrecv\r\n")
                append("a=curr:qos remote sendrecv\r\n")
                append("a=des:qos mandatory local sendrecv\r\n")
                append("a=des:qos optional remote sendrecv\r\n")
            }
            append("a=ptime:20\r\n")
            append("a=sendrecv\r\n")
        }
    }

    /**
     * 解析远端 SDP (Offer 或 Answer)，提取媒体 IP、RTP 端口与最佳编解码器
     */
    fun parseRemoteSdp(sdpText: String): ParsedSdp? {
        val lines = sdpText.replace("\r\n", "\n").split("\n").map { it.trim() }.filter { it.isNotEmpty() }
        var sessionConnIp: String? = null
        var audioConnIp: String? = null
        var audioPort = -1
        val offeredPts = mutableListOf<Int>()
        val rtpmap = mutableMapOf<Int, Pair<String, Int>>() // pt -> (codecNameUpper, clockRate)
        val fmtp = mutableMapOf<Int, String>()
        var inAudioSection = false
        var hasPreconditions = false
        var direction = "sendrecv"

        for (line in lines) {
            when {
                line.startsWith("m=") -> {
                    inAudioSection = line.startsWith("m=audio ")
                    if (inAudioSection) {
                        val parts = line.removePrefix("m=").split(Regex("\\s+"))
                        if (parts.size >= 4) {
                            audioPort = parts[1].toIntOrNull() ?: -1
                            for (i in 3 until parts.size) {
                                parts[i].toIntOrNull()?.let { offeredPts.add(it) }
                            }
                        }
                    }
                }
                line.startsWith("c=IN ") -> {
                    val ip = line.split(Regex("\\s+")).getOrNull(2)?.substringBefore("/")
                    if (!ip.isNullOrBlank()) {
                        if (inAudioSection) audioConnIp = ip else sessionConnIp = ip
                    }
                }
                inAudioSection && line.startsWith("a=rtpmap:") -> {
                    val rest = line.removePrefix("a=rtpmap:").trim()
                    val sp = rest.indexOf(' ')
                    if (sp > 0) {
                        val pt = rest.substring(0, sp).toIntOrNull()
                        val codecPart = rest.substring(sp + 1).trim()
                        val slashParts = codecPart.split("/")
                        val name = slashParts[0].uppercase()
                        val rate = slashParts.getOrNull(1)?.toIntOrNull() ?: 8000
                        if (pt != null) rtpmap[pt] = name to rate
                    }
                }
                inAudioSection && line.startsWith("a=fmtp:") -> {
                    val rest = line.removePrefix("a=fmtp:").trim()
                    val sp = rest.indexOf(' ')
                    if (sp > 0) {
                        val pt = rest.substring(0, sp).toIntOrNull()
                        if (pt != null) fmtp[pt] = rest.substring(sp + 1).trim()
                    }
                }
                inAudioSection && (line.startsWith("a=des:qos") || line.startsWith("a=curr:qos")) -> {
                    hasPreconditions = true
                }
                inAudioSection && line in setOf("a=sendrecv", "a=sendonly", "a=recvonly", "a=inactive") -> {
                    direction = line.removePrefix("a=")
                }
            }
        }

        val remoteIp = audioConnIp ?: sessionConnIp ?: return null
        if (audioPort <= 0) return null

        // 查找对应采样率的 telephone-event PT
        fun findDtmfPt(sampleRate: Int): Int? =
            offeredPts.firstOrNull { pt ->
                val rm = rtpmap[pt]
                rm != null && rm.first == "TELEPHONE-EVENT" && rm.second == sampleRate
            } ?: offeredPts.firstOrNull { pt -> rtpmap[pt]?.first == "TELEPHONE-EVENT" }

        // 按优先级挑选我们支持的编解码器：AMR-WB > AMR-NB > PCMU > PCMA
        val candidates = mutableListOf<Pair<Int, CodecChoice>>() // priority (smaller=better)
        for (pt in offeredPts) {
            val rm = rtpmap[pt]
            val name = rm?.first ?: when (pt) {
                0 -> "PCMU"
                8 -> "PCMA"
                else -> ""
            }
            val fmt = fmtp[pt]?.lowercase() ?: ""
            val isOctetAlign = fmt.contains("octet-align=1")
            when (name) {
                "AMR-WB" -> {
                    val prio = if (isOctetAlign) 1 else 2
                    candidates.add(prio to CodecChoice(AudioCodecType.AMR_WB, pt, isOctetAlign, findDtmfPt(16000)))
                }
                "AMR" -> {
                    val prio = if (isOctetAlign) 3 else 4
                    candidates.add(prio to CodecChoice(AudioCodecType.AMR_NB, pt, isOctetAlign, findDtmfPt(8000)))
                }
                "PCMU" -> candidates.add(5 to CodecChoice(AudioCodecType.PCMU, pt, true, findDtmfPt(8000)))
                "PCMA" -> candidates.add(6 to CodecChoice(AudioCodecType.PCMA, pt, true, findDtmfPt(8000)))
            }
        }

        val chosen = candidates.minByOrNull { it.first }?.second
        return ParsedSdp(remoteIp, audioPort, chosen, hasPreconditions, direction)
    }

    fun resolveMediaAddress(ipStr: String): InetAddress = InetAddress.getByName(ipStr)
}
