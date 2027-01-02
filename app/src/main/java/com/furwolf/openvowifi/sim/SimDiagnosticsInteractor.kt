package com.furwolf.openvowifi.sim

import com.furwolf.openvowifi.data.VoWiFiConfig
import com.furwolf.openvowifi.di.IoDispatcher
import com.furwolf.openvowifi.service.VoWiFiSessionStateHolder
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.withContext
import javax.inject.Inject
import javax.inject.Singleton

data class CardProfileReadResult(
    val summaryText: String,
    val defaultEpdgHint: String,
    val learnedSmsc: String?
)

interface SimDiagnosticsInteractor {
    suspend fun readProfile(simSlot: Int): CardProfileReadResult
    suspend fun testEpdg(config: VoWiFiConfig)
    suspend fun runFullProbe(simSlot: Int)
    suspend fun testEnvelope(simSlot: Int, plmn: String): CardProfileReadResult?
}

@Singleton
class DefaultSimDiagnosticsInteractor @Inject constructor(
    private val usimClientFactory: UsimClientFactory,
    private val ikeClientFactory: IkeV2EpdgClientFactory,
    private val simProbeEngine: SimProbeEngine,
    private val sessionStateHolder: VoWiFiSessionStateHolder,
    @IoDispatcher private val ioDispatcher: CoroutineDispatcher
) : SimDiagnosticsInteractor {

    override suspend fun readProfile(simSlot: Int): CardProfileReadResult = withContext(ioDispatcher) {
        try {
            usimClientFactory.create().use { usim ->
                if (!usim.connect(simSlot = simSlot, log = sessionStateHolder::appendLog)) {
                    return@withContext CardProfileReadResult(
                        summaryText = "❌ SIM$simSlot OMAPI 连接失败（请确认该卡槽已插卡/启用 eSIM 且应用签名已获卡片 ARA-M 授权）",
                        defaultEpdgHint = "",
                        learnedSmsc = null
                    )
                }
                val profile = usim.readProfileInfo(sessionStateHolder::appendLog)
                    ?: return@withContext CardProfileReadResult(
                        summaryText = "❌ 读取 SIM$simSlot EF_IMSI 失败",
                        defaultEpdgHint = "",
                        learnedSmsc = null
                    )
                formatProfileSummary(profile)
            }
        } catch (e: Throwable) {
            CardProfileReadResult(
                summaryText = "SIM$simSlot 读卡异常: ${e.message}",
                defaultEpdgHint = "",
                learnedSmsc = null
            )
        }
    }

    override suspend fun testEpdg(config: VoWiFiConfig) = withContext(ioDispatcher) {
        val simSlot = config.normalizedSimSlot
        try {
            sessionStateHolder.appendLog("目标卡槽 : SIM$simSlot")
            usimClientFactory.create().use { usim ->
                if (!usim.connect(simSlot = simSlot, log = sessionStateHolder::appendLog)) return@withContext
                val profile = usim.readProfileInfo(sessionStateHolder::appendLog) ?: return@withContext
                ikeClientFactory.create().connectAndAcquireImsConfig(
                    usimClient = usim,
                    profile = profile,
                    epdgHostOverride = config.epdgOverride,
                    apn = config.apn,
                    naiOverride = config.naiOverride,
                    keepAlive = false,
                    log = sessionStateHolder::appendLog
                )
            }
        } catch (e: Throwable) {
            sessionStateHolder.appendLog("[异常] ${e.javaClass.name}: ${e.message}")
        }
    }

    override suspend fun runFullProbe(simSlot: Int) = withContext(ioDispatcher) {
        try {
            sessionStateHolder.appendLog("当前配置卡槽 : SIM$simSlot")
            simProbeEngine.runAllProbes(sessionStateHolder::appendLog)
        } catch (e: Throwable) {
            sessionStateHolder.appendLog("[异常] ${e.javaClass.name}: ${e.message}")
        }
    }

    override suspend fun testEnvelope(simSlot: Int, plmn: String): CardProfileReadResult? = withContext(ioDispatcher) {
        try {
            sessionStateHolder.appendLog("目标卡槽 : SIM$simSlot")
            usimClientFactory.create().use { usim ->
                if (!usim.connect(simSlot = simSlot, log = sessionStateHolder::appendLog)) return@withContext null
                usim.testSendLocationEnvelope(plmn, sessionStateHolder::appendLog)
                val profile = usim.readProfileInfo { } ?: return@withContext null
                formatProfileSummary(profile)
            }
        } catch (e: Throwable) {
            sessionStateHolder.appendLog("[异常] ${e.javaClass.name}: ${e.message}")
            null
        }
    }

    private fun formatProfileSummary(profile: SimProfileInfo): CardProfileReadResult {
        val masked = if (profile.imsi.length > 8) {
            "${profile.imsi.take(6)}******${profile.imsi.takeLast(3)}"
        } else {
            profile.imsi
        }
        val summary = buildString {
            append("Reader     : ${profile.readerName}\n")
            append("MCC / MNC  : ${profile.mcc}-${profile.mnc} (MNC3=${profile.mnc3})\n")
            append("IMSI       : $masked\n")
            append("默认 ePDG  : ${profile.defaultEpdgFqdn}\n")
            append("IMS Domain : ${profile.imsDomain} (ISIM=${profile.hasIsim})\n")
            append("卡内 SMSC  : ${profile.smscNumber ?: "(未读到，收信时自动学习)"}")
        }
        return CardProfileReadResult(
            summaryText = summary,
            defaultEpdgHint = profile.defaultEpdgFqdn,
            learnedSmsc = profile.smscNumber
        )
    }
}
