package com.furwolf.openvowifi.service

import com.furwolf.openvowifi.data.VoWiFiConfig
import com.furwolf.openvowifi.ims.ImsSipClient
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import javax.inject.Inject
import javax.inject.Singleton

data class VoWiFiSessionSnapshot(
    val connState: VoWiFiForegroundService.ConnState = VoWiFiForegroundService.ConnState.OFFLINE,
    val statusText: String = "未上线",
    val phoneLabel: String = "",
    val serviceSimSlot: Int = VoWiFiConfig.SIM_SLOT_1,
    val learnedSmsc: String? = null,
    val activeCall: ImsSipClient.ActiveCallInfo? = null,
    val isMuted: Boolean = false,
    val isSpeakerOn: Boolean = false
)

sealed interface VoWiFiServiceEvent {
    data class CallEnded(val reason: String) : VoWiFiServiceEvent
}

/**
 * 全局 VoWiFi 运行时状态仓库，替代原 VoWiFiForegroundService 的静态字段与 Listener 回调。
 */
@Singleton
class VoWiFiSessionStateHolder @Inject constructor() {

    companion object {
        private const val MAX_LOG_LINES = 800
    }

    private val _sessionState = MutableStateFlow(VoWiFiSessionSnapshot())
    val sessionState: StateFlow<VoWiFiSessionSnapshot> = _sessionState.asStateFlow()

    private val logLock = Any()
    private val logBuffer = ArrayDeque<String>(600)
    private val _logLines = MutableStateFlow<List<String>>(emptyList())
    val logLines: StateFlow<List<String>> = _logLines.asStateFlow()

    private val _events = MutableSharedFlow<VoWiFiServiceEvent>(extraBufferCapacity = 16)
    val events: SharedFlow<VoWiFiServiceEvent> = _events.asSharedFlow()

    fun updateConnection(
        connState: VoWiFiForegroundService.ConnState,
        statusText: String,
        phoneLabel: String
    ) {
        _sessionState.update {
            it.copy(
                connState = connState,
                statusText = statusText,
                phoneLabel = phoneLabel
            )
        }
    }

    fun updateServiceSimSlot(simSlot: Int) {
        val normalized = VoWiFiConfig.normalizeSimSlot(simSlot)
        _sessionState.update { it.copy(serviceSimSlot = normalized) }
    }

    fun updateLearnedSmsc(smsc: String?) {
        _sessionState.update { it.copy(learnedSmsc = smsc) }
    }

    fun updateActiveCall(
        call: ImsSipClient.ActiveCallInfo?,
        isMuted: Boolean,
        isSpeakerOn: Boolean
    ) {
        val hasLiveCall = call != null && call.state != ImsSipClient.CallState.IDLE
        _sessionState.update {
            it.copy(
                activeCall = call,
                isMuted = hasLiveCall && isMuted,
                isSpeakerOn = hasLiveCall && isSpeakerOn
            )
        }
    }

    fun updateAudioState(isMuted: Boolean, isSpeakerOn: Boolean) {
        _sessionState.update { current ->
            val hasLiveCall = current.activeCall != null &&
                current.activeCall.state != ImsSipClient.CallState.IDLE
            current.copy(
                isMuted = hasLiveCall && isMuted,
                isSpeakerOn = hasLiveCall && isSpeakerOn
            )
        }
    }

    fun emitCallEnded(reason: String) {
        _events.tryEmit(VoWiFiServiceEvent.CallEnded(reason))
    }

    fun appendLog(line: String) {
        val snapshot = synchronized(logLock) {
            if (logBuffer.size >= MAX_LOG_LINES) logBuffer.removeFirst()
            logBuffer.addLast(line)
            logBuffer.toList()
        }
        _logLines.value = snapshot
    }

    fun clearLogs() {
        synchronized(logLock) {
            logBuffer.clear()
        }
        _logLines.value = emptyList()
    }
}
