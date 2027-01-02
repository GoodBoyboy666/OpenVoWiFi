package com.furwolf.openvowifi.service

import android.content.Context
import android.content.Intent
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton

interface VoWiFiServiceController {
    fun startOnline()
    fun stopOnline()
    fun sendSms(destNumber: String, text: String, smscOverride: String = "")
    fun placeCall(destNumber: String)
    fun answerCall(callId: String): Boolean
    fun rejectIncomingCall(callId: String)
    fun hangupCall(callId: String)
    fun toggleMute(): Boolean
    fun toggleSpeaker(): Boolean
    fun sendDtmf(digit: Char)
    fun consumeIncomingAnswerToken(callId: String, token: String?): Boolean
    fun refreshNotification()
}

interface VoWiFiServiceRuntime {
    fun sendSmsAsync(destNumber: String, text: String, smscOverride: String = "")
    fun placeCall(destNumber: String)
    fun answerCall(expectedCallId: String? = null): Boolean
    fun rejectIncomingCallById(callId: String)
    fun hangupCall(expectedCallId: String? = null)
    fun toggleMute(): Boolean
    fun toggleSpeaker(): Boolean
    fun sendDtmf(digit: Char)
    fun consumeIncomingAnswerToken(callId: String, token: String?): Boolean
    fun refreshForegroundNotification()
}

@Singleton
class ServiceRuntimeBridge @Inject constructor() {
    @Volatile
    private var runtime: VoWiFiServiceRuntime? = null

    fun attach(instance: VoWiFiServiceRuntime) {
        runtime = instance
    }

    fun detach(instance: VoWiFiServiceRuntime) {
        if (runtime === instance) {
            runtime = null
        }
    }

    fun current(): VoWiFiServiceRuntime? = runtime
}

@Singleton
class AndroidVoWiFiServiceController @Inject constructor(
    @ApplicationContext private val context: Context,
    private val runtimeBridge: ServiceRuntimeBridge
) : VoWiFiServiceController {

    override fun startOnline() {
        val intent = Intent(context, VoWiFiForegroundService::class.java).apply {
            action = VoWiFiForegroundService.ACTION_START
        }
        context.startForegroundService(intent)
    }

    override fun stopOnline() {
        val intent = Intent(context, VoWiFiForegroundService::class.java).apply {
            action = VoWiFiForegroundService.ACTION_STOP
        }
        context.startService(intent)
    }

    override fun sendSms(destNumber: String, text: String, smscOverride: String) {
        runtimeBridge.current()?.sendSmsAsync(destNumber, text, smscOverride)
    }

    override fun placeCall(destNumber: String) {
        runtimeBridge.current()?.placeCall(destNumber)
    }

    override fun answerCall(callId: String): Boolean =
        runtimeBridge.current()?.answerCall(callId) ?: false

    override fun rejectIncomingCall(callId: String) {
        runtimeBridge.current()?.rejectIncomingCallById(callId)
    }

    override fun hangupCall(callId: String) {
        runtimeBridge.current()?.hangupCall(callId)
    }

    override fun toggleMute(): Boolean =
        runtimeBridge.current()?.toggleMute() ?: false

    override fun toggleSpeaker(): Boolean =
        runtimeBridge.current()?.toggleSpeaker() ?: false

    override fun sendDtmf(digit: Char) {
        runtimeBridge.current()?.sendDtmf(digit)
    }

    override fun consumeIncomingAnswerToken(callId: String, token: String?): Boolean =
        runtimeBridge.current()?.consumeIncomingAnswerToken(callId, token) ?: false

    override fun refreshNotification() {
        runtimeBridge.current()?.refreshForegroundNotification()
    }
}
