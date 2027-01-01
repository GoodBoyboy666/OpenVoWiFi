package com.furwolf.openvowifi.ui.screens

import android.view.HapticFeedbackConstants
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.Dialpad
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Sms
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.WifiCalling3
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.furwolf.openvowifi.data.CallLogEntity
import com.furwolf.openvowifi.data.ConversationSummary
import com.furwolf.openvowifi.data.SmsMessageEntity
import com.furwolf.openvowifi.data.VoWiFiConfig
import com.furwolf.openvowifi.data.backup.BackupImportMode
import com.furwolf.openvowifi.ims.ImsSipClient
import com.furwolf.openvowifi.service.VoWiFiForegroundService
import kotlinx.coroutines.delay
import java.util.Locale
import kotlin.time.Duration.Companion.seconds

data class OpenVoWiFiUiState(
    val connState: VoWiFiForegroundService.ConnState = VoWiFiForegroundService.ConnState.OFFLINE,
    val statusText: String = "未上线",
    val phoneLabel: String = "",
    val serviceSimSlot: Int = VoWiFiConfig.SIM_SLOT_1,
    val learnedSmsc: String? = null,
    val currentTab: Int = 0,
    val activeChatPeer: String? = null,
    val conversations: List<ConversationSummary> = emptyList(),
    val chatMessages: List<SmsMessageEntity> = emptyList(),
    val totalUnread: Int = 0,
    val callLogs: List<CallLogEntity> = emptyList(),
    val activeCall: ImsSipClient.ActiveCallInfo? = null,
    val callMinimized: Boolean = false,
    val isMuted: Boolean = false,
    val isSpeakerOn: Boolean = false,
    val cardInfoText: String = "点击下方「读取当前卡」查看当前激活的 SIM / eSIM 信息",
    val defaultEpdgHint: String = "",
    val config: VoWiFiConfig = VoWiFiConfig(),
    val hasNotifPermission: Boolean = true,
    val hasMicPermission: Boolean = true,
    val logLines: List<String> = emptyList(),
    val backup: BackupUiState = BackupUiState()
) {
    val activeSimSlot: Int
        get() = if (connState == VoWiFiForegroundService.ConnState.OFFLINE) {
            config.normalizedSimSlot
        } else {
            VoWiFiConfig.normalizeSimSlot(serviceSimSlot)
        }

    val activeSimLabel: String get() = "SIM$activeSimSlot"
}

interface OpenVoWiFiActions {
    fun onSelectTab(tab: Int)
    fun onToggleOnline()
    fun onOpenChat(peer: String)
    fun onCloseChat()
    fun onSendSms(peer: String, text: String)
    fun onDeleteConversation(peer: String)
    fun onPlaceCall(destNumber: String)
    fun onDeleteCallLog(id: Long)
    fun onClearCallLogs()
    fun onAnswerCall(callId: String)
    fun onHangupCall(callId: String)
    fun onToggleMute()
    fun onToggleSpeaker()
    fun onSendDtmf(digit: Char)
    fun onMinimizeCall(minimized: Boolean)
    fun onUpdateConfig(config: VoWiFiConfig, showToast: Boolean)
    fun onSelectSimSlot(slot: Int)
    fun onReadCard()
    fun onTestEpdg()
    fun onRunSimProbe()
    fun onTestEnvelope(plmn: String)
    fun onRequestNotifPermission()
    fun onRequestMicPermission()
    fun onClearLogs()
    fun onCopyText(label: String, text: String)
    fun onOpenExportBackup()
    fun onDismissExportBackup()
    fun onConfirmExportBackup(password: CharArray, includeSms: Boolean, includeCallLogs: Boolean, includeConfig: Boolean)
    fun onStartImportBackup()
    fun onDismissImportBackup()
    fun onDecryptImportBackup(password: CharArray)
    fun onConfirmImportBackup(includeSms: Boolean, includeCallLogs: Boolean, includeConfig: Boolean, mode: BackupImportMode)
}

@Composable
fun OpenVoWiFiApp(
    state: OpenVoWiFiUiState,
    actions: OpenVoWiFiActions
) {
    val view = LocalView.current
    val inChatDetail = state.currentTab == 0 && state.activeChatPeer != null
    val hasActiveCall = state.activeCall != null && state.activeCall.state != ImsSipClient.CallState.IDLE
    val showMiniCallBanner = hasActiveCall && state.callMinimized
    val showFullCallOverlay = hasActiveCall && !state.callMinimized

    // 保留最近一次打开的联系人名，确保聊天页向右滑出动画期间不闪空
    var lastChatPeer by remember { mutableStateOf(state.activeChatPeer) }
    if (state.activeChatPeer != null) lastChatPeer = state.activeChatPeer

    Box(modifier = Modifier.fillMaxSize()) {
        Scaffold(
            containerColor = MaterialTheme.colorScheme.background,
            topBar = {
                Column {
                    OpenVoWiFiTopBar(
                        connState = state.connState,
                        statusText = state.statusText,
                        simSlot = state.activeSimSlot,
                        simLabel = state.activeSimLabel,
                        onToggleOnline = actions::onToggleOnline
                    )
                    if (showMiniCallBanner) {
                        MiniCallBanner(
                            call = state.activeCall,
                            addStatusBarPadding = false,
                            onExpand = { actions.onMinimizeCall(false) }
                        )
                    }
                }
            },
            bottomBar = {
                NavigationBar(
                    containerColor = MaterialTheme.colorScheme.surface,
                    tonalElevation = 2.dp
                ) {
                    NavigationBarItem(
                        selected = state.currentTab == 0,
                        onClick = {
                            view.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                            actions.onSelectTab(0)
                        },
                        icon = {
                            BadgedBox(
                                badge = {
                                    if (state.totalUnread > 0) {
                                        Badge {
                                            Text(if (state.totalUnread > 99) "99+" else state.totalUnread.toString())
                                        }
                                    }
                                }
                            ) {
                                Icon(Icons.Rounded.Sms, contentDescription = "短信")
                            }
                        },
                        label = { Text("短信") }
                    )
                    NavigationBarItem(
                        selected = state.currentTab == 1,
                        onClick = {
                            view.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                            actions.onSelectTab(1)
                        },
                        icon = { Icon(Icons.Rounded.Dialpad, contentDescription = "电话") },
                        label = { Text("电话") }
                    )
                    NavigationBarItem(
                        selected = state.currentTab == 2,
                        onClick = {
                            view.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                            actions.onSelectTab(2)
                        },
                        icon = { Icon(Icons.Rounded.Tune, contentDescription = "配置") },
                        label = { Text("配置") }
                    )
                    NavigationBarItem(
                        selected = state.currentTab == 3,
                        onClick = {
                            view.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                            actions.onSelectTab(3)
                        },
                        icon = { Icon(Icons.Rounded.Terminal, contentDescription = "日志") },
                        label = { Text("日志") }
                    )
                }
            }
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                Crossfade(
                    targetState = state.currentTab,
                    animationSpec = tween(durationMillis = 180),
                    label = "tabCrossfade"
                ) { tab ->
                    when (tab) {
                        0 -> SmsInboxScreen(
                            conversations = state.conversations,
                            isOnline = state.connState == VoWiFiForegroundService.ConnState.ONLINE,
                            onOpenChat = actions::onOpenChat,
                            onDeleteConversation = actions::onDeleteConversation
                        )
                        1 -> DialerScreen(
                            isOnline = state.connState == VoWiFiForegroundService.ConnState.ONLINE,
                            hasMicPermission = state.hasMicPermission,
                            callLogs = state.callLogs,
                            onRequestMicPermission = actions::onRequestMicPermission,
                            onPlaceCall = actions::onPlaceCall,
                            onDeleteCallLog = actions::onDeleteCallLog,
                            onClearCallLogs = actions::onClearCallLogs
                        )
                        2 -> ConfigScreen(
                            state = state,
                            onUpdateConfig = actions::onUpdateConfig,
                            onSelectSimSlot = actions::onSelectSimSlot,
                            onReadCard = actions::onReadCard,
                            onTestEpdg = actions::onTestEpdg,
                            onRunSimProbe = actions::onRunSimProbe,
                            onTestEnvelope = actions::onTestEnvelope,
                            onRequestNotifPermission = actions::onRequestNotifPermission,
                            onOpenExportBackup = actions::onOpenExportBackup,
                            onDismissExportBackup = actions::onDismissExportBackup,
                            onConfirmExportBackup = actions::onConfirmExportBackup,
                            onStartImportBackup = actions::onStartImportBackup,
                            onDismissImportBackup = actions::onDismissImportBackup,
                            onDecryptImportBackup = actions::onDecryptImportBackup,
                            onConfirmImportBackup = actions::onConfirmImportBackup
                        )
                        3 -> LogScreen(
                            lines = state.logLines,
                            onClear = actions::onClearLogs,
                            onCopyAll = { actions.onCopyText("调试日志", state.logLines.joinToString("\n")) }
                        )
                    }
                }
            }
        }

        // 短信聊天页独立全屏滑入层：不与主 Scaffold 叠加状态栏高度，返回时底层收件箱不跳动
        AnimatedVisibility(
            visible = inChatDetail,
            enter = slideInHorizontally(tween(240)) { it } + fadeIn(tween(180)),
            exit = slideOutHorizontally(tween(220)) { it } + fadeOut(tween(160))
        ) {
            lastChatPeer?.let { peer ->
                Column(modifier = Modifier.fillMaxSize()) {
                    if (showMiniCallBanner) {
                        MiniCallBanner(
                            call = state.activeCall,
                            addStatusBarPadding = true,
                            onExpand = { actions.onMinimizeCall(false) }
                        )
                    }
                    SmsChatScreen(
                        peer = peer,
                        messages = state.chatMessages,
                        isOnline = state.connState == VoWiFiForegroundService.ConnState.ONLINE,
                        consumeStatusBarInset = !showMiniCallBanner,
                        onBack = actions::onCloseChat,
                        onSendSms = { text -> actions.onSendSms(peer, text) },
                        onCallPeer = { actions.onPlaceCall(peer) },
                        onDeleteConversation = { actions.onDeleteConversation(peer) },
                        onCopyText = actions::onCopyText
                    )
                }
            }
        }

        // 微信式全屏语音通话浮层
        AnimatedVisibility(
            visible = showFullCallOverlay,
            enter = fadeIn() + slideInVertically { it / 6 },
            exit = fadeOut() + slideOutVertically { it / 6 }
        ) {
            state.activeCall?.let { call ->
                key(call.callId) {
                    CallOverlayScreen(
                        call = call,
                        isMuted = state.isMuted,
                        isSpeakerOn = state.isSpeakerOn,
                        onMinimize = { actions.onMinimizeCall(true) },
                        onAnswer = { actions.onAnswerCall(call.callId) },
                        onHangup = { actions.onHangupCall(call.callId) },
                        onToggleMute = actions::onToggleMute,
                        onToggleSpeaker = actions::onToggleSpeaker,
                        onSendDtmf = actions::onSendDtmf
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun OpenVoWiFiTopBar(
    connState: VoWiFiForegroundService.ConnState,
    statusText: String,
    simSlot: Int,
    simLabel: String,
    onToggleOnline: () -> Unit
) {
    val dotColor = when (connState) {
        VoWiFiForegroundService.ConnState.ONLINE -> Color(0xFF1F9D55)
        VoWiFiForegroundService.ConnState.CONNECTING -> Color(0xFFE5A00D)
        VoWiFiForegroundService.ConnState.OFFLINE -> MaterialTheme.colorScheme.outline
    }
    val simBadgeContainer = if (simSlot == VoWiFiConfig.SIM_SLOT_2) {
        MaterialTheme.colorScheme.secondaryContainer
    } else {
        MaterialTheme.colorScheme.primaryContainer
    }
    val simBadgeContent = if (simSlot == VoWiFiConfig.SIM_SLOT_2) {
        MaterialTheme.colorScheme.onSecondaryContainer
    } else {
        MaterialTheme.colorScheme.onPrimaryContainer
    }

    TopAppBar(
        colors = TopAppBarDefaults.topAppBarColors(
            containerColor = MaterialTheme.colorScheme.surface
        ),
        title = {
            Column {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.WifiCalling3,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = "OpenVoWiFi",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                }
                Spacer(Modifier.height(2.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(8.dp)
                            .clip(CircleShape)
                            .background(dotColor)
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = statusText,
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    Spacer(Modifier.width(6.dp))
                    Surface(
                        shape = RoundedCornerShape(6.dp),
                        color = simBadgeContainer
                    ) {
                        Text(
                            text = simLabel,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = simBadgeContent,
                            maxLines = 1,
                            softWrap = false,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp)
                        )
                    }
                }
            }
        },
        actions = {
            val isConnecting = connState == VoWiFiForegroundService.ConnState.CONNECTING
            val isOnline = connState == VoWiFiForegroundService.ConnState.ONLINE
            Button(
                onClick = onToggleOnline,
                enabled = true,
                shape = RoundedCornerShape(20.dp),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = when {
                        isOnline -> MaterialTheme.colorScheme.error
                        isConnecting -> MaterialTheme.colorScheme.secondary
                        else -> MaterialTheme.colorScheme.primary
                    },
                    contentColor = Color.White
                ),
                modifier = Modifier.padding(end = 10.dp)
            ) {
                if (isConnecting) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(14.dp),
                        strokeWidth = 2.dp,
                        color = Color.White
                    )
                    Spacer(Modifier.width(6.dp))
                    Text("取消", fontSize = 13.sp)
                } else {
                    Icon(
                        imageVector = Icons.Rounded.PowerSettingsNew,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(Modifier.width(4.dp))
                    Text(if (isOnline) "断开" else "上线", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    )
}

@Composable
private fun MiniCallBanner(
    call: ImsSipClient.ActiveCallInfo,
    addStatusBarPadding: Boolean,
    onExpand: () -> Unit
) {
    var elapsedSec by remember(call.callId, call.startedAtMs) { mutableLongStateOf(0L) }
    LaunchedEffect(call.callId, call.state, call.startedAtMs) {
        while (call.state == ImsSipClient.CallState.ACTIVE && call.startedAtMs > 0L) {
            elapsedSec = maxOf(0L, (System.currentTimeMillis() - call.startedAtMs) / 1000L)
            delay(1.seconds)
        }
    }
    val label = when (call.state) {
        ImsSipClient.CallState.ACTIVE -> {
            val dur = String.format(Locale.US, "%02d:%02d", elapsedSec / 60, elapsedSec % 60)
            "正在与 ${call.peerDisplay} 通话 ($dur) · 点击返回"
        }
        ImsSipClient.CallState.INCOMING_RINGING -> "语音来电 ${call.peerDisplay} · 点击查看"
        else -> "正在呼叫 ${call.peerDisplay} · 点击返回"
    }

    Surface(
        color = Color(0xFF198754),
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onExpand() }
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .then(if (addStatusBarPadding) Modifier.statusBarsPadding() else Modifier)
                .padding(horizontal = 16.dp, vertical = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center
        ) {
            Icon(
                imageVector = Icons.Rounded.Call,
                contentDescription = null,
                tint = Color.White,
                modifier = Modifier.size(16.dp)
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = label,
                color = Color.White,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}
