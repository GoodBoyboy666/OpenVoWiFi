package com.furwolf.openvowifi.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.VolumeUp
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.CallEnd
import androidx.compose.material.icons.rounded.Dialpad
import androidx.compose.material.icons.rounded.GraphicEq
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material.icons.rounded.Mic
import androidx.compose.material.icons.rounded.MicOff
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.furwolf.openvowifi.ims.ImsSipClient
import kotlinx.coroutines.delay
import java.util.Locale
import kotlin.time.Duration.Companion.seconds

@Composable
fun CallOverlayScreen(
    call: ImsSipClient.ActiveCallInfo,
    isMuted: Boolean,
    isSpeakerOn: Boolean,
    onMinimize: () -> Unit,
    onAnswer: () -> Unit,
    onHangup: () -> Unit,
    onToggleMute: () -> Unit,
    onToggleSpeaker: () -> Unit,
    onSendDtmf: (Char) -> Unit
) {
    var showDtmf by remember(call.callId) { mutableStateOf(false) }
    var dtmfEcho by remember(call.callId) { mutableStateOf("") }
    var elapsedSec by remember(call.callId, call.startedAtMs) { mutableLongStateOf(0L) }

    LaunchedEffect(call.state, call.startedAtMs) {
        while (call.state == ImsSipClient.CallState.ACTIVE && call.startedAtMs > 0L) {
            elapsedSec = maxOf(0L, (System.currentTimeMillis() - call.startedAtMs) / 1000L)
            delay(1.seconds)
        }
    }

    val isRinging = call.state == ImsSipClient.CallState.INCOMING_RINGING ||
        call.state == ImsSipClient.CallState.OUTGOING_DIALING ||
        call.state == ImsSipClient.CallState.OUTGOING_RINGING

    val infiniteTransition = rememberInfiniteTransition(label = "callPulse")
    val pulseScale by infiniteTransition.animateFloat(
        initialValue = 1.0f,
        targetValue = if (isRinging) 1.28f else 1.08f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = if (isRinging) 1000 else 1800),
            repeatMode = RepeatMode.Reverse
        ),
        label = "pulseScale"
    )

    val statusLabel = when (call.state) {
        ImsSipClient.CallState.INCOMING_RINGING -> "VoWiFi 语音来电..."
        ImsSipClient.CallState.OUTGOING_DIALING -> "正在呼叫..."
        ImsSipClient.CallState.OUTGOING_RINGING -> "等待对方接听..."
        ImsSipClient.CallState.ACTIVE -> String.format(Locale.US, "%02d:%02d", elapsedSec / 60, elapsedSec % 60)
        else -> ""
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    colors = listOf(Color(0xFF0D1524), Color(0xFF17233B), Color(0xFF0A101B))
                )
            )
            .statusBarsPadding()
            .navigationBarsPadding()
            .padding(horizontal = 24.dp, vertical = 16.dp)
    ) {
        Column(
            modifier = Modifier.fillMaxSize(),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            // 顶部收起按钮
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.Start
            ) {
                Surface(
                    shape = RoundedCornerShape(20.dp),
                    color = Color.White.copy(alpha = 0.12f),
                    modifier = Modifier
                        .clip(RoundedCornerShape(20.dp))
                        .clickable { onMinimize() }
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.KeyboardArrowDown,
                            contentDescription = "收起",
                            tint = Color.White,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(4.dp))
                        Text("收起", color = Color.White, fontSize = 13.sp)
                    }
                }
            }

            Spacer(Modifier.height(if (showDtmf) 14.dp else 44.dp))

            // 脉冲头像光环
            if (!showDtmf) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier.size(124.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(96.dp)
                            .scale(pulseScale)
                            .clip(CircleShape)
                            .background(Color(0xFF3B82F6).copy(alpha = 0.18f))
                    )
                    Surface(
                        shape = CircleShape,
                        color = Color(0xFF23324D),
                        modifier = Modifier.size(88.dp)
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.Rounded.Person,
                                contentDescription = null,
                                tint = Color(0xFFD6E4FF),
                                modifier = Modifier.size(44.dp)
                            )
                        }
                    }
                }
                Spacer(Modifier.height(20.dp))
            }

            // 号码 + 状态 + 高清语音编码徽章
            Text(
                text = call.peerDisplay,
                color = Color.White,
                fontSize = 28.sp,
                fontWeight = FontWeight.Bold,
                textAlign = TextAlign.Center
            )
            Spacer(Modifier.height(8.dp))
            Text(
                text = statusLabel,
                color = Color(0xFFB3C0D4),
                fontSize = 16.sp,
                fontFamily = if (call.state == ImsSipClient.CallState.ACTIVE) FontFamily.Monospace else FontFamily.Default
            )
            if (call.codecName.isNotBlank()) {
                Spacer(Modifier.height(10.dp))
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = Color(0xFF1F9D55).copy(alpha = 0.22f)
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.GraphicEq,
                            contentDescription = null,
                            tint = Color(0xFF6DD5A0),
                            modifier = Modifier.size(14.dp)
                        )
                        Spacer(Modifier.width(5.dp))
                        Text(
                            text = call.codecName,
                            color = Color(0xFF9AF0C2),
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.Medium
                        )
                    }
                }
            }

            // 可展开 DTMF 键盘
            AnimatedVisibility(visible = showDtmf) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 18.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    if (dtmfEcho.isNotEmpty()) {
                        Text(
                            text = dtmfEcho,
                            color = Color(0xFF7EE787),
                            fontSize = 20.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(bottom = 10.dp)
                        )
                    }
                    val dtmfRows = listOf(
                        listOf('1', '2', '3'),
                        listOf('4', '5', '6'),
                        listOf('7', '8', '9'),
                        listOf('*', '0', '#')
                    )
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        for (dr in dtmfRows) {
                            Row(horizontalArrangement = Arrangement.spacedBy(18.dp)) {
                                for (ch in dr) {
                                    Surface(
                                        shape = CircleShape,
                                        color = Color.White.copy(alpha = 0.12f),
                                        modifier = Modifier
                                            .size(58.dp)
                                            .clip(CircleShape)
                                            .clickable {
                                                onSendDtmf(ch)
                                                dtmfEcho += ch
                                            }
                                    ) {
                                        Box(contentAlignment = Alignment.Center) {
                                            Text(
                                                text = ch.toString(),
                                                color = Color.White,
                                                fontSize = 22.sp,
                                                fontWeight = FontWeight.Medium
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.weight(1f))

            // 通话功能键（静音 / 键盘 / 免提）
            if (call.state != ImsSipClient.CallState.INCOMING_RINGING) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(bottom = 30.dp),
                    horizontalArrangement = Arrangement.SpaceEvenly
                ) {
                    CallCircleToggle(
                        icon = if (isMuted) Icons.Rounded.MicOff else Icons.Rounded.Mic,
                        label = if (isMuted) "已静音" else "静音",
                        active = isMuted,
                        onClick = onToggleMute
                    )
                    CallCircleToggle(
                        icon = Icons.Rounded.Dialpad,
                        label = "拨号键盘",
                        active = showDtmf,
                        onClick = { showDtmf = !showDtmf }
                    )
                    CallCircleToggle(
                        icon = Icons.AutoMirrored.Rounded.VolumeUp,
                        label = if (isSpeakerOn) "免提开" else "免提",
                        active = isSpeakerOn,
                        onClick = onToggleSpeaker
                    )
                }
            }

            // 底部接听 / 挂断大圆形按钮
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = 18.dp),
                horizontalArrangement = Arrangement.SpaceEvenly,
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (call.state == ImsSipClient.CallState.INCOMING_RINGING) {
                    CallActionBigButton(
                        icon = Icons.Rounded.CallEnd,
                        label = "拒接",
                        bg = Color(0xFFE53935),
                        onClick = onHangup
                    )
                    CallActionBigButton(
                        icon = Icons.Rounded.Call,
                        label = "接听",
                        bg = Color(0xFF1F9D55),
                        onClick = onAnswer
                    )
                } else {
                    CallActionBigButton(
                        icon = Icons.Rounded.CallEnd,
                        label = if (call.state == ImsSipClient.CallState.OUTGOING_DIALING) "取消" else "挂断",
                        bg = Color(0xFFE53935),
                        onClick = onHangup
                    )
                }
            }
        }
    }
}

@Composable
private fun CallCircleToggle(
    icon: ImageVector,
    label: String,
    active: Boolean,
    onClick: () -> Unit
) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Surface(
            shape = CircleShape,
            color = if (active) Color.White else Color.White.copy(alpha = 0.14f),
            modifier = Modifier
                .size(60.dp)
                .clip(CircleShape)
                .clickable { onClick() }
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    imageVector = icon,
                    contentDescription = label,
                    tint = if (active) Color(0xFF0F172A) else Color.White,
                    modifier = Modifier.size(26.dp)
                )
            }
        }
        Spacer(Modifier.height(8.dp))
        Text(
            text = label,
            color = Color(0xFFD0D9E8),
            fontSize = 12.sp
        )
    }
}

@Composable
private fun CallActionBigButton(
    icon: ImageVector,
    label: String,
    bg: Color,
    onClick: () -> Unit
) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Surface(
            shape = CircleShape,
            color = bg,
            shadowElevation = 6.dp,
            modifier = Modifier
                .size(68.dp)
                .clip(CircleShape)
                .clickable { onClick() }
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    imageVector = icon,
                    contentDescription = label,
                    tint = Color.White,
                    modifier = Modifier.size(32.dp)
                )
            }
        }
        Spacer(Modifier.height(8.dp))
        Text(
            text = label,
            color = Color.White,
            fontSize = 13.sp,
            fontWeight = FontWeight.Medium
        )
    }
}
