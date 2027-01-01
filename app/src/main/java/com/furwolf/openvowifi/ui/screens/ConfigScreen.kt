package com.furwolf.openvowifi.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Backup
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.FileDownload
import androidx.compose.material.icons.rounded.FileUpload
import androidx.compose.material.icons.rounded.NetworkCheck
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material.icons.rounded.SimCard
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.furwolf.openvowifi.data.VoWiFiConfig
import com.furwolf.openvowifi.data.backup.BackupImportMode
import com.furwolf.openvowifi.service.VoWiFiForegroundService

@Composable
fun ConfigScreen(
    state: OpenVoWiFiUiState,
    onUpdateConfig: (VoWiFiConfig, Boolean) -> Unit,
    onSelectSimSlot: (Int) -> Unit,
    onReadCard: () -> Unit,
    onTestEpdg: () -> Unit,
    onRunSimProbe: () -> Unit,
    onTestEnvelope: (String) -> Unit,
    onRequestNotifPermission: () -> Unit,
    onOpenExportBackup: () -> Unit,
    onDismissExportBackup: () -> Unit,
    onConfirmExportBackup: (CharArray, Boolean, Boolean, Boolean) -> Unit,
    onStartImportBackup: () -> Unit,
    onDismissImportBackup: () -> Unit,
    onDecryptImportBackup: (CharArray) -> Unit,
    onConfirmImportBackup: (Boolean, Boolean, Boolean, BackupImportMode) -> Unit
) {
    var epdg by remember { mutableStateOf(state.config.epdgOverride) }
    var apn by remember { mutableStateOf(state.config.apn) }
    var nai by remember { mutableStateOf(state.config.naiOverride) }
    var smsc by remember { mutableStateOf(state.config.smscOverride) }
    var envelopePlmn by remember { mutableStateOf("23487") }

    LaunchedEffect(state.config) {
        if (epdg != state.config.epdgOverride) epdg = state.config.epdgOverride
        if (apn != state.config.apn) apn = state.config.apn
        if (nai != state.config.naiOverride) nai = state.config.naiOverride
        if (smsc != state.config.smscOverride) smsc = state.config.smscOverride
    }
    val selectedSimSlot = state.config.normalizedSimSlot
    val canSwitchSim = state.connState == VoWiFiForegroundService.ConnState.OFFLINE

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Android 13+ 通知权限提醒卡片
        if (!state.hasNotifPermission) {
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.tertiaryContainer)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = Icons.Rounded.NotificationsActive,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onTertiaryContainer
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = "未开启通知权限，后台新短信与语音来电将无法弹窗提醒",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onTertiaryContainer,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(8.dp))
                    FilledTonalButton(onClick = onRequestNotifPermission) {
                        Text("开启", fontSize = 12.sp)
                    }
                }
            }
        }

        // 卡片 1：SIM 卡槽切换与 Profile 信息
        SettingsSectionCard(icon = Icons.Rounded.SimCard, title = "SIM 卡槽与 Profile 信息") {
            val simOptions = listOf(
                VoWiFiConfig.SIM_SLOT_1 to "SIM1（卡槽 1）",
                VoWiFiConfig.SIM_SLOT_2 to "SIM2（卡槽 2）"
            )
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                simOptions.forEachIndexed { index, option ->
                    val slot = option.first
                    val label = option.second
                    SegmentedButton(
                        selected = selectedSimSlot == slot,
                        onClick = { onSelectSimSlot(slot) },
                        enabled = canSwitchSim,
                        shape = SegmentedButtonDefaults.itemShape(
                            index = index,
                            count = simOptions.size
                        ),
                        label = { Text(label, fontSize = 13.sp, fontWeight = FontWeight.Medium) }
                    )
                }
            }
            if (!canSwitchSim) {
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "当前服务在线或连接中，请先点击右上角「断开」再切换 SIM 卡",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Spacer(Modifier.height(10.dp))
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = state.cardInfoText,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                    lineHeight = 18.sp,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.padding(12.dp)
                )
            }
            Spacer(Modifier.height(10.dp))
            FilledTonalButton(
                onClick = onReadCard,
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Rounded.SimCard, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("读取 SIM$selectedSimSlot 信息")
            }
        }

        // 卡片 2：ePDG 与短信参数
        SettingsSectionCard(icon = Icons.Rounded.Tune, title = "ePDG 与短信参数（留空自动推导）") {
            OutlinedTextField(
                value = epdg,
                onValueChange = {
                    epdg = it
                    onUpdateConfig(state.config.copy(epdgOverride = it, apn = apn, naiOverride = nai, smscOverride = smsc), false)
                },
                label = { Text("ePDG 域名 / IP") },
                placeholder = { Text(state.defaultEpdgHint.ifEmpty { "留空按当前卡 MCC/MNC 自动推导" }) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                value = apn,
                onValueChange = {
                    apn = it
                    onUpdateConfig(state.config.copy(epdgOverride = epdg, apn = it, naiOverride = nai, smscOverride = smsc), false)
                },
                label = { Text("APN (IDr)") },
                placeholder = { Text("默认 ims") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                value = nai,
                onValueChange = {
                    nai = it
                    onUpdateConfig(state.config.copy(epdgOverride = epdg, apn = apn, naiOverride = it, smscOverride = smsc), false)
                },
                label = { Text("NAI 覆盖（可选）") },
                placeholder = { Text("留空按 3GPP 标准自动生成") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                value = smsc,
                onValueChange = {
                    smsc = it
                    onUpdateConfig(state.config.copy(epdgOverride = epdg, apn = apn, naiOverride = nai, smscOverride = it), false)
                },
                label = { Text("SMSC 短信中心号码") },
                placeholder = {
                    val hint = state.learnedSmsc?.let { "已自动获取: $it" } ?: "留空使用卡内 EF_SMSP 或收信自动学习"
                    Text(hint)
                },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = { onUpdateConfig(state.config.copy(epdgOverride = epdg, apn = apn, naiOverride = nai, smscOverride = smsc), true) },
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Rounded.Save, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("保存配置")
            }
        }

        // 卡片 3：加密备份与恢复
        SettingsSectionCard(icon = Icons.Rounded.Backup, title = "加密备份与恢复") {
            Text(
                text = "支持按需备份短信、通话记录与 VoWiFi 配置。使用您设置的密码加密导出。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                lineHeight = 18.sp
            )
            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                FilledTonalButton(
                    onClick = onOpenExportBackup,
                    enabled = state.backup.busyMessage == null,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.FileUpload, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("加密导出", fontSize = 13.sp)
                }
                OutlinedButton(
                    onClick = onStartImportBackup,
                    enabled = state.backup.busyMessage == null,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.FileDownload, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("解密导入", fontSize = 13.sp)
                }
            }
        }

        // 卡片 4：网络与 SIM 诊断
        SettingsSectionCard(icon = Icons.Rounded.BugReport, title = "诊断工具与后台保活说明") {
            Text(
                text = "• 采用纯用户态 ESP 隧道，不占用手机 VPN，不接管系统电话。\n• 长时间锁屏待机建议在系统耗电管理中允许本应用后台运行。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                lineHeight = 18.sp
            )
            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedButton(
                    onClick = onTestEpdg,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.NetworkCheck, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(5.dp))
                    Text("测试 ePDG", fontSize = 12.5.sp)
                }
                OutlinedButton(
                    onClick = onRunSimProbe,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.BugReport, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(5.dp))
                    Text("SIM 诊断", fontSize = 12.5.sp)
                }
            }
            Spacer(Modifier.height(14.dp))
            Text(
                text = "多 IMSI 归属地触发：飞行模式下向卡片模拟上报归属地 PLMN（STK ENVELOPE），用于将多 IMSI 卡从漫游槽位切换回本土主 IMSI。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                lineHeight = 17.sp
            )
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = envelopePlmn,
                    onValueChange = { envelopePlmn = it.filter { ch -> ch.isDigit() }.take(6) },
                    label = { Text("归属地 PLMN") },
                    placeholder = { Text("如 23487 / 23415") },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                OutlinedButton(
                    onClick = { onTestEnvelope(envelopePlmn) }
                ) {
                    Text("发送 ENVELOPE", fontSize = 12.sp)
                }
            }
        }

        Spacer(Modifier.height(8.dp))
    }

    if (state.backup.showExportDialog) {
        ExportBackupDialog(
            onDismiss = onDismissExportBackup,
            onConfirm = onConfirmExportBackup
        )
    }

    state.backup.importPasswordPrompt?.let { prompt ->
        ImportPasswordDialog(
            prompt = prompt,
            onDismiss = onDismissImportBackup,
            onDecrypt = onDecryptImportBackup
        )
    }

    state.backup.importPreviewPrompt?.let { preview ->
        ImportPreviewDialog(
            preview = preview,
            isServiceOnline = state.connState != VoWiFiForegroundService.ConnState.OFFLINE,
            onDismiss = onDismissImportBackup,
            onConfirmImport = onConfirmImportBackup
        )
    }

    state.backup.busyMessage?.let { message ->
        BackupBusyDialog(message = message)
    }
}

@Composable
private fun SettingsSectionCard(
    icon: ImageVector,
    title: String,
    content: @Composable () -> Unit
) {
    Card(
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 0.5.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp)
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
            }
            Spacer(Modifier.height(12.dp))
            content()
        }
    }
}
