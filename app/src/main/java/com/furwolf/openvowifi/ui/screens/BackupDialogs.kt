package com.furwolf.openvowifi.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogProperties
import com.furwolf.openvowifi.data.backup.BackupImportMode
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

data class ImportPasswordPrompt(
    val displayName: String,
    val fileSizeBytes: Long,
    val errorMessage: String? = null
)

data class ImportPreviewPrompt(
    val displayName: String,
    val exportedAtMs: Long,
    val appVersion: String,
    val smsCount: Int?,
    val callLogCount: Int?,
    val configPreview: String?
)

data class BackupUiState(
    val busyMessage: String? = null,
    val showExportDialog: Boolean = false,
    val importPasswordPrompt: ImportPasswordPrompt? = null,
    val importPreviewPrompt: ImportPreviewPrompt? = null
)

private val backupTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.ROOT)

private fun formatBackupTime(timestampMs: Long): String {
    if (timestampMs <= 0L) return "未知时间"
    return Instant.ofEpochMilli(timestampMs)
        .atZone(ZoneId.systemDefault())
        .format(backupTimeFormatter)
}

private fun formatFileSize(bytes: Long): String = when {
    bytes < 1024L -> "$bytes B"
    bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    else -> String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
}

@Composable
fun ExportBackupDialog(
    onDismiss: () -> Unit,
    onConfirm: (password: CharArray, includeSms: Boolean, includeCallLogs: Boolean, includeConfig: Boolean) -> Unit
) {
    var includeSms by remember { mutableStateOf(true) }
    var includeCallLogs by remember { mutableStateOf(true) }
    var includeConfig by remember { mutableStateOf(true) }
    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var passwordVisible by remember { mutableStateOf(false) }

    val anySelected = includeSms || includeCallLogs || includeConfig
    val mismatch = confirmPassword.isNotEmpty() && password != confirmPassword
    val shortHint = password.isNotEmpty() && password.length < 8
    val canSubmit = anySelected && password.isNotEmpty() && password == confirmPassword

    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Rounded.Lock, contentDescription = null) },
        title = { Text("加密导出数据") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "选择要备份的内容：",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                BackupCategoryCheckboxRow(
                    label = "短信记录",
                    checked = includeSms,
                    enabled = true,
                    onCheckedChange = { includeSms = it }
                )
                BackupCategoryCheckboxRow(
                    label = "通话记录",
                    checked = includeCallLogs,
                    enabled = true,
                    onCheckedChange = { includeCallLogs = it }
                )
                BackupCategoryCheckboxRow(
                    label = "VoWiFi 配置（SIM 卡槽、ePDG、APN、NAI、SMSC）",
                    checked = includeConfig,
                    enabled = true,
                    onCheckedChange = { includeConfig = it }
                )

                if (!anySelected) {
                    Text(
                        text = "请至少勾选一项要导出的数据",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }

                HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))

                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("加密密码") },
                    singleLine = true,
                    visualTransformation = if (passwordVisible) VisualTransformation.None else PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false
                    ),
                    trailingIcon = {
                        IconButton(onClick = { passwordVisible = !passwordVisible }) {
                            Icon(
                                imageVector = if (passwordVisible) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                contentDescription = if (passwordVisible) "隐藏密码" else "显示密码"
                            )
                        }
                    },
                    supportingText = if (shortHint) {
                        {
                            Text(
                                text = "密码较短，建议使用 8 位以上包含字母与数字的密码",
                                color = MaterialTheme.colorScheme.tertiary
                            )
                        }
                    } else null,
                    modifier = Modifier.fillMaxWidth()
                )

                OutlinedTextField(
                    value = confirmPassword,
                    onValueChange = { confirmPassword = it },
                    label = { Text("确认加密密码") },
                    singleLine = true,
                    isError = mismatch,
                    visualTransformation = if (passwordVisible) VisualTransformation.None else PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false
                    ),
                    supportingText = if (mismatch) {
                        { Text("两次输入的密码不一致") }
                    } else null,
                    modifier = Modifier.fillMaxWidth()
                )

                Text(
                    text = "请妥善保管密码，遗忘密码将无法恢复加密备份。",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        },
        confirmButton = {
            Button(
                enabled = canSubmit,
                onClick = {
                    val chars = password.toCharArray()
                    password = ""
                    confirmPassword = ""
                    onConfirm(chars, includeSms, includeCallLogs, includeConfig)
                }
            ) {
                Text("选择保存位置")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("取消")
            }
        }
    )
}

@Composable
fun ImportPasswordDialog(
    prompt: ImportPasswordPrompt,
    onDismiss: () -> Unit,
    onDecrypt: (password: CharArray) -> Unit
) {
    var password by remember(prompt.displayName) { mutableStateOf("") }
    var passwordVisible by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Rounded.LockOpen, contentDescription = null) },
        title = { Text("输入解密密码") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(10.dp)) {
                        Text(
                            text = prompt.displayName,
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = "大小：${formatFileSize(prompt.fileSizeBytes)}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("备份密码") },
                    singleLine = true,
                    isError = !prompt.errorMessage.isNullOrBlank(),
                    visualTransformation = if (passwordVisible) VisualTransformation.None else PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false
                    ),
                    trailingIcon = {
                        IconButton(onClick = { passwordVisible = !passwordVisible }) {
                            Icon(
                                imageVector = if (passwordVisible) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                contentDescription = if (passwordVisible) "隐藏密码" else "显示密码"
                            )
                        }
                    },
                    supportingText = prompt.errorMessage?.let { err ->
                        { Text(err) }
                    },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            Button(
                enabled = password.isNotEmpty(),
                onClick = {
                    val chars = password.toCharArray()
                    onDecrypt(chars)
                }
            ) {
                Text("解密")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("取消")
            }
        }
    )
}

@Composable
fun ImportPreviewDialog(
    preview: ImportPreviewPrompt,
    isServiceOnline: Boolean,
    onDismiss: () -> Unit,
    onConfirmImport: (
        includeSms: Boolean,
        includeCallLogs: Boolean,
        includeConfig: Boolean,
        mode: BackupImportMode
    ) -> Unit
) {
    var includeSms by remember(preview) { mutableStateOf(preview.smsCount != null) }
    var includeCallLogs by remember(preview) { mutableStateOf(preview.callLogCount != null) }
    var includeConfig by remember(preview) { mutableStateOf(preview.configPreview != null) }
    var importMode by remember(preview) { mutableStateOf(BackupImportMode.MERGE) }

    val hasAnySelected = (includeSms && preview.smsCount != null) ||
        (includeCallLogs && preview.callLogCount != null) ||
        (includeConfig && preview.configPreview != null)
    val needsRecordMode = (includeSms && preview.smsCount != null) ||
        (includeCallLogs && preview.callLogCount != null)

    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Rounded.LockOpen, contentDescription = null) },
        title = { Text("确认导入内容") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(10.dp)) {
                        Text(
                            text = preview.displayName,
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold
                        )
                        Spacer(Modifier.height(2.dp))
                        val verText = preview.appVersion.ifBlank { "未知" }
                        Text(
                            text = "备份时间：${formatBackupTime(preview.exportedAtMs)}\n来源版本：v$verText",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            lineHeight = 17.sp
                        )
                    }
                }

                BackupCategoryCheckboxRow(
                    label = preview.smsCount?.let { "短信记录（共 $it 条）" } ?: "短信记录（此备份未包含）",
                    checked = includeSms && preview.smsCount != null,
                    enabled = preview.smsCount != null,
                    onCheckedChange = { includeSms = it }
                )
                BackupCategoryCheckboxRow(
                    label = preview.callLogCount?.let { "通话记录（共 $it 条）" } ?: "通话记录（此备份未包含）",
                    checked = includeCallLogs && preview.callLogCount != null,
                    enabled = preview.callLogCount != null,
                    onCheckedChange = { includeCallLogs = it }
                )
                BackupCategoryCheckboxRow(
                    label = preview.configPreview?.let { "VoWiFi 配置（$it）" } ?: "VoWiFi 配置（此备份未包含）",
                    checked = includeConfig && preview.configPreview != null,
                    enabled = preview.configPreview != null,
                    onCheckedChange = { includeConfig = it }
                )

                if (needsRecordMode) {
                    HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                    Text(
                        text = "短信与通话记录冲突处理：",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    val modeOptions = listOf(
                        BackupImportMode.MERGE to "合并（自动去重）",
                        BackupImportMode.OVERWRITE to "覆盖（清空恢复）"
                    )
                    SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                        modeOptions.forEachIndexed { idx, (mode, label) ->
                            SegmentedButton(
                                selected = importMode == mode,
                                onClick = { importMode = mode },
                                shape = SegmentedButtonDefaults.itemShape(idx, modeOptions.size),
                                label = { Text(label, fontSize = 12.sp) }
                            )
                        }
                    }

                    if (importMode == BackupImportMode.OVERWRITE) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.7f),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.padding(10.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.WarningAmber,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onErrorContainer,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = "覆盖模式会先清空本地已有的对应短信或通话记录，再写入备份内容。",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onErrorContainer
                                )
                            }
                        }
                    }
                }

                if (isServiceOnline && includeConfig && preview.configPreview != null) {
                    Text(
                        text = "提示：当前 VoWiFi 服务在线，导入的配置将在下次重新上线时生效。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.tertiary
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = hasAnySelected,
                onClick = {
                    onConfirmImport(
                        includeSms && preview.smsCount != null,
                        includeCallLogs && preview.callLogCount != null,
                        includeConfig && preview.configPreview != null,
                        importMode
                    )
                }
            ) {
                Text("开始导入")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("取消")
            }
        }
    )
}

@Composable
fun BackupBusyDialog(message: String) {
    AlertDialog(
        onDismissRequest = {},
        properties = DialogProperties(
            dismissOnBackPress = false,
            dismissOnClickOutside = false
        ),
        text = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 8.dp)
            ) {
                CircularProgressIndicator(modifier = Modifier.size(28.dp), strokeWidth = 3.dp)
                Spacer(Modifier.width(16.dp))
                Text(
                    text = message,
                    style = MaterialTheme.typography.bodyMedium
                )
            }
        },
        confirmButton = {}
    )
}

@Composable
private fun BackupCategoryCheckboxRow(
    label: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .clickable(enabled = enabled) { onCheckedChange(!checked) }
            .padding(vertical = 2.dp)
    ) {
        Checkbox(
            checked = checked,
            enabled = enabled,
            onCheckedChange = if (enabled) onCheckedChange else null
        )
        Spacer(Modifier.width(4.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = if (enabled) {
                MaterialTheme.colorScheme.onSurface
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f)
            }
        )
    }
}
