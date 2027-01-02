package com.furwolf.openvowifi.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.animation.Crossfade
import androidx.compose.animation.core.tween
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.furwolf.openvowifi.data.backup.BackupCrypto
import com.furwolf.openvowifi.data.backup.BackupException
import com.furwolf.openvowifi.data.local.DatabaseMigrationState
import com.furwolf.openvowifi.ims.ImsSipClient
import com.furwolf.openvowifi.service.VoWiFiForegroundService
import com.furwolf.openvowifi.ui.screens.DatabaseUpgradeScreen
import com.furwolf.openvowifi.ui.screens.OpenVoWiFiApp
import com.furwolf.openvowifi.ui.theme.OpenVoWiFiTheme
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.launch
import java.io.ByteArrayOutputStream

@AndroidEntryPoint
class MainActivity : ComponentActivity() {

    private val viewModel: MainViewModel by viewModels()
    private var notificationAnswerId: String? = null

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        refreshPermissions()
        viewModel.onNotifPermissionResult(granted)
    }

    private val micPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        refreshPermissions()
        viewModel.onMicPermissionResult(granted && hasMicPermission())
    }

    private val exportBackupLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri == null) {
            viewModel.onExportDocumentCancelled()
            return@registerForActivityResult
        }
        viewModel.onExportDocumentSelected(
            appVersion = currentAppVersionName(),
            writeBytes = { bytes ->
                val outStream = contentResolver.openOutputStream(uri, "wt")
                    ?: throw BackupException(BackupException.ErrorCode.IO_ERROR, "无法写入目标文件")
                outStream.use { os ->
                    os.write(bytes)
                    os.flush()
                }
            }
        )
    }

    private val importBackupLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        viewModel.onImportDocumentSelected {
            val displayName = resolveDisplayName(uri)
            val rawBytes = readUriBytesBounded(uri, BackupCrypto.MAX_BACKUP_FILE_BYTES)
            displayName to rawBytes
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        refreshPermissions()

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                viewModel.effects.collect { effect ->
                    handleUiEffect(effect)
                }
            }
        }

        setContent {
            OpenVoWiFiTheme {
                val migrationState by viewModel.migrationState.collectAsStateWithLifecycle()
                val uiState by viewModel.uiState.collectAsStateWithLifecycle()

                val screenStage = when (migrationState) {
                    DatabaseMigrationState.Checking -> 0
                    DatabaseMigrationState.Ready -> 2
                    else -> 1
                }
                var lastUpgradeState by remember { mutableStateOf(migrationState) }
                if (screenStage == 1) {
                    lastUpgradeState = migrationState
                }

                Crossfade(
                    targetState = screenStage,
                    animationSpec = tween(durationMillis = 220),
                    label = "migrationGateTransition"
                ) { stage ->
                    when (stage) {
                        0 -> {
                            Surface(
                                color = MaterialTheme.colorScheme.background,
                                modifier = Modifier.fillMaxSize()
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    CircularProgressIndicator()
                                }
                            }
                        }

                        1 -> {
                            DatabaseUpgradeScreen(
                                state = lastUpgradeState,
                                onStartUpgrade = viewModel::onStartDatabaseMigration,
                                onFinishUpgrade = viewModel::onCompleteDatabaseMigration
                            )
                        }

                        else -> {
                            val hasVisibleCall = uiState.activeCall != null &&
                                uiState.activeCall?.state != ImsSipClient.CallState.IDLE &&
                                !uiState.callMinimized

                            BackHandler(
                                enabled = hasVisibleCall || (uiState.currentTab == 0 && uiState.activeChatPeer != null)
                            ) {
                                if (hasVisibleCall) {
                                    viewModel.onMinimizeCall(true)
                                } else {
                                    viewModel.onCloseChat()
                                }
                            }

                            OpenVoWiFiApp(state = uiState, actions = viewModel)
                        }
                    }
                }
            }
        }

        val fromCall = intent.getBooleanExtra(VoWiFiForegroundService.EXTRA_OPEN_CALL, false) ||
            intent.getBooleanExtra(VoWiFiForegroundService.EXTRA_ANSWER_CALL, false)
        if (!fromCall || savedInstanceState == null) handleIncomingIntent(intent)

        if (savedInstanceState == null && !fromCall && viewModel.uiState.value.activeCall == null &&
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        this.intent = intent
        handleIncomingIntent(intent)
    }

    override fun onStart() {
        super.onStart()
        refreshPermissions()
    }

    override fun onPostResume() {
        super.onPostResume()
        refreshPermissions()
        val callId = notificationAnswerId ?: return
        notificationAnswerId = null
        viewModel.answerCallWithPermissionCheck(callId)
    }

    private fun handleUiEffect(effect: MainUiEffect) {
        when (effect) {
            is MainUiEffect.ShowToast -> {
                Toast.makeText(
                    this,
                    effect.message,
                    if (effect.longDuration) Toast.LENGTH_LONG else Toast.LENGTH_SHORT
                ).show()
            }
            is MainUiEffect.CopyToClipboard -> {
                val cm = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText(effect.label, effect.text))
                Toast.makeText(this, "已复制${effect.label}", Toast.LENGTH_SHORT).show()
            }
            MainUiEffect.RequestNotifPermission -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            }
            MainUiEffect.RequestMicPermission -> {
                micPermLauncher.launch(Manifest.permission.RECORD_AUDIO)
            }
            is MainUiEffect.LaunchExportDocument -> {
                exportBackupLauncher.launch(effect.suggestedFileName)
            }
            MainUiEffect.LaunchImportDocument -> {
                importBackupLauncher.launch(arrayOf("*/*"))
            }
        }
    }

    private fun handleIncomingIntent(intent: Intent) {
        val answer = intent.getBooleanExtra(VoWiFiForegroundService.EXTRA_ANSWER_CALL, false)
        val token = intent.getStringExtra(VoWiFiForegroundService.EXTRA_ANSWER_TOKEN)
        intent.removeExtra(VoWiFiForegroundService.EXTRA_ANSWER_TOKEN)
        if (answer || intent.getBooleanExtra(VoWiFiForegroundService.EXTRA_OPEN_CALL, false)) {
            val callId = intent.getStringExtra(VoWiFiForegroundService.EXTRA_CALL_ID)
            intent.removeExtra(VoWiFiForegroundService.EXTRA_OPEN_CALL)
            intent.removeExtra(VoWiFiForegroundService.EXTRA_ANSWER_CALL)
            intent.removeExtra(VoWiFiForegroundService.EXTRA_CALL_ID)
            if (callId.isNullOrBlank()) return
            viewModel.expandCallOverlay(callId)
            if (answer && viewModel.consumeIncomingAnswerToken(callId, token)) {
                if (hasWindowFocus()) viewModel.answerCallWithPermissionCheck(callId)
                else notificationAnswerId = callId
            }
            return
        }
        val openPeer = intent.getStringExtra(VoWiFiForegroundService.EXTRA_OPEN_PEER)
        if (!openPeer.isNullOrBlank()) {
            intent.removeExtra(VoWiFiForegroundService.EXTRA_OPEN_PEER)
            viewModel.onOpenChat(openPeer)
        }
    }

    private fun hasNotifPermission(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    private fun hasMicPermission(): Boolean =
        checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED

    private fun refreshPermissions() {
        viewModel.updatePermissions(
            hasNotifPermission = hasNotifPermission(),
            hasMicPermission = hasMicPermission()
        )
    }

    private fun currentAppVersionName(): String = try {
        packageManager.getPackageInfo(packageName, 0).versionName ?: ""
    } catch (_: Throwable) {
        ""
    }

    private fun resolveDisplayName(uri: Uri): String {
        try {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) {
                        val name = c.getString(idx)
                        if (!name.isNullOrBlank()) return name
                    }
                }
            }
        } catch (_: Throwable) {
        }
        return uri.lastPathSegment?.substringAfterLast('/')?.ifBlank { null } ?: "backup.ovwbak"
    }

    private fun readUriBytesBounded(uri: Uri, maxBytes: Int): ByteArray {
        val input = contentResolver.openInputStream(uri)
            ?: throw BackupException(BackupException.ErrorCode.IO_ERROR, "无法打开所选备份文件")
        return input.use { stream ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            var total = 0
            while (true) {
                val n = stream.read(buf)
                if (n < 0) break
                total += n
                if (total > maxBytes) {
                    throw BackupException(
                        BackupException.ErrorCode.PAYLOAD_TOO_LARGE,
                        "备份文件体积超过 50 MB 限制"
                    )
                }
                out.write(buf, 0, n)
            }
            out.toByteArray()
        }
    }
}
