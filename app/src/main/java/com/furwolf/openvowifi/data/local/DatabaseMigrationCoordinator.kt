package com.furwolf.openvowifi.data.local

import android.content.SharedPreferences
import androidx.core.content.edit
import androidx.room.withTransaction
import com.furwolf.openvowifi.data.local.entity.CallLogDbEntity
import com.furwolf.openvowifi.data.local.entity.SmsMessageDbEntity
import com.furwolf.openvowifi.di.IoDispatcher
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import javax.inject.Inject
import javax.inject.Provider
import javax.inject.Singleton

sealed interface DatabaseMigrationState {
    data object Checking : DatabaseMigrationState
    data object Ready : DatabaseMigrationState
    data class Required(
        val smsCount: Int,
        val callLogCount: Int
    ) : DatabaseMigrationState

    data class Migrating(
        val stepText: String
    ) : DatabaseMigrationState

    data class Completed(
        val smsCount: Int,
        val callLogCount: Int
    ) : DatabaseMigrationState

    data class Failed(
        val smsCount: Int,
        val callLogCount: Int,
        val errorMessage: String
    ) : DatabaseMigrationState
}

interface MigrationStateStore {
    fun isMigrated(): Boolean
    fun markMigrated()
}

@Singleton
class SharedPrefsMigrationStateStore @Inject constructor(
    private val prefs: SharedPreferences
) : MigrationStateStore {
    companion object {
        private const val KEY_LEGACY_SQLITE_MIGRATED_V1 = "legacy_sqlite_migrated_v1"
    }

    override fun isMigrated(): Boolean = prefs.getBoolean(KEY_LEGACY_SQLITE_MIGRATED_V1, false)

    override fun markMigrated() {
        prefs.edit(commit = true) {
            putBoolean(KEY_LEGACY_SQLITE_MIGRATED_V1, true)
        }
    }
}

interface MigrationTargetStore {
    suspend fun replaceAndVerify(
        smsMessages: List<SmsMessageDbEntity>,
        callLogs: List<CallLogDbEntity>
    )
}

@Singleton
class RoomMigrationTargetStore @Inject constructor(
    private val databaseProvider: Provider<OpenVoWiFiDatabase>
) : MigrationTargetStore {
    override suspend fun replaceAndVerify(
        smsMessages: List<SmsMessageDbEntity>,
        callLogs: List<CallLogDbEntity>
    ) {
        val db = databaseProvider.get()
        db.withTransaction {
            val smsDao = db.smsDao()
            val callLogDao = db.callLogDao()
            smsDao.deleteAll()
            callLogDao.deleteAll()
            if (smsMessages.isNotEmpty()) smsDao.insertAll(smsMessages)
            if (callLogs.isNotEmpty()) callLogDao.insertAll(callLogs)
            val actualSms = smsDao.countAll()
            val actualCalls = callLogDao.countAll()
            check(actualSms == smsMessages.size) {
                "短信迁移条数校验失败：预期 ${smsMessages.size} 条，实际 $actualSms 条"
            }
            check(actualCalls == callLogs.size) {
                "通话记录迁移条数校验失败：预期 ${callLogs.size} 条，实际 $actualCalls 条"
            }
        }
    }
}

/**
 * 显式数据库升级协调器（方案 A）：
 * - 启动时仅只读扫描旧版 vowifi_sms.db / vowifi_calls.db，不提前打开 Room 数据库；
 * - 新装或旧库无数据时自动置 Ready，零打扰；
 * - 检测到存量记录时停留在 Required 态，由全屏升级页引导用户点击按钮执行原子事务迁移与行数校验。
 */
@Singleton
class DatabaseMigrationCoordinator @Inject constructor(
    private val legacySource: LegacyDatabaseSource,
    private val targetStore: MigrationTargetStore,
    private val stateStore: MigrationStateStore,
    @IoDispatcher private val ioDispatcher: CoroutineDispatcher
) {
    private val mutex = Mutex()
    private val _state = MutableStateFlow<DatabaseMigrationState>(DatabaseMigrationState.Checking)
    val state: StateFlow<DatabaseMigrationState> = _state.asStateFlow()

    @Volatile
    private var lastKnownCounts: LegacyDatabaseCounts? = null

    fun isMigrationPending(): Boolean {
        if (stateStore.isMigrated()) return false
        return legacySource.hasLegacyDatabases()
    }

    suspend fun initializeIfNeeded() = mutex.withLock {
        if (_state.value !is DatabaseMigrationState.Checking) return@withLock
        withContext(ioDispatcher) {
            if (stateStore.isMigrated()) {
                _state.value = DatabaseMigrationState.Ready
                return@withContext
            }
            if (!legacySource.hasLegacyDatabases()) {
                stateStore.markMigrated()
                _state.value = DatabaseMigrationState.Ready
                return@withContext
            }
            try {
                val counts = legacySource.inspectLegacyCounts()
                lastKnownCounts = counts
                if (counts.totalRecords == 0) {
                    stateStore.markMigrated()
                    legacySource.deleteLegacyDatabases()
                    _state.value = DatabaseMigrationState.Ready
                } else {
                    _state.value = DatabaseMigrationState.Required(
                        smsCount = counts.smsCount,
                        callLogCount = counts.callLogCount
                    )
                }
            } catch (error: Throwable) {
                _state.value = DatabaseMigrationState.Failed(
                    smsCount = lastKnownCounts?.smsCount ?: 0,
                    callLogCount = lastKnownCounts?.callLogCount ?: 0,
                    errorMessage = "读取旧版数据库失败：${error.message ?: error.javaClass.simpleName}"
                )
            }
        }
    }

    suspend fun runMigration() = mutex.withLock {
        if (_state.value is DatabaseMigrationState.Ready ||
            _state.value is DatabaseMigrationState.Completed
        ) return@withLock
        withContext(ioDispatcher) {
            if (stateStore.isMigrated()) {
                _state.value = DatabaseMigrationState.Ready
                return@withContext
            }
            try {
                _state.value = DatabaseMigrationState.Migrating("正在读取旧版短信与通话记录...")
                val legacySms = legacySource.readLegacySmsMessages()
                val legacyCalls = legacySource.readLegacyCallLogs()
                lastKnownCounts = LegacyDatabaseCounts(
                    smsCount = legacySms.size,
                    callLogCount = legacyCalls.size,
                    hasLegacySmsDb = true,
                    hasLegacyCallLogDb = true
                )

                _state.value = DatabaseMigrationState.Migrating(
                    "正在迁移 ${legacySms.size} 条短信与 ${legacyCalls.size} 条通话记录..."
                )
                targetStore.replaceAndVerify(
                    smsMessages = legacySms,
                    callLogs = legacyCalls
                )

                _state.value = DatabaseMigrationState.Migrating("正在校验并收尾...")
                stateStore.markMigrated()
                legacySource.deleteLegacyDatabases()
                _state.value = DatabaseMigrationState.Completed(
                    smsCount = legacySms.size,
                    callLogCount = legacyCalls.size
                )
            } catch (error: Throwable) {
                val counts = lastKnownCounts
                _state.value = DatabaseMigrationState.Failed(
                    smsCount = counts?.smsCount ?: 0,
                    callLogCount = counts?.callLogCount ?: 0,
                    errorMessage = "数据库升级失败（旧数据已完整保留）：${error.message ?: error.javaClass.simpleName}"
                )
            }
        }
    }

    fun acknowledgeCompleted() {
        if (_state.value is DatabaseMigrationState.Completed) {
            _state.value = DatabaseMigrationState.Ready
        }
    }
}
