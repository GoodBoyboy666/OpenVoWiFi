package com.furwolf.openvowifi.data.local

import com.furwolf.openvowifi.data.CallLogRepository
import com.furwolf.openvowifi.data.SmsRepository
import com.furwolf.openvowifi.data.local.entity.CallLogDbEntity
import com.furwolf.openvowifi.data.local.entity.SmsMessageDbEntity
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class DatabaseMigrationCoordinatorTest {

    private class FakeLegacyDatabaseSource(
        var legacyExists: Boolean = false,
        var smsList: List<SmsMessageDbEntity> = emptyList(),
        var callList: List<CallLogDbEntity> = emptyList(),
        var inspectError: Throwable? = null
    ) : LegacyDatabaseSource {
        var deletedCount: Int = 0

        override fun hasLegacyDatabases(): Boolean = legacyExists

        override fun inspectLegacyCounts(): LegacyDatabaseCounts {
            inspectError?.let { throw it }
            return LegacyDatabaseCounts(
                smsCount = smsList.size,
                callLogCount = callList.size,
                hasLegacySmsDb = legacyExists,
                hasLegacyCallLogDb = legacyExists
            )
        }

        override fun readLegacySmsMessages(): List<SmsMessageDbEntity> = smsList

        override fun readLegacyCallLogs(): List<CallLogDbEntity> = callList

        override fun deleteLegacyDatabases() {
            deletedCount++
            legacyExists = false
        }
    }

    private class FakeMigrationTargetStore : MigrationTargetStore {
        var failOnce: Throwable? = null
        var writtenSms: List<SmsMessageDbEntity> = emptyList()
        var writtenCalls: List<CallLogDbEntity> = emptyList()
        var invocationCount: Int = 0

        override suspend fun replaceAndVerify(
            smsMessages: List<SmsMessageDbEntity>,
            callLogs: List<CallLogDbEntity>
        ) {
            invocationCount++
            failOnce?.let { err ->
                failOnce = null
                throw err
            }
            writtenSms = smsMessages
            writtenCalls = callLogs
        }
    }

    private class FakeMigrationStateStore(private var migrated: Boolean = false) : MigrationStateStore {
        override fun isMigrated(): Boolean = migrated
        override fun markMigrated() {
            migrated = true
        }
    }

    @Test
    fun freshInstallSkipsUpgradeScreenAndMarksReady() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val legacy = FakeLegacyDatabaseSource(legacyExists = false)
        val target = FakeMigrationTargetStore()
        val stateStore = FakeMigrationStateStore(migrated = false)
        val coordinator = DatabaseMigrationCoordinator(legacy, target, stateStore, dispatcher)

        coordinator.initializeIfNeeded()

        assertEquals(DatabaseMigrationState.Ready, coordinator.state.value)
        assertTrue(stateStore.isMigrated())
        assertEquals(0, target.invocationCount)
        assertFalse(coordinator.isMigrationPending())
    }

    @Test
    fun emptyLegacyDatabasesAreCleanedWithoutPromptingUser() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val legacy = FakeLegacyDatabaseSource(legacyExists = true)
        val target = FakeMigrationTargetStore()
        val stateStore = FakeMigrationStateStore(migrated = false)
        val coordinator = DatabaseMigrationCoordinator(legacy, target, stateStore, dispatcher)

        coordinator.initializeIfNeeded()

        assertEquals(DatabaseMigrationState.Ready, coordinator.state.value)
        assertTrue(stateStore.isMigrated())
        assertEquals(1, legacy.deletedCount)
        assertEquals(0, target.invocationCount)
    }

    @Test
    fun existingLegacyRecordsRequireExplicitUpgradeAndSucceedAfterRetry() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val sampleSms = listOf(
            SmsMessageDbEntity(
                peer = "+447700900123",
                isOutgoing = false,
                body = "Code 123456",
                timestampMs = 1000L,
                status = SmsRepository.STATUS_RECEIVED,
                rpMr = -1,
                isRead = false
            )
        )
        val sampleCalls = listOf(
            CallLogDbEntity(
                peer = "+447700900123",
                isOutgoing = true,
                status = CallLogRepository.STATUS_CONNECTED,
                durationSec = 42,
                reason = "Normal",
                timestampMs = 2000L
            )
        )
        val legacy = FakeLegacyDatabaseSource(
            legacyExists = true,
            smsList = sampleSms,
            callList = sampleCalls
        )
        val target = FakeMigrationTargetStore().apply {
            failOnce = IllegalStateException("disk full")
        }
        val stateStore = FakeMigrationStateStore(migrated = false)
        val coordinator = DatabaseMigrationCoordinator(legacy, target, stateStore, dispatcher)

        coordinator.initializeIfNeeded()
        assertEquals(DatabaseMigrationState.Required(smsCount = 1, callLogCount = 1), coordinator.state.value)
        assertTrue(coordinator.isMigrationPending())
        assertEquals(0, target.invocationCount)

        // 首次迁移模拟失败：旧库绝不删除、标记不置 true
        coordinator.runMigration()
        val failed = coordinator.state.value
        assertTrue(failed is DatabaseMigrationState.Failed)
        assertTrue((failed as DatabaseMigrationState.Failed).errorMessage.contains("disk full"))
        assertFalse(stateStore.isMigrated())
        assertEquals(0, legacy.deletedCount)
        assertTrue(legacy.legacyExists)

        // 重试迁移成功：数据写入校验通过后先进入 Completed 确认态，再由用户确认进入 Ready
        coordinator.runMigration()
        assertEquals(DatabaseMigrationState.Completed(smsCount = 1, callLogCount = 1), coordinator.state.value)
        assertTrue(stateStore.isMigrated())
        assertEquals(1, legacy.deletedCount)
        assertEquals(sampleSms, target.writtenSms)
        assertEquals(sampleCalls, target.writtenCalls)
        assertFalse(coordinator.isMigrationPending())

        coordinator.acknowledgeCompleted()
        assertEquals(DatabaseMigrationState.Ready, coordinator.state.value)
    }
}
