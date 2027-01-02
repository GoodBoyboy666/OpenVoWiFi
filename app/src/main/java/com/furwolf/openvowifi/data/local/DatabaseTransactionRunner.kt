package com.furwolf.openvowifi.data.local

import androidx.room.withTransaction
import javax.inject.Inject
import javax.inject.Provider
import javax.inject.Singleton

interface DatabaseTransactionRunner {
    suspend fun <T> runInTransaction(block: suspend () -> T): T
}

@Singleton
class RoomTransactionRunner @Inject constructor(
    private val databaseProvider: Provider<OpenVoWiFiDatabase>
) : DatabaseTransactionRunner {
    override suspend fun <T> runInTransaction(block: suspend () -> T): T =
        databaseProvider.get().withTransaction { block() }
}
