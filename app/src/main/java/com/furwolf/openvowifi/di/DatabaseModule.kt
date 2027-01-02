package com.furwolf.openvowifi.di

import android.content.Context
import androidx.room.Room
import androidx.room.RoomDatabase
import com.furwolf.openvowifi.data.local.AndroidLegacyDatabaseSource
import com.furwolf.openvowifi.data.local.DatabaseTransactionRunner
import com.furwolf.openvowifi.data.local.LegacyDatabaseSource
import com.furwolf.openvowifi.data.local.MigrationStateStore
import com.furwolf.openvowifi.data.local.MigrationTargetStore
import com.furwolf.openvowifi.data.local.OpenVoWiFiDatabase
import com.furwolf.openvowifi.data.local.RoomMigrationTargetStore
import com.furwolf.openvowifi.data.local.RoomTransactionRunner
import com.furwolf.openvowifi.data.local.SharedPrefsMigrationStateStore
import com.furwolf.openvowifi.data.local.dao.CallLogDao
import com.furwolf.openvowifi.data.local.dao.SmsDao
import dagger.Binds
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
object DatabaseModule {

    @Provides
    @Singleton
    fun provideOpenVoWiFiDatabase(
        @ApplicationContext context: Context
    ): OpenVoWiFiDatabase = Room.databaseBuilder(
        context,
        OpenVoWiFiDatabase::class.java,
        OpenVoWiFiDatabase.DB_NAME
    )
        .setJournalMode(RoomDatabase.JournalMode.WRITE_AHEAD_LOGGING)
        .build()

    @Provides
    fun provideSmsDao(database: OpenVoWiFiDatabase): SmsDao = database.smsDao()

    @Provides
    fun provideCallLogDao(database: OpenVoWiFiDatabase): CallLogDao = database.callLogDao()
}

@Module
@InstallIn(SingletonComponent::class)
abstract class DatabaseBindingModule {

    @Binds
    @Singleton
    abstract fun bindTransactionRunner(impl: RoomTransactionRunner): DatabaseTransactionRunner

    @Binds
    @Singleton
    abstract fun bindLegacyDatabaseSource(impl: AndroidLegacyDatabaseSource): LegacyDatabaseSource

    @Binds
    @Singleton
    abstract fun bindMigrationStateStore(impl: SharedPrefsMigrationStateStore): MigrationStateStore

    @Binds
    @Singleton
    abstract fun bindMigrationTargetStore(impl: RoomMigrationTargetStore): MigrationTargetStore
}
