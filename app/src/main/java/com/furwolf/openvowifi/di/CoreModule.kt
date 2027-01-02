package com.furwolf.openvowifi.di

import android.content.Context
import android.content.SharedPreferences
import com.furwolf.openvowifi.data.SharedPrefsConfigRepository
import com.furwolf.openvowifi.data.backup.Argon2KtKeyDeriver
import com.furwolf.openvowifi.data.backup.BackupCrypto
import com.furwolf.openvowifi.data.backup.BackupKeyDeriver
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import java.security.SecureRandom
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
object CoreModule {

    @Provides
    @IoDispatcher
    fun provideIoDispatcher(): CoroutineDispatcher = Dispatchers.IO

    @Provides
    @DefaultDispatcher
    fun provideDefaultDispatcher(): CoroutineDispatcher = Dispatchers.Default

    @Provides
    @MainDispatcher
    fun provideMainDispatcher(): CoroutineDispatcher = Dispatchers.Main

    @Provides
    @Singleton
    fun provideSharedPreferences(
        @ApplicationContext context: Context
    ): SharedPreferences = context.getSharedPreferences(
        SharedPrefsConfigRepository.PREFS_NAME,
        Context.MODE_PRIVATE
    )

    @Provides
    @Singleton
    fun provideBackupKeyDeriver(): BackupKeyDeriver = Argon2KtKeyDeriver

    @Provides
    @Singleton
    fun provideBackupCrypto(
        keyDeriver: BackupKeyDeriver
    ): BackupCrypto = BackupCrypto(
        keyDeriver = keyDeriver,
        secureRandom = SecureRandom()
    )
}
