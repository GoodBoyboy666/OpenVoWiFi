package com.furwolf.openvowifi.di

import com.furwolf.openvowifi.data.CallLogRepository
import com.furwolf.openvowifi.data.ConfigRepository
import com.furwolf.openvowifi.data.RoomCallLogRepository
import com.furwolf.openvowifi.data.RoomSmsRepository
import com.furwolf.openvowifi.data.SharedPrefsConfigRepository
import com.furwolf.openvowifi.data.SmsRepository
import com.furwolf.openvowifi.service.AndroidVoWiFiServiceController
import com.furwolf.openvowifi.service.VoWiFiServiceController
import com.furwolf.openvowifi.sim.AndroidUsimClientFactory
import com.furwolf.openvowifi.sim.DefaultIkeV2EpdgClientFactory
import com.furwolf.openvowifi.sim.DefaultSimDiagnosticsInteractor
import com.furwolf.openvowifi.sim.IkeV2EpdgClientFactory
import com.furwolf.openvowifi.sim.SimDiagnosticsInteractor
import com.furwolf.openvowifi.sim.UsimClientFactory
import dagger.Binds
import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
abstract class RepositoryModule {

    @Binds
    @Singleton
    abstract fun bindSmsRepository(impl: RoomSmsRepository): SmsRepository

    @Binds
    @Singleton
    abstract fun bindCallLogRepository(impl: RoomCallLogRepository): CallLogRepository

    @Binds
    @Singleton
    abstract fun bindConfigRepository(impl: SharedPrefsConfigRepository): ConfigRepository

    @Binds
    @Singleton
    abstract fun bindVoWiFiServiceController(impl: AndroidVoWiFiServiceController): VoWiFiServiceController

    @Binds
    @Singleton
    abstract fun bindUsimClientFactory(impl: AndroidUsimClientFactory): UsimClientFactory

    @Binds
    @Singleton
    abstract fun bindIkeV2EpdgClientFactory(impl: DefaultIkeV2EpdgClientFactory): IkeV2EpdgClientFactory

    @Binds
    @Singleton
    abstract fun bindSimDiagnosticsInteractor(impl: DefaultSimDiagnosticsInteractor): SimDiagnosticsInteractor
}
