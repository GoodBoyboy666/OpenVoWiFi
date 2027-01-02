package com.furwolf.openvowifi.sim

import android.content.Context
import com.furwolf.openvowifi.ike.IkeV2EpdgClient
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton

interface UsimClientFactory {
    fun create(): OmapiUsimClient
}

@Singleton
class AndroidUsimClientFactory @Inject constructor(
    @ApplicationContext private val context: Context
) : UsimClientFactory {
    override fun create(): OmapiUsimClient = OmapiUsimClient(context)
}

interface IkeV2EpdgClientFactory {
    fun create(): IkeV2EpdgClient
}

@Singleton
class DefaultIkeV2EpdgClientFactory @Inject constructor() : IkeV2EpdgClientFactory {
    override fun create(): IkeV2EpdgClient = IkeV2EpdgClient()
}
