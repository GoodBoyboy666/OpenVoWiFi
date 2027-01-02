package com.furwolf.openvowifi.data

import android.content.SharedPreferences
import androidx.core.content.edit
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import javax.inject.Inject
import javax.inject.Singleton

data class VoWiFiConfig(
    val epdgOverride: String = "",
    val apn: String = "ims",
    val naiOverride: String = "",
    val smscOverride: String = "",
    val simSlot: Int = SIM_SLOT_1
) {
    companion object {
        const val SIM_SLOT_1 = 1
        const val SIM_SLOT_2 = 2

        fun normalizeSimSlot(slot: Int): Int = if (slot == SIM_SLOT_2) SIM_SLOT_2 else SIM_SLOT_1
    }

    val normalizedSimSlot: Int get() = normalizeSimSlot(simSlot)
    val simLabel: String get() = "SIM$normalizedSimSlot"
}

interface ConfigRepository {
    val configFlow: StateFlow<VoWiFiConfig>
    fun getConfig(): VoWiFiConfig
    fun saveConfig(cfg: VoWiFiConfig)
}

/**
 * 沿用既有 SharedPreferences 文件名（vowifi_sms_prefs）与字段键名，确保旧版本配置无缝继承。
 */
@Singleton
class SharedPrefsConfigRepository @Inject constructor(
    private val prefs: SharedPreferences
) : ConfigRepository {

    companion object {
        const val PREFS_NAME = "vowifi_sms_prefs"
        private const val KEY_EPDG_OVERRIDE = "epdg_override"
        private const val KEY_APN = "apn"
        private const val KEY_NAI_OVERRIDE = "nai_override"
        private const val KEY_SMSC_OVERRIDE = "smsc_override"
        private const val KEY_SIM_SLOT = "sim_slot"
    }

    private val _configFlow = MutableStateFlow(readFromPrefs())
    override val configFlow: StateFlow<VoWiFiConfig> = _configFlow.asStateFlow()

    override fun getConfig(): VoWiFiConfig = _configFlow.value

    @Synchronized
    override fun saveConfig(cfg: VoWiFiConfig) {
        val sanitized = VoWiFiConfig(
            epdgOverride = cfg.epdgOverride.trim(),
            apn = cfg.apn.trim().ifEmpty { "ims" },
            naiOverride = cfg.naiOverride.trim(),
            smscOverride = cfg.smscOverride.trim(),
            simSlot = cfg.normalizedSimSlot
        )
        prefs.edit {
            putString(KEY_EPDG_OVERRIDE, sanitized.epdgOverride)
            putString(KEY_APN, sanitized.apn)
            putString(KEY_NAI_OVERRIDE, sanitized.naiOverride)
            putString(KEY_SMSC_OVERRIDE, sanitized.smscOverride)
            putInt(KEY_SIM_SLOT, sanitized.normalizedSimSlot)
        }
        _configFlow.value = sanitized
    }

    private fun readFromPrefs(): VoWiFiConfig = VoWiFiConfig(
        epdgOverride = prefs.getString(KEY_EPDG_OVERRIDE, "") ?: "",
        apn = prefs.getString(KEY_APN, "ims") ?: "ims",
        naiOverride = prefs.getString(KEY_NAI_OVERRIDE, "") ?: "",
        smscOverride = prefs.getString(KEY_SMSC_OVERRIDE, "") ?: "",
        simSlot = VoWiFiConfig.normalizeSimSlot(prefs.getInt(KEY_SIM_SLOT, VoWiFiConfig.SIM_SLOT_1))
    )
}
