package com.furwolf.openvowifi.sim

import com.furwolf.openvowifi.data.VoWiFiConfig
import com.furwolf.openvowifi.service.VoWiFiForegroundService
import com.furwolf.openvowifi.ui.screens.OpenVoWiFiUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SimSlotSelectionTest {

    @Test
    fun parseSimSlotFromReaderNameHandlesCommonVendorFormats() {
        assertEquals(1, OmapiUsimClient.parseSimSlotFromReaderName("SIM1"))
        assertEquals(2, OmapiUsimClient.parseSimSlotFromReaderName("SIM2"))
        assertEquals(1, OmapiUsimClient.parseSimSlotFromReaderName("sim 1"))
        assertEquals(2, OmapiUsimClient.parseSimSlotFromReaderName("SIM 2"))
        assertEquals(1, OmapiUsimClient.parseSimSlotFromReaderName("UICC1"))
        assertEquals(2, OmapiUsimClient.parseSimSlotFromReaderName("UICC2"))
        assertEquals(1, OmapiUsimClient.parseSimSlotFromReaderName("SIM"))
        assertEquals(1, OmapiUsimClient.parseSimSlotFromReaderName("UICC"))
        assertEquals(2, OmapiUsimClient.parseSimSlotFromReaderName("SIM2_eSIM"))
        assertNull(OmapiUsimClient.parseSimSlotFromReaderName("eSE1"))
        assertNull(OmapiUsimClient.parseSimSlotFromReaderName("SD1"))
    }

    @Test
    fun selectReadersStrictlyTargetsRequestedSlot() {
        val readers = listOf(
            OmapiUsimClient.OmapiReaderCandidate("eSE1", present = true),
            OmapiUsimClient.OmapiReaderCandidate("SIM1", present = true),
            OmapiUsimClient.OmapiReaderCandidate("SIM2", present = true)
        )

        val sim1 = OmapiUsimClient.selectReaders(readers, simSlot = VoWiFiConfig.SIM_SLOT_1)
        assertEquals(OmapiUsimClient.ReaderSelectionResult.Matched(listOf("SIM1")), sim1)

        val sim2 = OmapiUsimClient.selectReaders(readers, simSlot = VoWiFiConfig.SIM_SLOT_2)
        assertEquals(OmapiUsimClient.ReaderSelectionResult.Matched(listOf("SIM2")), sim2)
    }

    @Test
    fun selectReadersDoesNotFallbackWhenRequestedSlotAbsentOrMissing() {
        val sim2Absent = listOf(
            OmapiUsimClient.OmapiReaderCandidate("SIM1", present = true),
            OmapiUsimClient.OmapiReaderCandidate("SIM2", present = false)
        )
        val absentResult = OmapiUsimClient.selectReaders(sim2Absent, simSlot = VoWiFiConfig.SIM_SLOT_2)
        assertTrue(absentResult is OmapiUsimClient.ReaderSelectionResult.Failed)
        assertTrue((absentResult as OmapiUsimClient.ReaderSelectionResult.Failed).reason.contains("SIM2"))

        val singleSimOnly = listOf(
            OmapiUsimClient.OmapiReaderCandidate("SIM1", present = true)
        )
        val missingResult = OmapiUsimClient.selectReaders(singleSimOnly, simSlot = VoWiFiConfig.SIM_SLOT_2)
        assertTrue(missingResult is OmapiUsimClient.ReaderSelectionResult.Failed)
        assertTrue((missingResult as OmapiUsimClient.ReaderSelectionResult.Failed).reason.contains("SIM2"))
    }

    @Test
    fun configNormalizationAndUiStateActiveSimLabel() {
        assertEquals(VoWiFiConfig.SIM_SLOT_1, VoWiFiConfig().normalizedSimSlot)
        assertEquals("SIM1", VoWiFiConfig().simLabel)
        assertEquals("SIM2", VoWiFiConfig(simSlot = 2).simLabel)
        assertEquals(VoWiFiConfig.SIM_SLOT_1, VoWiFiConfig(simSlot = 99).normalizedSimSlot)

        val offlineSim2 = OpenVoWiFiUiState(
            connState = VoWiFiForegroundService.ConnState.OFFLINE,
            config = VoWiFiConfig(simSlot = VoWiFiConfig.SIM_SLOT_2),
            serviceSimSlot = VoWiFiConfig.SIM_SLOT_1
        )
        assertEquals(VoWiFiConfig.SIM_SLOT_2, offlineSim2.activeSimSlot)
        assertEquals("SIM2", offlineSim2.activeSimLabel)

        val onlineSim1 = offlineSim2.copy(
            connState = VoWiFiForegroundService.ConnState.ONLINE
        )
        assertEquals(VoWiFiConfig.SIM_SLOT_1, onlineSim1.activeSimSlot)
        assertEquals("SIM1", onlineSim1.activeSimLabel)
    }
}
