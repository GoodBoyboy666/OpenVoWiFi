package com.furwolf.openvowifi.data

import org.junit.Assert.assertEquals
import org.junit.Test

class PeerNormalizerTest {

    @Test
    fun normalizeStripsSpacesAndDashesForPhoneNumbers() {
        assertEquals("+447700900123", PeerNormalizer.normalize(" +44 7700-900 123 "))
        assertEquals("13800138000", PeerNormalizer.normalize("138-0013-8000"))
    }

    @Test
    fun normalizePreservesAlphanumericSenders() {
        assertEquals("Vodafone UK", PeerNormalizer.normalize("  Vodafone UK  "))
        assertEquals("Google-Auth", PeerNormalizer.normalize("Google-Auth"))
    }

    @Test
    fun normalizeFallsBackOnBlankInput() {
        assertEquals("未知号码", PeerNormalizer.normalize(""))
        assertEquals("未知号码", PeerNormalizer.normalize("   "))
    }
}
