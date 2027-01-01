package com.furwolf.openvowifi.data.backup

import com.furwolf.openvowifi.data.CallLogRepository
import com.furwolf.openvowifi.data.SmsRepository
import com.furwolf.openvowifi.data.VoWiFiConfig
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

class BackupCryptoAndCodecTest {

    /**
     * 纯 JVM 测试用确定性 KDF：把 passwordUtf8 + salt + Argon2Params 混合哈希为 32 字节密钥，
     * 既不依赖 Android JNI .so，又能验证密码、盐与参数透传和篡改检测。
     */
    private class RecordingTestKeyDeriver : BackupKeyDeriver {
        var lastParams: Argon2Params? = null
        var lastSalt: ByteArray? = null
        var lastPasswordCopy: ByteArray? = null

        override fun deriveKey(passwordUtf8: ByteArray, salt: ByteArray, params: Argon2Params): ByteArray {
            lastParams = params
            lastSalt = salt.copyOf()
            lastPasswordCopy = passwordUtf8.copyOf()
            val md = MessageDigest.getInstance("SHA-256")
            md.update(passwordUtf8)
            md.update(salt)
            val paramBuf = ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN)
                .putInt(params.mCostKiB)
                .putInt(params.tCost)
                .putInt(params.parallelism)
                .array()
            md.update(paramBuf)
            return md.digest()
        }
    }

    @Test
    fun encryptDecrypt_roundTripPassesDefaultArgon2ParamsAndSupportsUnicodeAndLargePayload() {
        val deriver = RecordingTestKeyDeriver()
        val crypto = BackupCrypto(keyDeriver = deriver)
        val password = "测试密码-OpenVoWiFi#2027🔐"
        val plaintext = ("短信内容测试 123456 😀🔥\n" + "A".repeat(4096)).toByteArray(Charsets.UTF_8)

        val encrypted = crypto.encrypt(plaintext, password.toCharArray())

        assertEquals(Argon2Params(), deriver.lastParams)
        assertArrayEquals(password.toByteArray(Charsets.UTF_8), deriver.lastPasswordCopy)
        assertEquals(BackupCrypto.SALT_BYTES, deriver.lastSalt?.size)

        val header = crypto.validateHeader(encrypted)
        assertEquals(BackupCrypto.FORMAT_VERSION_V1, header.formatVersion)
        assertEquals(BackupCrypto.KDF_ARGON2ID_V13, header.kdfId)
        assertEquals(BackupCrypto.CIPHER_AES_256_GCM, header.cipherId)
        assertEquals(BackupCrypto.COMPRESSION_GZIP, header.compressionId)
        assertEquals(Argon2Params(65_536, 3, 1), header.argon2Params)

        // GZIP 压缩应大幅缩小高重复度明文
        assertTrue(encrypted.size < plaintext.size)

        val decrypted = crypto.decrypt(encrypted, password.toCharArray())
        assertArrayEquals(plaintext, decrypted)
    }

    @Test
    fun encryptDecrypt_supportsUncompressedAndEmptyPlaintext() {
        val crypto = BackupCrypto(keyDeriver = RecordingTestKeyDeriver())
        val password = "secret-password"

        val emptyEncrypted = crypto.encrypt(ByteArray(0), password.toCharArray(), compress = true)
        assertArrayEquals(ByteArray(0), crypto.decrypt(emptyEncrypted, password.toCharArray()))

        val rawData = "plain-uncompressed".toByteArray(Charsets.UTF_8)
        val rawEncrypted = crypto.encrypt(rawData, password.toCharArray(), compress = false)
        assertEquals(BackupCrypto.COMPRESSION_NONE, crypto.validateHeader(rawEncrypted).compressionId)
        assertArrayEquals(rawData, crypto.decrypt(rawEncrypted, password.toCharArray()))
    }

    @Test
    fun encrypt_usesFreshRandomSaltAndIvEveryTime() {
        val crypto = BackupCrypto(keyDeriver = RecordingTestKeyDeriver())
        val data = "same-plaintext".toByteArray(Charsets.UTF_8)
        val enc1 = crypto.encrypt(data, "same-pass".toCharArray())
        val enc2 = crypto.encrypt(data, "same-pass".toCharArray())

        val h1 = crypto.validateHeader(enc1)
        val h2 = crypto.validateHeader(enc2)
        assertFalse(h1.salt.contentEquals(h2.salt))
        assertFalse(h1.iv.contentEquals(h2.iv))
        assertFalse(enc1.contentEquals(enc2))
    }

    @Test
    fun decrypt_rejectsWrongPassword() {
        val crypto = BackupCrypto(keyDeriver = RecordingTestKeyDeriver())
        val encrypted = crypto.encrypt("top-secret".toByteArray(Charsets.UTF_8), "CorrectPass123".toCharArray())

        try {
            crypto.decrypt(encrypted, "CorrectPass124".toCharArray())
            fail("错误密码必须拒绝解密")
        } catch (e: BackupException) {
            assertEquals(BackupException.ErrorCode.WRONG_PASSWORD_OR_CORRUPTED, e.code)
        }
    }

    @Test
    fun decrypt_rejectsHeaderAadAndCiphertextAndTagTampering() {
        val crypto = BackupCrypto(keyDeriver = RecordingTestKeyDeriver())
        val encrypted = crypto.encrypt(
            "sensitive-sms-and-config".toByteArray(Charsets.UTF_8),
            "StrongPass!99".toCharArray()
        )

        // 1. 篡改文件头中的 tCost（仍在合法范围内，验证 AAD 认证保护）
        val tamperedTCost = encrypted.copyOf().also {
            it[11] = (it[11].toInt() xor 0x01).toByte()
        }
        assertDecryptFailsWithAuthError(crypto, tamperedTCost, "StrongPass!99")

        // 2. 篡改文件头中的 compressionId（GZIP -> NONE）
        val tamperedCompression = encrypted.copyOf().also {
            it[8] = BackupCrypto.COMPRESSION_NONE.toByte()
        }
        assertDecryptFailsWithAuthError(crypto, tamperedCompression, "StrongPass!99")

        // 3. 篡改 salt
        val tamperedSalt = encrypted.copyOf().also {
            it[20] = (it[20].toInt() xor 0x80).toByte()
        }
        assertDecryptFailsWithAuthError(crypto, tamperedSalt, "StrongPass!99")

        // 4. 篡改 IV
        val tamperedIv = encrypted.copyOf().also {
            it[36] = (it[36].toInt() xor 0x40).toByte()
        }
        assertDecryptFailsWithAuthError(crypto, tamperedIv, "StrongPass!99")

        // 5. 篡改密文主体
        val tamperedCipher = encrypted.copyOf().also {
            it[BackupCrypto.HEADER_SIZE] = (it[BackupCrypto.HEADER_SIZE].toInt() xor 0x01).toByte()
        }
        assertDecryptFailsWithAuthError(crypto, tamperedCipher, "StrongPass!99")

        // 6. 篡改末尾 GCM Tag
        val tamperedTag = encrypted.copyOf().also {
            it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0xFF).toByte()
        }
        assertDecryptFailsWithAuthError(crypto, tamperedTag, "StrongPass!99")
    }

    @Test
    fun validateHeader_rejectsInvalidMagicVersionAndOutOfBoundsArgon2Params() {
        val crypto = BackupCrypto(keyDeriver = RecordingTestKeyDeriver())
        val valid = crypto.encrypt("hello".toByteArray(), "pass".toCharArray())

        // 截断文件
        assertHeaderError(crypto, valid.copyOfRange(0, 20), BackupException.ErrorCode.INVALID_FORMAT)

        // 错误魔数
        val badMagic = valid.copyOf().also { it[0] = 'X'.code.toByte() }
        assertHeaderError(crypto, badMagic, BackupException.ErrorCode.INVALID_FORMAT)

        // 不支持的格式版本
        val badVersion = valid.copyOf().also { it[5] = 99 }
        assertHeaderError(crypto, badVersion, BackupException.ErrorCode.UNSUPPORTED_VERSION)

        // 不支持的 KDF ID
        val badKdf = valid.copyOf().also { it[6] = 1 }
        assertHeaderError(crypto, badKdf, BackupException.ErrorCode.UNSUPPORTED_VERSION)

        // 非零保留字段
        val badReserved = valid.copyOf().also { it[16] = 1 }
        assertHeaderError(crypto, badReserved, BackupException.ErrorCode.INVALID_FORMAT)

        // Argon2 mCostKiB 越界（例如 1024 KiB < 4096 KiB）
        val lowMem = valid.copyOf().also {
            ByteBuffer.wrap(it, 12, 4).order(ByteOrder.BIG_ENDIAN).putInt(1024)
        }
        assertHeaderError(crypto, lowMem, BackupException.ErrorCode.INVALID_FORMAT)

        // Argon2 mCostKiB 过大（防 OOM DoS）
        val hugeMem = valid.copyOf().also {
            ByteBuffer.wrap(it, 12, 4).order(ByteOrder.BIG_ENDIAN).putInt(2_000_000)
        }
        assertHeaderError(crypto, hugeMem, BackupException.ErrorCode.INVALID_FORMAT)

        // Argon2 tCost = 0
        val zeroIter = valid.copyOf().also {
            ByteBuffer.wrap(it, 10, 2).order(ByteOrder.BIG_ENDIAN).putShort(0)
        }
        assertHeaderError(crypto, zeroIter, BackupException.ErrorCode.INVALID_FORMAT)

        // Argon2 parallelism = 0
        val zeroParallel = valid.copyOf().also { it[9] = 0 }
        assertHeaderError(crypto, zeroParallel, BackupException.ErrorCode.INVALID_FORMAT)
    }

    @Test
    fun jsonCodec_roundTripFullAndPartialPayloadsWithSpecialCharsAndForwardCompatibility() {
        val fullPayload = BackupPayload(
            schemaVersion = 1,
            exportedAtMs = 1_767_282_529_123L,
            appVersion = "2.3.2",
            smsMessages = listOf(
                BackupSmsRecord(
                    peer = "+8613800138000",
                    isOutgoing = false,
                    body = "验证码 \"123456\"\n换行\t制表\\斜杠\u0007控制符 & Emoji 📱🚀",
                    timestampMs = 1_767_280_000_000L,
                    status = SmsRepository.STATUS_RECEIVED,
                    rpMr = -1,
                    isRead = false
                ),
                BackupSmsRecord(
                    peer = "Vodafone UK",
                    isOutgoing = true,
                    body = "Reply OK",
                    timestampMs = 1_767_281_000_000L,
                    status = SmsRepository.STATUS_DELIVERED,
                    rpMr = 42,
                    isRead = true
                )
            ),
            callLogs = listOf(
                BackupCallLogRecord(
                    peer = "+447700900123",
                    isOutgoing = true,
                    status = CallLogRepository.STATUS_CONNECTED,
                    durationSec = 185,
                    reason = "Normal clearing",
                    timestampMs = 1_767_282_000_000L
                )
            ),
            config = VoWiFiConfig(
                epdgOverride = "epdg.example.org",
                apn = "ims",
                naiOverride = "023415000000001@nai.epc.mnc015.mcc234.3gppnetwork.org",
                smscOverride = "+447785016005",
                simSlot = VoWiFiConfig.SIM_SLOT_2
            )
        )

        val encoded = BackupJsonCodec.encode(fullPayload)
        val decoded = BackupJsonCodec.decode(encoded)
        assertEquals(fullPayload, decoded)

        // 仅导出配置的分段载荷（smsMessages 和 callLogs 保持 null）
        val configOnly = BackupPayload(
            exportedAtMs = 1_767_282_529_999L,
            appVersion = "2.3.2",
            smsMessages = null,
            callLogs = null,
            config = VoWiFiConfig(apn = "ims", simSlot = VoWiFiConfig.SIM_SLOT_1)
        )
        val decodedConfigOnly = BackupJsonCodec.decode(BackupJsonCodec.encode(configOnly))
        assertNull(decodedConfigOnly.smsMessages)
        assertNull(decodedConfigOnly.callLogs)
        assertNotNull(decodedConfigOnly.config)
        assertEquals(configOnly, decodedConfigOnly)

        // 前向兼容：包含未知字段时应正常忽略并解析
        val forwardJson = """
            {
              "schemaVersion": 1,
              "exportedAtMs": 123456,
              "appVersion": "3.0.0",
              "futureFlag": true,
              "futureObject": {"nested": [1, 2.5, null, "ok"]},
              "config": {"epdgOverride": "1.2.3.4", "apn": "ims", "simSlot": 2, "extra": 99}
            }
        """.trimIndent().toByteArray(Charsets.UTF_8)
        val parsedForward = BackupJsonCodec.decode(forwardJson)
        assertEquals("3.0.0", parsedForward.appVersion)
        assertEquals("1.2.3.4", parsedForward.config?.epdgOverride)
        assertEquals(VoWiFiConfig.SIM_SLOT_2, parsedForward.config?.simSlot)
        assertNull(parsedForward.smsMessages)
        assertNull(parsedForward.callLogs)

        // 不支持的 schemaVersion
        try {
            BackupJsonCodec.decode("""{"schemaVersion": 99}""".toByteArray(Charsets.UTF_8))
            fail("不支持的 schemaVersion 必须拒绝")
        } catch (e: BackupException) {
            assertEquals(BackupException.ErrorCode.UNSUPPORTED_VERSION, e.code)
        }
    }

    private fun assertDecryptFailsWithAuthError(crypto: BackupCrypto, data: ByteArray, password: String) {
        try {
            crypto.decrypt(data, password.toCharArray())
            fail("篡改后的数据必须解密失败")
        } catch (e: BackupException) {
            assertEquals(BackupException.ErrorCode.WRONG_PASSWORD_OR_CORRUPTED, e.code)
        }
    }

    private fun assertHeaderError(crypto: BackupCrypto, data: ByteArray, expectedCode: BackupException.ErrorCode) {
        try {
            crypto.validateHeader(data)
            fail("非法文件头必须被拒绝")
        } catch (e: BackupException) {
            assertEquals(expectedCode, e.code)
        }
    }
}
