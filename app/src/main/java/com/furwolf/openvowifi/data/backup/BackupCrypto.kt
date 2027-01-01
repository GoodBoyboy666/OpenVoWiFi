package com.furwolf.openvowifi.data.backup

import com.lambdapioneer.argon2kt.Argon2Kt
import com.lambdapioneer.argon2kt.Argon2Mode
import com.lambdapioneer.argon2kt.Argon2Version
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.security.SecureRandom
import java.util.Arrays
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

fun interface BackupKeyDeriver {
    fun deriveKey(passwordUtf8: ByteArray, salt: ByteArray, params: Argon2Params): ByteArray
}

object Argon2KtKeyDeriver : BackupKeyDeriver {
    private val argon2Kt: Argon2Kt by lazy { Argon2Kt() }

    override fun deriveKey(passwordUtf8: ByteArray, salt: ByteArray, params: Argon2Params): ByteArray {
        val result = argon2Kt.hash(
            mode = Argon2Mode.ARGON2_ID,
            password = passwordUtf8,
            salt = salt,
            tCostInIterations = params.tCost,
            mCostInKibibyte = params.mCostKiB,
            parallelism = params.parallelism,
            hashLengthInBytes = BackupCrypto.AES_KEY_BYTES,
            version = Argon2Version.V13
        )
        return result.rawHashAsByteArray()
    }
}

data class BackupEnvelopeHeader(
    val formatVersion: Int,
    val kdfId: Int,
    val cipherId: Int,
    val compressionId: Int,
    val argon2Params: Argon2Params,
    val salt: ByteArray,
    val iv: ByteArray
)

/**
 * 加密备份封包器：
 * - KDF: Argon2id (RFC 9106 v1.3，默认 m=64 MiB, t=3, p=1) 派生 256-bit AES 密钥
 * - AEAD: AES-256-GCM (12 字节随机 IV, 128-bit Tag)，完整 48 字节文件头作为 AAD 绑定校验
 * - 压缩: 加密前 GZIP 压缩，解密时限制最大解压体积防止解压炸弹
 */
class BackupCrypto(
    private val keyDeriver: BackupKeyDeriver = Argon2KtKeyDeriver,
    private val secureRandom: SecureRandom = SecureRandom()
) {
    companion object {
        val MAGIC = byteArrayOf(0x4F, 0x56, 0x57, 0x42) // "OVWB"
        const val HEADER_SIZE = 48
        const val FORMAT_VERSION_V1 = 1
        const val KDF_ARGON2ID_V13 = 2
        const val CIPHER_AES_256_GCM = 1
        const val COMPRESSION_NONE = 0
        const val COMPRESSION_GZIP = 1

        const val SALT_BYTES = 16
        const val IV_BYTES = 12
        const val AES_KEY_BYTES = 32
        const val GCM_TAG_BITS = 128
        const val GCM_TAG_BYTES = GCM_TAG_BITS / 8

        const val MAX_BACKUP_FILE_BYTES = 50 * 1024 * 1024
        const val MAX_DECOMPRESSED_BYTES = 50 * 1024 * 1024
    }

    fun validateHeader(raw: ByteArray): BackupEnvelopeHeader {
        if (raw.size > MAX_BACKUP_FILE_BYTES) {
            throw BackupException(
                BackupException.ErrorCode.PAYLOAD_TOO_LARGE,
                "备份文件体积超过 50 MB 限制"
            )
        }
        if (raw.size < HEADER_SIZE + GCM_TAG_BYTES) {
            throw BackupException(
                BackupException.ErrorCode.INVALID_FORMAT,
                "不是有效的 OpenVoWiFi 备份文件（文件过短）"
            )
        }
        for (i in MAGIC.indices) {
            if (raw[i] != MAGIC[i]) {
                throw BackupException(
                    BackupException.ErrorCode.INVALID_FORMAT,
                    "不是有效的 OpenVoWiFi 备份文件"
                )
            }
        }

        val buf = ByteBuffer.wrap(raw, 0, HEADER_SIZE).order(ByteOrder.BIG_ENDIAN)
        buf.position(4)
        val formatVersion = buf.short.toInt() and 0xFFFF
        val kdfId = buf.get().toInt() and 0xFF
        val cipherId = buf.get().toInt() and 0xFF
        val compressionId = buf.get().toInt() and 0xFF
        val parallelism = buf.get().toInt() and 0xFF
        val tCost = buf.short.toInt() and 0xFFFF
        val mCostKiB = buf.int
        val reserved = buf.int

        if (formatVersion != FORMAT_VERSION_V1) {
            throw BackupException(
                BackupException.ErrorCode.UNSUPPORTED_VERSION,
                "不支持的备份文件格式版本: v$formatVersion"
            )
        }
        if (kdfId != KDF_ARGON2ID_V13 || cipherId != CIPHER_AES_256_GCM ||
            (compressionId != COMPRESSION_NONE && compressionId != COMPRESSION_GZIP)
        ) {
            throw BackupException(
                BackupException.ErrorCode.UNSUPPORTED_VERSION,
                "不支持的备份加密算法或压缩格式"
            )
        }
        if (reserved != 0) {
            throw BackupException(
                BackupException.ErrorCode.INVALID_FORMAT,
                "备份文件头保留字段异常"
            )
        }

        val params = Argon2Params(
            mCostKiB = mCostKiB,
            tCost = tCost,
            parallelism = parallelism
        )
        if (!params.isWithinSafeBounds()) {
            throw BackupException(
                BackupException.ErrorCode.INVALID_FORMAT,
                "备份文件 Argon2 参数超出安全范围"
            )
        }

        val salt = ByteArray(SALT_BYTES)
        buf.get(salt)
        val iv = ByteArray(IV_BYTES)
        buf.get(iv)

        return BackupEnvelopeHeader(
            formatVersion = formatVersion,
            kdfId = kdfId,
            cipherId = cipherId,
            compressionId = compressionId,
            argon2Params = params,
            salt = salt,
            iv = iv
        )
    }

    fun encrypt(
        plaintext: ByteArray,
        password: CharArray,
        params: Argon2Params = Argon2Params(),
        compress: Boolean = true
    ): ByteArray {
        if (password.isEmpty()) {
            throw BackupException(BackupException.ErrorCode.INVALID_FORMAT, "加密密码不能为空")
        }
        if (!params.isWithinSafeBounds()) {
            throw BackupException(BackupException.ErrorCode.INVALID_FORMAT, "Argon2 参数超出安全范围")
        }

        val compressionId = if (compress) COMPRESSION_GZIP else COMPRESSION_NONE
        val bodyBytes = if (compress) gzipCompress(plaintext) else plaintext

        val salt = ByteArray(SALT_BYTES).also { secureRandom.nextBytes(it) }
        val iv = ByteArray(IV_BYTES).also { secureRandom.nextBytes(it) }
        val header = buildHeader(compressionId, params, salt, iv)

        val passwordUtf8 = encodePasswordUtf8(password)
        var derivedKey: ByteArray? = null
        try {
            derivedKey = keyDeriver.deriveKey(passwordUtf8, salt, params)
            if (derivedKey.size != AES_KEY_BYTES) {
                throw BackupException(
                    BackupException.ErrorCode.IO_ERROR,
                    "密钥派生长度异常: ${derivedKey.size}"
                )
            }

            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(derivedKey, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, iv)
            )
            cipher.updateAAD(header)
            val ciphertextWithTag = cipher.doFinal(bodyBytes)

            val output = ByteArray(HEADER_SIZE + ciphertextWithTag.size)
            System.arraycopy(header, 0, output, 0, HEADER_SIZE)
            System.arraycopy(ciphertextWithTag, 0, output, HEADER_SIZE, ciphertextWithTag.size)
            return output
        } catch (e: BackupException) {
            throw e
        } catch (e: Throwable) {
            throw BackupException(BackupException.ErrorCode.IO_ERROR, "加密失败: ${e.message}", e)
        } finally {
            Arrays.fill(passwordUtf8, 0)
            derivedKey?.let { Arrays.fill(it, 0) }
        }
    }

    fun decrypt(encrypted: ByteArray, password: CharArray): ByteArray {
        if (password.isEmpty()) {
            throw BackupException(
                BackupException.ErrorCode.WRONG_PASSWORD_OR_CORRUPTED,
                "解密密码不能为空"
            )
        }
        val header = validateHeader(encrypted)
        val headerBytes = encrypted.copyOfRange(0, HEADER_SIZE)
        val passwordUtf8 = encodePasswordUtf8(password)
        var derivedKey: ByteArray? = null
        try {
            derivedKey = keyDeriver.deriveKey(passwordUtf8, header.salt, header.argon2Params)
            if (derivedKey.size != AES_KEY_BYTES) {
                throw BackupException(
                    BackupException.ErrorCode.IO_ERROR,
                    "密钥派生长度异常: ${derivedKey.size}"
                )
            }

            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(derivedKey, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, header.iv)
            )
            cipher.updateAAD(headerBytes)
            val decryptedBody = cipher.doFinal(encrypted, HEADER_SIZE, encrypted.size - HEADER_SIZE)
            return when (header.compressionId) {
                COMPRESSION_GZIP -> gzipDecompress(decryptedBody)
                COMPRESSION_NONE -> {
                    if (decryptedBody.size > MAX_DECOMPRESSED_BYTES) {
                        throw BackupException(
                            BackupException.ErrorCode.PAYLOAD_TOO_LARGE,
                            "备份内容体积超过 50 MB 限制"
                        )
                    }
                    decryptedBody
                }
                else -> throw BackupException(
                    BackupException.ErrorCode.UNSUPPORTED_VERSION,
                    "不支持的压缩格式"
                )
            }
        } catch (e: BackupException) {
            throw e
        } catch (e: AEADBadTagException) {
            throw BackupException(
                BackupException.ErrorCode.WRONG_PASSWORD_OR_CORRUPTED,
                "密码错误或备份文件已损坏",
                e
            )
        } catch (e: Throwable) {
            throw BackupException(
                BackupException.ErrorCode.WRONG_PASSWORD_OR_CORRUPTED,
                "解密失败: ${e.message}",
                e
            )
        } finally {
            Arrays.fill(passwordUtf8, 0)
            derivedKey?.let { Arrays.fill(it, 0) }
        }
    }

    private fun buildHeader(
        compressionId: Int,
        params: Argon2Params,
        salt: ByteArray,
        iv: ByteArray
    ): ByteArray {
        val header = ByteArray(HEADER_SIZE)
        val buf = ByteBuffer.wrap(header).order(ByteOrder.BIG_ENDIAN)
        buf.put(MAGIC)
        buf.putShort(FORMAT_VERSION_V1.toShort())
        buf.put(KDF_ARGON2ID_V13.toByte())
        buf.put(CIPHER_AES_256_GCM.toByte())
        buf.put(compressionId.toByte())
        buf.put(params.parallelism.toByte())
        buf.putShort(params.tCost.toShort())
        buf.putInt(params.mCostKiB)
        buf.putInt(0) // reserved
        buf.put(salt)
        buf.put(iv)
        return header
    }

    private fun encodePasswordUtf8(password: CharArray): ByteArray {
        val encoder = Charsets.UTF_8.newEncoder()
            .onMalformedInput(CodingErrorAction.REPLACE)
            .onUnmappableCharacter(CodingErrorAction.REPLACE)
        val byteBuf = encoder.encode(CharBuffer.wrap(password))
        val out = ByteArray(byteBuf.remaining())
        byteBuf.get(out)
        if (byteBuf.hasArray()) {
            Arrays.fill(byteBuf.array(), 0)
        }
        return out
    }

    private fun gzipCompress(data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { gzip ->
            gzip.write(data)
        }
        return out.toByteArray()
    }

    private fun gzipDecompress(data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        GZIPInputStream(ByteArrayInputStream(data)).use { gzip ->
            while (true) {
                val read = gzip.read(buffer)
                if (read < 0) break
                total += read
                if (total > MAX_DECOMPRESSED_BYTES) {
                    throw BackupException(
                        BackupException.ErrorCode.PAYLOAD_TOO_LARGE,
                        "解压后备份体积超过 50 MB 限制"
                    )
                }
                out.write(buffer, 0, read)
            }
        }
        return out.toByteArray()
    }
}
