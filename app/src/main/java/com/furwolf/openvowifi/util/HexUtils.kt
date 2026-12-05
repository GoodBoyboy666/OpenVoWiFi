package com.furwolf.openvowifi.util

/**
 * 字节数组与十六进制 / APDU 状态字转换工具
 */
object HexUtils {

    fun hexToBytes(hex: String): ByteArray {
        val clean = hex.replace(" ", "").uppercase()
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) {
            out[i] = clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }

    fun bytesToHex(bytes: ByteArray?): String {
        if (bytes == null) return "null"
        if (bytes.isEmpty()) return "(empty)"
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            sb.append(String.format("%02X", b))
        }
        return sb.toString()
    }

    fun getStatusWord(resp: ByteArray?): String {
        if (resp == null || resp.size < 2) return "N/A"
        return String.format("%02X%02X", resp[resp.size - 2], resp[resp.size - 1])
    }
}
