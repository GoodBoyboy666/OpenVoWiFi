package com.furwolf.openvowifi.data

object PeerNormalizer {
    fun normalize(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return "未知号码"
        // 纯号码去掉空格和横杠，保留字母发件人原样（如 "Vodafone UK"）
        return if (trimmed.all { it.isDigit() || it == '+' || it == '-' || it == ' ' }) {
            trimmed.replace(" ", "").replace("-", "")
        } else {
            trimmed
        }
    }
}
