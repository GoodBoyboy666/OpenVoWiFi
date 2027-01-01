package com.furwolf.openvowifi.data.backup

import com.furwolf.openvowifi.data.VoWiFiConfig

/**
 * 零依赖、无反射的纯 Kotlin RFC 8259 JSON 备份载荷编解码器。
 * 保持 R8 全量裁剪友好，同时可在本地 JVM 单元测试中直接运行。
 */
object BackupJsonCodec {

    private const val MAX_JSON_DEPTH = 32

    fun encode(payload: BackupPayload): ByteArray {
        val sb = StringBuilder(2048)
        sb.append('{')
        appendKey(sb, "schemaVersion").append(payload.schemaVersion)
        sb.append(','); appendKey(sb, "exportedAtMs").append(payload.exportedAtMs)
        sb.append(','); appendKey(sb, "appVersion"); appendJsonString(sb, payload.appVersion)

        payload.config?.let { cfg ->
            sb.append(','); appendKey(sb, "config").append('{')
            appendKey(sb, "epdgOverride"); appendJsonString(sb, cfg.epdgOverride)
            sb.append(','); appendKey(sb, "apn"); appendJsonString(sb, cfg.apn)
            sb.append(','); appendKey(sb, "naiOverride"); appendJsonString(sb, cfg.naiOverride)
            sb.append(','); appendKey(sb, "smscOverride"); appendJsonString(sb, cfg.smscOverride)
            sb.append(','); appendKey(sb, "simSlot").append(cfg.normalizedSimSlot)
            sb.append('}')
        }

        payload.smsMessages?.let { messages ->
            sb.append(','); appendKey(sb, "smsMessages").append('[')
            messages.forEachIndexed { idx, msg ->
                if (idx > 0) sb.append(',')
                sb.append('{')
                appendKey(sb, "peer"); appendJsonString(sb, msg.peer)
                sb.append(','); appendKey(sb, "isOutgoing").append(msg.isOutgoing)
                sb.append(','); appendKey(sb, "body"); appendJsonString(sb, msg.body)
                sb.append(','); appendKey(sb, "timestampMs").append(msg.timestampMs)
                sb.append(','); appendKey(sb, "status"); appendJsonString(sb, msg.status)
                sb.append(','); appendKey(sb, "rpMr").append(msg.rpMr)
                sb.append(','); appendKey(sb, "isRead").append(msg.isRead)
                sb.append('}')
            }
            sb.append(']')
        }

        payload.callLogs?.let { logs ->
            sb.append(','); appendKey(sb, "callLogs").append('[')
            logs.forEachIndexed { idx, log ->
                if (idx > 0) sb.append(',')
                sb.append('{')
                appendKey(sb, "peer"); appendJsonString(sb, log.peer)
                sb.append(','); appendKey(sb, "isOutgoing").append(log.isOutgoing)
                sb.append(','); appendKey(sb, "status"); appendJsonString(sb, log.status)
                sb.append(','); appendKey(sb, "durationSec").append(log.durationSec)
                sb.append(','); appendKey(sb, "reason"); appendJsonString(sb, log.reason)
                sb.append(','); appendKey(sb, "timestampMs").append(log.timestampMs)
                sb.append('}')
            }
            sb.append(']')
        }

        sb.append('}')
        return sb.toString().toByteArray(Charsets.UTF_8)
    }

    fun decode(bytes: ByteArray): BackupPayload {
        val text = bytes.toString(Charsets.UTF_8)
        val parser = JsonParser(text)
        val root = parser.parseRootObject()

        val schemaVersion = (root["schemaVersion"] as? Number)?.toInt()
            ?: throw BackupException(BackupException.ErrorCode.INVALID_FORMAT, "备份内容缺少 schemaVersion")
        if (schemaVersion != BackupPayload.CURRENT_SCHEMA_VERSION) {
            throw BackupException(
                BackupException.ErrorCode.UNSUPPORTED_VERSION,
                "不支持的备份数据版本: v$schemaVersion"
            )
        }
        val exportedAtMs = (root["exportedAtMs"] as? Number)?.toLong() ?: 0L
        val appVersion = (root["appVersion"] as? String) ?: ""

        val config = root["config"]?.let { rawCfg ->
            val obj = rawCfg.asJsonObject("config")
            VoWiFiConfig(
                epdgOverride = obj.optionalString("epdgOverride"),
                apn = obj.optionalString("apn", "ims").ifBlank { "ims" },
                naiOverride = obj.optionalString("naiOverride"),
                smscOverride = obj.optionalString("smscOverride"),
                simSlot = VoWiFiConfig.normalizeSimSlot(obj.optionalInt("simSlot", VoWiFiConfig.SIM_SLOT_1))
            )
        }

        val smsMessages = root["smsMessages"]?.let { rawList ->
            val arr = rawList.asJsonArray("smsMessages")
            arr.mapIndexed { index, item ->
                val obj = item.asJsonObject("smsMessages[$index]")
                BackupSmsRecord(
                    peer = obj.requiredString("peer"),
                    isOutgoing = obj.optionalBoolean("isOutgoing", false),
                    body = obj.optionalString("body"),
                    timestampMs = obj.optionalLong("timestampMs", 0L),
                    status = obj.optionalString("status"),
                    rpMr = obj.optionalInt("rpMr", -1),
                    isRead = obj.optionalBoolean("isRead", true)
                )
            }
        }

        val callLogs = root["callLogs"]?.let { rawList ->
            val arr = rawList.asJsonArray("callLogs")
            arr.mapIndexed { index, item ->
                val obj = item.asJsonObject("callLogs[$index]")
                BackupCallLogRecord(
                    peer = obj.requiredString("peer"),
                    isOutgoing = obj.optionalBoolean("isOutgoing", false),
                    status = obj.optionalString("status"),
                    durationSec = obj.optionalInt("durationSec", 0).coerceAtLeast(0),
                    reason = obj.optionalString("reason"),
                    timestampMs = obj.optionalLong("timestampMs", 0L)
                )
            }
        }

        return BackupPayload(
            schemaVersion = schemaVersion,
            exportedAtMs = exportedAtMs,
            appVersion = appVersion,
            smsMessages = smsMessages,
            callLogs = callLogs,
            config = config
        )
    }

    private fun appendKey(sb: StringBuilder, key: String): StringBuilder {
        appendJsonString(sb, key)
        return sb.append(':')
    }

    private fun appendJsonString(sb: StringBuilder, value: String) {
        sb.append('"')
        for (ch in value) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> {
                    if (ch.code < 0x20) {
                        sb.append("\\u")
                        val hex = ch.code.toString(16).padStart(4, '0')
                        sb.append(hex)
                    } else {
                        sb.append(ch)
                    }
                }
            }
        }
        sb.append('"')
    }

    @Suppress("UNCHECKED_CAST")
    private fun Any?.asJsonObject(field: String): Map<String, Any?> =
        (this as? Map<String, Any?>)
            ?: throw BackupException(BackupException.ErrorCode.INVALID_FORMAT, "字段 $field 不是 JSON 对象")

    @Suppress("UNCHECKED_CAST")
    private fun Any?.asJsonArray(field: String): List<Any?> =
        (this as? List<Any?>)
            ?: throw BackupException(BackupException.ErrorCode.INVALID_FORMAT, "字段 $field 不是 JSON 数组")

    private fun Map<String, Any?>.requiredString(key: String): String =
        (this[key] as? String)
            ?: throw BackupException(BackupException.ErrorCode.INVALID_FORMAT, "缺少字符串字段: $key")

    private fun Map<String, Any?>.optionalString(key: String, default: String = ""): String =
        (this[key] as? String) ?: default

    private fun Map<String, Any?>.optionalInt(key: String, default: Int): Int =
        (this[key] as? Number)?.toInt() ?: default

    private fun Map<String, Any?>.optionalLong(key: String, default: Long): Long =
        (this[key] as? Number)?.toLong() ?: default

    private fun Map<String, Any?>.optionalBoolean(key: String, default: Boolean): Boolean =
        (this[key] as? Boolean) ?: default

    private class JsonParser(private val src: String) {
        private var pos = 0

        fun parseRootObject(): Map<String, Any?> {
            skipWhitespace()
            val obj = parseObject(0)
            skipWhitespace()
            if (pos != src.length) {
                fail("JSON 末尾存在多余字符")
            }
            return obj
        }

        private fun parseValue(depth: Int): Any? {
            if (depth > MAX_JSON_DEPTH) fail("JSON 嵌套层数超出限制")
            skipWhitespace()
            if (pos >= src.length) fail("JSON 意外结束")
            return when (val ch = src[pos]) {
                '{' -> parseObject(depth + 1)
                '[' -> parseArray(depth + 1)
                '"' -> parseString()
                't' -> parseLiteral("true", true)
                'f' -> parseLiteral("false", false)
                'n' -> parseLiteral("null", null)
                '-', in '0'..'9' -> parseNumber()
                else -> fail("非法 JSON 字符: '$ch'")
            }
        }

        private fun parseObject(depth: Int): Map<String, Any?> {
            expect('{')
            skipWhitespace()
            val map = LinkedHashMap<String, Any?>()
            if (peek() == '}') {
                pos++
                return map
            }
            while (true) {
                skipWhitespace()
                if (peek() != '"') fail("期望 JSON 对象键名")
                val key = parseString()
                skipWhitespace()
                expect(':')
                val value = parseValue(depth)
                map[key] = value
                skipWhitespace()
                when (peek()) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return map
                    }
                    else -> fail("期望 ',' 或 '}'")
                }
            }
        }

        private fun parseArray(depth: Int): List<Any?> {
            expect('[')
            skipWhitespace()
            val list = ArrayList<Any?>()
            if (peek() == ']') {
                pos++
                return list
            }
            while (true) {
                list.add(parseValue(depth))
                skipWhitespace()
                when (peek()) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return list
                    }
                    else -> fail("期望 ',' 或 ']'")
                }
            }
        }

        private fun parseString(): String {
            expect('"')
            val sb = StringBuilder()
            while (pos < src.length) {
                val ch = src[pos++]
                when {
                    ch == '"' -> return sb.toString()
                    ch == '\\' -> {
                        if (pos >= src.length) fail("字符串转义不完整")
                        when (val esc = src[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > src.length) fail("\\u 转义长度不足")
                                val hex = src.substring(pos, pos + 4)
                                val code = hex.toIntOrNull(16) ?: fail("非法 \\u 转义: $hex")
                                sb.append(code.toChar())
                                pos += 4
                            }
                            else -> fail("不支持的转义字符: \\$esc")
                        }
                    }
                    ch.code < 0x20 -> fail("字符串包含未转义控制字符")
                    else -> sb.append(ch)
                }
            }
            fail("字符串未闭合")
        }

        private fun parseNumber(): Number {
            val start = pos
            if (peek() == '-') pos++
            if (pos >= src.length) fail("数字格式错误")
            if (src[pos] == '0') {
                pos++
            } else if (src[pos] in '1'..'9') {
                while (pos < src.length && src[pos] in '0'..'9') pos++
            } else {
                fail("数字格式错误")
            }
            var isFloat = false
            if (pos < src.length && src[pos] == '.') {
                isFloat = true
                pos++
                if (pos >= src.length || src[pos] !in '0'..'9') fail("小数部分缺少数字")
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            if (pos < src.length && (src[pos] == 'e' || src[pos] == 'E')) {
                isFloat = true
                pos++
                if (pos < src.length && (src[pos] == '+' || src[pos] == '-')) pos++
                if (pos >= src.length || src[pos] !in '0'..'9') fail("指数部分缺少数字")
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            val token = src.substring(start, pos)
            return if (isFloat) {
                token.toDoubleOrNull() ?: fail("非法浮点数: $token")
            } else {
                token.toLongOrNull() ?: token.toDoubleOrNull() ?: fail("非法整数: $token")
            }
        }

        private fun <T> parseLiteral(expected: String, value: T): T {
            if (!src.startsWith(expected, pos)) fail("期望 $expected")
            pos += expected.length
            return value
        }

        private fun expect(ch: Char) {
            if (pos >= src.length || src[pos] != ch) fail("期望字符 '$ch'")
            pos++
        }

        private fun peek(): Char? = if (pos < src.length) src[pos] else null

        private fun skipWhitespace() {
            while (pos < src.length) {
                when (src[pos]) {
                    ' ', '\t', '\r', '\n' -> pos++
                    else -> return
                }
            }
        }

        private fun fail(reason: String): Nothing {
            throw BackupException(
                BackupException.ErrorCode.INVALID_FORMAT,
                "备份数据解析失败（位置 $pos）：$reason"
            )
        }
    }
}
