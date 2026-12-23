package com.example.hicarprobe

/**
 * 极简 JSON 解析/输出，只覆盖认证消息需要的类型：
 * 对象 -> LinkedHashMap<String, Any?>，数组 -> List<Any?>，字符串 -> String，
 * 数字 -> Double，布尔 -> Boolean，null -> null。
 * 避免依赖 org.json（JVM 自检环境没有）与第三方序列化库。
 */
object MiniJson {
    fun parseObject(text: String): Map<String, Any?> {
        val parser = Parser(text)
        parser.skipWs()
        val value = parser.parseValue()
        parser.skipWs()
        if (!parser.atEnd()) throw IllegalArgumentException("JSON 尾部有多余内容 @${parser.pos}")
        @Suppress("UNCHECKED_CAST")
        return value as? Map<String, Any?>
            ?: throw IllegalArgumentException("JSON 顶层不是对象")
    }

    fun quote(value: String): String {
        val sb = StringBuilder()
        sb.append('"')
        for (c in value) {
            when (c) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                else -> if (c.code < 0x20) sb.append("\\u%04x".format(c.code)) else sb.append(c)
            }
        }
        sb.append('"')
        return sb.toString()
    }

    private class Parser(private val text: String) {
        var pos = 0
            private set

        fun atEnd(): Boolean = pos >= text.length

        fun skipWs() {
            while (pos < text.length && text[pos] in " \t\n\r") pos++
        }

        fun parseValue(): Any? {
            if (pos >= text.length) throw IllegalArgumentException("JSON 意外结束")
            return when (text[pos]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> expectLiteral("true", true)
                'f' -> expectLiteral("false", false)
                'n' -> expectLiteral("null", null)
                else -> parseNumber()
            }
        }

        private fun expectLiteral(word: String, value: Any?): Any? {
            if (!text.startsWith(word, pos)) throw IllegalArgumentException("JSON 字面量非法 @$pos")
            pos += word.length
            return value
        }

        private fun parseObject(): Map<String, Any?> {
            pos++ // {
            val out = LinkedHashMap<String, Any?>()
            skipWs()
            if (pos < text.length && text[pos] == '}') { pos++; return out }
            while (true) {
                skipWs()
                if (pos >= text.length || text[pos] != '"')
                    throw IllegalArgumentException("JSON 对象键必须是字符串 @$pos")
                val key = parseString()
                skipWs()
                if (pos >= text.length || text[pos] != ':')
                    throw IllegalArgumentException("JSON 对象缺冒号 @$pos")
                pos++
                skipWs()
                out[key] = parseValue()
                skipWs()
                if (pos >= text.length) throw IllegalArgumentException("JSON 对象未闭合")
                when (text[pos]) {
                    ',' -> pos++
                    '}' -> { pos++; return out }
                    else -> throw IllegalArgumentException("JSON 对象分隔符非法 @$pos")
                }
            }
        }

        private fun parseArray(): List<Any?> {
            pos++ // [
            val out = ArrayList<Any?>()
            skipWs()
            if (pos < text.length && text[pos] == ']') { pos++; return out }
            while (true) {
                skipWs()
                out.add(parseValue())
                skipWs()
                if (pos >= text.length) throw IllegalArgumentException("JSON 数组未闭合")
                when (text[pos]) {
                    ',' -> pos++
                    ']' -> { pos++; return out }
                    else -> throw IllegalArgumentException("JSON 数组分隔符非法 @$pos")
                }
            }
        }

        private fun parseString(): String {
            pos++ // "
            val sb = StringBuilder()
            while (true) {
                if (pos >= text.length) throw IllegalArgumentException("JSON 字符串未闭合")
                val c = text[pos++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (pos >= text.length) throw IllegalArgumentException("JSON 转义未闭合")
                        when (val e = text[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > text.length)
                                    throw IllegalArgumentException("JSON \\u 转义不完整")
                                val hex = text.substring(pos, pos + 4)
                                pos += 4
                                sb.append(hex.toIntOrNull(16)?.toChar()
                                    ?: throw IllegalArgumentException("JSON \\u 转义非法: $hex"))
                            }
                            else -> throw IllegalArgumentException("JSON 转义非法: \\$e")
                        }
                    }
                    else -> sb.append(c)
                }
            }
        }

        private fun parseNumber(): Double {
            val start = pos
            while (pos < text.length && text[pos] in "-+0123456789.eE") pos++
            if (start == pos) throw IllegalArgumentException("JSON 值非法 @$pos")
            return text.substring(start, pos).toDoubleOrNull()
                ?: throw IllegalArgumentException("JSON 数字非法: ${text.substring(start, pos)}")
        }
    }
}

/** 认证 JSON 字段读取小工具（字段名不区分大小写，与 deviceauth_lite 原库一致）。 */
object JsonFields {
    fun field(obj: Map<String, Any?>, name: String): Any? {
        for ((k, v) in obj) if (k.equals(name, ignoreCase = true)) return v
        return null
    }

    fun int(obj: Map<String, Any?>, name: String): Int? {
        val v = field(obj, name) as? Double ?: return null
        return when {
            v.isNaN() -> null
            v >= Int.MAX_VALUE -> Int.MAX_VALUE
            v <= Int.MIN_VALUE -> Int.MIN_VALUE
            else -> v.toInt()
        }
    }

    fun string(obj: Map<String, Any?>, name: String): String? = field(obj, name) as? String

    @Suppress("UNCHECKED_CAST")
    fun obj(obj: Map<String, Any?>, name: String): Map<String, Any?>? =
        field(obj, name) as? Map<String, Any?>

    fun hex(obj: Map<String, Any?>, name: String, maxBytes: Int): ByteArray? {
        val text = string(obj, name) ?: return null
        return decodeHex(text, maxBytes)
    }

    fun decodeHex(text: String, maxBytes: Int): ByteArray? {
        if (text.length % 2 != 0 || text.length / 2 > maxBytes) return null
        val out = ByteArray(text.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(text[i * 2], 16)
            val lo = Character.digit(text[i * 2 + 1], 16)
            if (hi < 0 || lo < 0 || text[i * 2].code > 0x7F || text[i * 2 + 1].code > 0x7F) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}

fun ByteArray.toHexUpper(): String = joinToString("") { "%02X".format(it) }
