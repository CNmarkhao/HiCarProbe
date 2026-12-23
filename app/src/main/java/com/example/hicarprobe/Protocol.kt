package com.example.hicarprobe

import java.io.ByteArrayOutputStream

/**
 * HiCar nearby 控制通道协议（手机/发送端视角），实现依据开源项目 OpenHC / HiPlay
 * 公开的协议描述与测试向量独立编写；不包含任何厂商密钥材料。
 *
 * 帧格式: 7F | EA(外层类型) | EA(标志) EA(标志值长度) 标志值 | EA(载荷长度) | 载荷 | CRC16 低 | CRC16 高
 *   明文帧标志=0、无标志值 -> 80 80
 *   加密帧标志为奇数，标志值 = TLV(1, 8字节种子)
 * EA: 每字节低7位载值、低位组在前，最高位=1 的字节为终止字节 (0->80, 1->81, 128->00 81)
 * CRC: CRC-16/ARC (poly 0x8005 反射 0xA001, init 0)，覆盖 7F..载荷末尾，小端放帧尾
 * TLV: EA(tag) EA(长度) 值
 *
 * 通道管理层外层类型=0，tag 奇数=请求、偶数=应答:
 *   1/2 版本(小端; 真华为手机发 5, 车机自报 2)
 *   3/4 摘要(手机发 12 位大写十六进制 + 结尾 NUL) / deviceId 文本
 *   5/6 加密开关(首字节 0=明文, 非0=加密; 收到后立即切换)
 *   7/8 蓝牙地址文本
 *   15  connectId(6位十进制文本, 车机连接建立后先发明文帧, 收到方不处理)
 */
object Protocol {
    const val OUTER_CHANNEL_MGMT = 0
    const val PHONE_VERSION = 5

    fun ea(value: Int): ByteArray {
        require(value in 0..0x0FFF_FFFF)
        val out = ByteArrayOutputStream()
        var rest = value
        while (true) {
            val group = rest and 0x7F
            rest = rest ushr 7
            if (rest == 0) {
                out.write(group or 0x80)
                break
            }
            out.write(group)
        }
        return out.toByteArray()
    }

    /** 返回 (值, 占用字节数)；数据不足返回 null；4字节无终止位抛 IllegalArgumentException */
    fun decodeEa(data: ByteArray, offset: Int, limit: Int): Pair<Int, Int>? {
        var value = 0
        for (i in 0 until 4) {
            val pos = offset + i
            if (pos >= limit) return null
            val b = data[pos].toInt() and 0xFF
            value = value or ((b and 0x7F) shl (7 * i))
            if (b and 0x80 != 0) return value to (i + 1)
        }
        throw IllegalArgumentException("EA 连续4字节无终止位 @${offset}")
    }

    private val CRC_TABLE = IntArray(256) { n ->
        var crc = n
        repeat(8) { crc = if (crc and 1 != 0) (crc ushr 1) xor 0xA001 else crc ushr 1 }
        crc
    }

    fun crc16Arc(data: ByteArray, offset: Int = 0, length: Int = data.size - offset): Int {
        var crc = 0
        for (i in offset until offset + length) {
            crc = (crc ushr 8) xor CRC_TABLE[(crc xor data[i].toInt()) and 0xFF]
        }
        return crc
    }

    fun tlv(tag: Int, value: ByteArray = ByteArray(0)): ByteArray =
        ea(tag) + ea(value.size) + value

    fun plainFrame(outerType: Int, payload: ByteArray): ByteArray {
        val body = ByteArrayOutputStream().apply {
            write(0x7F)
            write(ea(outerType))
            write(ea(0))          // 标志=0 明文
            write(ea(0))          // 标志值长度=0
            write(ea(payload.size))
            write(payload)
        }.toByteArray()
        val crc = crc16Arc(body)
        return body + byteArrayOf((crc and 0xFF).toByte(), ((crc ushr 8) and 0xFF).toByte())
    }

    /**
     * 手机侧握手首帧（明文）: TLV1{05} TLV3{12位大写十六进制摘要 + NUL} TLV5{00=不加密}
     * 真华为手机 TLV5 发 02(开加密) 且另带含义未知的 TLV16/TLV18；探测版省略 16/18。
     */
    // ---------- 建 socket 请求/应答 (阶段2: 申请 hicarAuth 子通道) ----------
    // 蓝牙控制通道走消息层外层类型 2; 命令3请求 / 命令4应答, 值格式 (OpenHC SocketMessages):
    //   请求 = EA(通道) EA(业务号) EA(标签长) 标签 EA(协议) [EA(uuid长) uuid]
    //   应答 = EA(状态) EA(端口/通道号) EA(通道) EA(业务号) EA(标签长) 标签 EA(协议) [EA(uuid长) uuid]
    // 蓝牙通道号=2, 认证业务号=19, 标签="hicarAuth", RFCOMM 子通道协议=0。
    const val OUTER_MESSAGE = 2
    const val CHANNEL_BLUETOOTH = 2
    const val BUSINESS_AUTH = 19
    const val TAG_AUTH = "hicarAuth"

    fun socketCreateRequestFrame(channel: Int, businessId: Int, tag: String, protocol: Int): ByteArray {
        val tagBytes = tag.toByteArray(Charsets.UTF_8)
        val value = ea(channel) + ea(businessId) + ea(tagBytes.size) + tagBytes + ea(protocol)
        return plainFrame(OUTER_MESSAGE, tlv(3, value))
    }

    class SocketResponse(
        val status: Int, val portOrChannel: Int, val channel: Int,
        val businessId: Int, val tag: String, val protocol: Int, val uuid: ByteArray?,
    ) {
        fun describe(): String =
            "状态=$status(${if (status == 0) "接受" else "拒绝"}) 端口/通道号=$portOrChannel " +
                "通道=$channel 业务=$businessId 标签=\"$tag\" 协议=$protocol " +
                "uuid=${uuid?.toHex() ?: "无"}"
    }

    /** 解析命令4应答的 TLV 值; 格式不对抛 IllegalArgumentException。 */
    fun parseSocketResponse(value: ByteArray): SocketResponse {
        var off = 0
        fun nextEa(what: String): Int {
            val (v, n) = decodeEa(value, off, value.size)
                ?: throw IllegalArgumentException("建socket应答 $what 不完整 @$off")
            off += n
            return v
        }
        fun nextBytes(what: String): ByteArray {
            val len = nextEa("$what 长度")
            if (len > value.size - off)
                throw IllegalArgumentException("建socket应答 $what 声明${len}字节只剩${value.size - off}")
            val b = value.copyOfRange(off, off + len)
            off += len
            return b
        }
        val status = nextEa("状态")
        val port = nextEa("端口/通道号")
        val channel = nextEa("通道")
        val business = nextEa("业务号")
        val tag = String(nextBytes("标签"), Charsets.UTF_8)
        val protocol = nextEa("协议")
        val uuid = if (off < value.size) nextBytes("uuid") else null
        if (off < value.size)
            throw IllegalArgumentException("建socket应答末尾多出 ${value.size - off} 字节")
        return SocketResponse(status, port, channel, business, tag, protocol, uuid)
    }

    fun handshakeFrame(summary12Hex: String): ByteArray {
        require(summary12Hex.length == 12)
        val payload = tlv(1, byteArrayOf(PHONE_VERSION.toByte())) +
            tlv(3, (summary12Hex + "\u0000").toByteArray(Charsets.US_ASCII)) +
            tlv(5, byteArrayOf(0))
        return plainFrame(OUTER_CHANNEL_MGMT, payload)
    }

    class TlvItem(val tag: Int, val value: ByteArray) {
        fun text(): String {
            var end = value.size
            while (end > 0 && value[end - 1].toInt() == 0) end--
            return String(value, 0, end, Charsets.UTF_8)
        }
        fun describe(): String {
            val name = when (tag) {
                1 -> "版本请求"; 2 -> "版本应答"; 3 -> "摘要请求"; 4 -> "deviceId应答"
                5 -> "加密请求"; 6 -> "加密应答"; 7 -> "蓝牙地址请求"; 8 -> "蓝牙地址应答"
                15 -> "connectId"; else -> "未知"
            }
            val v = when (tag) {
                1, 2 -> {
                    var n = 0L
                    for (i in value.indices.reversed()) n = (n shl 8) or (value[i].toLong() and 0xFF)
                    n.toString()
                }
                5, 6 -> if (value.isEmpty()) "(空!)" else if (value[0].toInt() == 0) "0=明文" else "${value[0].toInt() and 0xFF}=加密"
                3, 4, 7, 8, 15 -> "\"${text()}\""
                else -> value.toHex()
            }
            return "TLV$tag($name)=$v"
        }
    }

    fun parseTlvs(payload: ByteArray): List<TlvItem> {
        val out = ArrayList<TlvItem>()
        var off = 0
        while (off < payload.size) {
            val (tag, s1) = decodeEa(payload, off, payload.size)
                ?: throw IllegalArgumentException("TLV tag 不完整 @$off")
            off += s1
            val (len, s2) = decodeEa(payload, off, payload.size)
                ?: throw IllegalArgumentException("TLV 长度不完整 @$off")
            off += s2
            if (len > payload.size - off) throw IllegalArgumentException("TLV${tag} 声明${len}字节只剩${payload.size - off}")
            out.add(TlvItem(tag, payload.copyOfRange(off, off + len)))
            off += len
        }
        return out
    }

    class Frame(
        val raw: ByteArray,
        val outerType: Int,
        val flag: Int,
        val flagValue: ByteArray,
        val payload: ByteArray,
        val crcOk: Boolean,
    ) {
        val encrypted: Boolean get() = flag and 1 == 1
    }

    /** 流式拆帧器: 半帧等待、粘包拆分、坏字节跳过重同步。 */
    class FrameDecoder {
        private var buf = ByteArray(0)
        var discardedBytes = 0
            private set

        fun feed(data: ByteArray): List<Frame> {
            buf += data
            val out = ArrayList<Frame>()
            while (true) {
                // 重同步到 0x7F
                var start = -1
                for (i in buf.indices) if (buf[i].toInt() and 0xFF == 0x7F) { start = i; break }
                if (start < 0) {
                    discardedBytes += buf.size
                    buf = ByteArray(0)
                    break
                }
                if (start > 0) {
                    discardedBytes += start
                    buf = buf.copyOfRange(start, buf.size)
                }
                val frame = tryParse() ?: break
                out.add(frame)
            }
            return out
        }

        private fun tryParse(): Frame? {
            var off = 1
            val outer = try { decodeEa(buf, off, buf.size) } catch (e: Exception) { skipOne(); return tryParse() }
                ?: return null
            off += outer.second
            val flag = try { decodeEa(buf, off, buf.size) } catch (e: Exception) { skipOne(); return tryParse() }
                ?: return null
            off += flag.second
            val flagLen = try { decodeEa(buf, off, buf.size) } catch (e: Exception) { skipOne(); return tryParse() }
                ?: return null
            off += flagLen.second
            if (flagLen.first > 256) { skipOne(); return tryParse() }
            if (buf.size - off < flagLen.first) return null
            val flagValue = buf.copyOfRange(off, off + flagLen.first)
            off += flagLen.first
            val payLen = try { decodeEa(buf, off, buf.size) } catch (e: Exception) { skipOne(); return tryParse() }
                ?: return null
            off += payLen.second
            if (payLen.first > 64 * 1024) { skipOne(); return tryParse() }
            if (buf.size - off < payLen.first + 2) return null
            val payloadEnd = off + payLen.first
            val got = (buf[payloadEnd].toInt() and 0xFF) or ((buf[payloadEnd + 1].toInt() and 0xFF) shl 8)
            val want = crc16Arc(buf, 0, payloadEnd)
            val raw = buf.copyOfRange(0, payloadEnd + 2)
            val payload = buf.copyOfRange(off, payloadEnd)
            buf = buf.copyOfRange(payloadEnd + 2, buf.size)
            return Frame(raw, outer.first, flag.first, flagValue, payload, got == want)
        }

        private fun skipOne() {
            if (buf.isNotEmpty()) {
                discardedBytes++
                buf = buf.copyOfRange(1, buf.size)
            }
        }

        fun buffered(): Int = buf.size
        fun bufferedHex(): String = buf.toHex()
    }
}

fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
fun ByteArray.toHexSpaced(): String = joinToString(" ") { "%02X".format(it) }
