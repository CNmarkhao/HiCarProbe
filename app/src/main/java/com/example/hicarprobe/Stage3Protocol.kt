package com.example.hicarprobe

import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * 阶段3 纯协议编解码（无 Android 依赖，可 JVM 自检）。
 * 依据 OpenHC core/nearby（DataChannel.kt / WifiConnectionInfo.kt / SocketMessages.kt）、
 * core/dmsdp（Framing.kt / DmsdpSession.kt / DeviceMessageHandler.kt / AesCtr）、
 * core/hisight/control/RtspTemplates.kt 的公开协议描述独立编写；不含厂商密钥。
 * OpenHC 是车机接收端，以下手机侧报文为镜像推断，日志会记录车机实际应答以便修正。
 */
object Stage3Protocol {
    const val OUTER_RESOURCE = 4          // 资源层（WiFi 控制通道建 socket / 蓝牙数据通道协商）
    const val OUTER_WIFI_LINK = 33        // WiFi 组网层
    const val CHANNEL_WIFI = 3
    const val BUSINESS_DMSDP = 20
    const val TAG_DMSDP = "DMSDP"
    const val PROTOCOL_TCP = 1

    // ---------- 数据通道协商（蓝牙控制通道，资源层外层类型 4） ----------
    // 命令1 请求（手机->车机）: TLV(1, EA(数据通道=3) TLV(3, 能力串))
    // 能力串: 一串 EA(tag) EA(值)（无长度字段）; tag1组主 tag2组成员 tag3支持2.4G tag4支持5G
    //         tag5 5G信道位图 tag6双频 tag7当前WiFi频率MHz
    // 命令2 应答（车机->手机）: TLV(2, EA(通道) EA(结果:1接受/2忙/255无通道) [TLV(3, 角色1字节‖EA(频率))])
    // 命令7 结果（手机->车机）: TLV(7, EA(通道) EA(结果) [TLV(3, 角色1字节‖EA(频率))])
    val CHANNELS_5G = listOf(36, 40, 44, 48, 149, 153, 157, 161, 165)

    /** 能力串照抄 OpenHC 记录的实车样本 (Mate 70 认证后发出, 含未知tag):
     *  1=1组主 2=1组成员 3=1(2.4G) 4=1(5G) 6=1双频 12=8191 5=511(9信道) 7=0 9=0 11=0 10=0 17=1 18=0。
     *  未知tag是否被真车校验未知, 照抄实车样本最易通过协商。 */
    fun wifiCapability(): ByteArray =
        hexBytes("818182818381848186818c7fbf857f83878089808b808a8091819280")

    fun hexBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    fun dataChannelRequestFrame(): ByteArray {
        val value = Protocol.ea(CHANNEL_WIFI) + Protocol.tlv(3, wifiCapability())
        return Protocol.plainFrame(OUTER_RESOURCE, Protocol.tlv(1, value))
    }

    /** 能力串变体（探针矩阵，等待期重协商试探用）：
     *  0=基线 Mate70 样本；1=只声明组成员(tag1组主=0)；2=极简(仅 tag2/3/4/6/5/7 已知项，
     *  去未知 tag 9/10/11/12/17/18)；3=组主+成员但 5G 信道位图全开(tag5=511 同基线,
     *  tag7 填当前频率由调用方无法注入故同基线, 仅 tag12 改 0)。
     *  吉利车机若因能力串 tag 缺失/多余而只建 DMSDP 不启动投屏，重协商档可区分。 */
    fun wifiCapabilityVariant(kind: Int): ByteArray = when (kind) {
        1 -> hexBytes("818082818381848186818c7fbf857f83878089808b808a8091819280")
        2 -> hexBytes("81818281838184818681857f838780")
        3 -> hexBytes("818182818381848186818c80857f83878089808b808a8091819280")
        else -> wifiCapability()
    }

    fun dataChannelRequestFrameVariant(kind: Int): ByteArray {
        val value = Protocol.ea(CHANNEL_WIFI) + Protocol.tlv(3, wifiCapabilityVariant(kind))
        return Protocol.plainFrame(OUTER_RESOURCE, Protocol.tlv(1, value))
    }

    class DataChannelResponse(val channel: Int, val result: Int, val carRole: Int?, val frequencyMhz: Int?) {
        fun describe(): String =
            "通道=$channel 结果=$result(${when (result) { 1 -> "接受"; 2 -> "忙"; 255 -> "无可用通道"; else -> "未知" }})" +
                " 车机角色=${carRole ?: "无"}(1=组主 2=组成员) 频率=${frequencyMhz ?: "无"}MHz"
    }

    /** 解析命令2 的 TLV 值。 */
    fun parseDataChannelResponse(value: ByteArray): DataChannelResponse {
        var off = 0
        fun nextEa(what: String): Int {
            val (v, n) = Protocol.decodeEa(value, off, value.size)
                ?: throw IllegalArgumentException("数据通道应答 $what 不完整 @$off")
            off += n; return v
        }
        val channel = nextEa("通道")
        val result = nextEa("结果")
        var role: Int? = null
        var freq: Int? = null
        if (off < value.size) {
            for (t in Protocol.parseTlvs(value.copyOfRange(off, value.size))) {
                if (t.tag == 3 && t.value.isNotEmpty()) {
                    role = t.value[0].toInt() and 0xFF
                    if (t.value.size > 1) {
                        freq = Protocol.decodeEa(t.value, 1, t.value.size)?.first
                    }
                }
            }
        }
        return DataChannelResponse(channel, result, role, freq)
    }

    /** 命令7 结果确认：手机角色=2 组成员，频率照抄车机应答。 */
    fun dataChannelResultFrame(frequencyMhz: Int): ByteArray {
        val detail = byteArrayOf(2) + Protocol.ea(frequencyMhz)
        val value = Protocol.ea(CHANNEL_WIFI) + Protocol.ea(1) + Protocol.tlv(3, detail)
        return Protocol.plainFrame(OUTER_RESOURCE, Protocol.tlv(7, value))
    }

    // ---------- WiFi 组网层（外层类型 33） ----------
    // tag1 车机->手机 空（要手机 WiFi MAC）; tag2 手机->车机 MAC文本或"busy";
    // tag3 车机->手机 连接串; tag5 断开请求 tag6 断开应答（空）
    fun wifiMacReplyFrame(macLowercase: String): ByteArray =
        Protocol.plainFrame(OUTER_WIFI_LINK, Protocol.tlv(2, macLowercase.toByteArray(Charsets.US_ASCII)))

    fun wifiDisconnectAckFrame(): ByteArray =
        Protocol.plainFrame(OUTER_WIFI_LINK, Protocol.tlv(6))

    // ---------- 连接串 ----------
    // 热点: <手机IP>##<SSID>\n<BSSID>\n<密码>\n<频率>\n1##version:3##<端口>##<信道>##hicarApIp:<车机IP>
    // 直连: <手机IP>##<组名>\n<组主MAC>\n<密码>\n<频率>##version:3##<端口>##hicarApIp:<车机IP>
    class WifiConnInfo(
        val hotspot: Boolean,
        val phoneIp: String,
        val ssid: String,
        val bssid: String,
        val passphrase: String,
        val frequencyMhz: Int,
        val port: Int,
        val channel: Int?,
        val carIp: String,
    ) {
        /** 日志用：密码只报长度，不落明文。 */
        fun describe(): String =
            "模式=${if (hotspot) "热点" else "直连组"} SSID=\"$ssid\" BSSID=$bssid 密码长度=${passphrase.length} " +
                "频率=${frequencyMhz}MHz 信道=${channel ?: "无"} 车机=$carIp:$port 建议手机IP=$phoneIp"
    }

    fun parseWifiConnectionInfo(text: String): WifiConnInfo {
        val parts = text.split("##")
        val hotspot = when (parts.size) {
            6 -> true
            5 -> false
            else -> throw IllegalArgumentException("连接串应有5段(直连)或6段(热点)，实际${parts.size}段: $text")
        }
        val lines = parts[1].split('\n')
        val expected = if (hotspot) 5 else 4
        if (lines.size != expected)
            throw IllegalArgumentException("连接串网络段应有${expected}行，实际${lines.size}行")
        if (hotspot && lines[4] != "1")
            throw IllegalArgumentException("热点连接串缺少加入标记 \\n1，实际='${lines[4]}'")
        if (parts[2] != "version:3")
            throw IllegalArgumentException("连接串版本段不是 version:3，实际='${parts[2]}'")
        val last = parts.last()
        if (!last.startsWith("hicarApIp:"))
            throw IllegalArgumentException("连接串末段不是 hicarApIp:，实际='$last'")
        fun decimal(s: String, what: String): Int =
            s.toIntOrNull() ?: throw IllegalArgumentException("连接串 $what 不是十进制数: '$s'")
        // SSID 反转义: \\ 还原为 \; 去首尾引号
        var ssid = lines[0].replace("\\\\", "\\")
        if (ssid.length >= 2 && ssid.startsWith("\"") && ssid.endsWith("\""))
            ssid = ssid.substring(1, ssid.length - 1)
        return WifiConnInfo(
            hotspot = hotspot,
            phoneIp = parts[0],
            ssid = ssid,
            bssid = lines[1].lowercase(),
            passphrase = lines[2],
            frequencyMhz = decimal(lines[3], "频率"),
            port = decimal(parts[3], "端口"),
            channel = if (hotspot) decimal(parts[4], "信道号") else null,
            carIp = last.substring("hicarApIp:".length),
        )
    }

    // ---------- WiFi 控制通道握手 ----------
    // 车机是发起方: 先发明文 connectId + TLV1{02} TLV3{deviceId} TLV5{01=开加密}。
    // 手机发两帧: 首包 TLV1{05} TLV3{摘要+NUL} TLV5{00}; 车机应答 TLV2/TLV4/TLV6 后,
    // 手机再回应车机发起帧 TLV2{05} TLV4{摘要+NUL} TLV6{00} (据 OpenHC 测试假手机脚本)
    /** 手机首包 (与蓝牙阶段同格式): TLV1{05} TLV3{摘要+NUL} TLV5{00=明文}。 */
    fun wifiHandshakeRequestFrame(summary12Hex: String): ByteArray =
        Protocol.handshakeFrame(summary12Hex)

    /** 回应车机发起帧: TLV2{05} TLV4{摘要+NUL} TLV6{00=拒绝加密/明文}。 */
    fun wifiHandshakeReplyFrame(summary12Hex: String): ByteArray {
        val payload = Protocol.tlv(2, byteArrayOf(Protocol.PHONE_VERSION.toByte())) +
            Protocol.tlv(4, (summary12Hex + "\u0000").toByteArray(Charsets.US_ASCII)) +
            Protocol.tlv(6, byteArrayOf(0))
        return Protocol.plainFrame(Protocol.OUTER_CHANNEL_MGMT, payload)
    }

    /** 业务20 建 socket 请求（WiFi 控制通道走资源层外层4，通道=3，协议=1 TCP）。 */
    fun dmsdpSocketRequestFrame(): ByteArray {
        val tagBytes = TAG_DMSDP.toByteArray(Charsets.UTF_8)
        val value = Protocol.ea(CHANNEL_WIFI) + Protocol.ea(BUSINESS_DMSDP) +
            Protocol.ea(tagBytes.size) + tagBytes + Protocol.ea(PROTOCOL_TCP)
        return Protocol.plainFrame(OUTER_RESOURCE, Protocol.tlv(3, value))
    }

    // ---------- DMSDP 业务20 首轮协商 ----------
    // 帧: 7F ‖ EA(module=1) ‖ EA(载荷长) ‖ 载荷 ‖ CRC16-ARC小端; 手机首轮载荷=16字节全0;
    // 车机应答载荷: 结果(1B,0成功) ‖ 控制端口(BE16) ‖ 13个0
    fun dmsdpNegotiationRequest(): ByteArray = sessionFrame(1, ByteArray(16))

    fun sessionFrame(module: Int, payload: ByteArray): ByteArray {
        val body = ByteArrayOutputStream().apply {
            write(0x7F); write(Protocol.ea(module)); write(Protocol.ea(payload.size)); write(payload)
        }.toByteArray()
        val crc = Protocol.crc16Arc(body)
        return body + byteArrayOf((crc and 0xFF).toByte(), ((crc ushr 8) and 0xFF).toByte())
    }

    class SessionFrame(val module: Int, val payload: ByteArray)

    class SessionFrameDecoder {
        private var buf = ByteArray(0)
        fun feed(data: ByteArray): List<SessionFrame> {
            buf += data
            val out = ArrayList<SessionFrame>()
            while (true) {
                if (buf.isEmpty()) break
                if (buf[0].toInt() and 0xFF != 0x7F)
                    throw IllegalArgumentException("DMSDP会话帧首字节不是0x7F: ${buf.copyOf(minOf(16, buf.size)).toHexSpaced()}")
                val module = Protocol.decodeEa(buf, 1, buf.size) ?: break
                val length = Protocol.decodeEa(buf, 1 + module.second, buf.size) ?: break
                if (length.first > 10240)
                    throw IllegalArgumentException("DMSDP会话帧载荷${length.first}字节超上限")
                val payloadStart = 1 + module.second + length.second
                val payloadEnd = payloadStart + length.first
                if (buf.size < payloadEnd + 2) break
                val got = (buf[payloadEnd].toInt() and 0xFF) or ((buf[payloadEnd + 1].toInt() and 0xFF) shl 8)
                val want = Protocol.crc16Arc(buf, 0, payloadEnd)
                if (got != want) throw IllegalArgumentException("DMSDP会话帧CRC不符 got=$got want=$want")
                out.add(SessionFrame(module.first, buf.copyOfRange(payloadStart, payloadEnd)))
                buf = buf.copyOfRange(payloadEnd + 2, buf.size)
            }
            return out
        }
    }

    /** 解析车机首轮协商应答，返回控制端口。 */
    fun parseNegotiationReply(payload: ByteArray): Int {
        if (payload.size != 16)
            throw IllegalArgumentException("DMSDP协商应答载荷应16字节，实际${payload.size}: ${payload.toHexSpaced()}")
        if (payload[0].toInt() != 0)
            throw IllegalArgumentException("DMSDP协商应答结果=${payload[0].toInt() and 0xFF}（非0=失败）载荷=${payload.toHexSpaced()}")
        val port = ((payload[1].toInt() and 0xFF) shl 8) or (payload[2].toInt() and 0xFF)
        if (port !in 1..65535) throw IllegalArgumentException("DMSDP控制端口非法: $port")
        return port
    }

    // ---------- DMSDP 控制连接 ----------
    // 外层帧: 标志(1B: 0x00明文/0xAB加密) ‖ 长度(BE16) ‖ 载荷; 加密载荷=IV16‖AES-128-CTR密文
    const val FLAG_PLAIN = 0x00
    const val FLAG_ENCRYPTED = 0xAB

    fun controlFrame(flag: Int, payload: ByteArray): ByteArray {
        require(payload.isNotEmpty() && payload.size <= 0xFFFF)
        val out = ByteArray(3 + payload.size)
        out[0] = flag.toByte()
        out[1] = (payload.size ushr 8).toByte()
        out[2] = payload.size.toByte()
        System.arraycopy(payload, 0, out, 3, payload.size)
        return out
    }

    class ControlFrame(val encrypted: Boolean, val payload: ByteArray)

    class ControlFrameDecoder {
        private var buf = ByteArray(0)
        fun feed(data: ByteArray): List<ControlFrame> {
            buf += data
            val out = ArrayList<ControlFrame>()
            while (buf.size >= 3) {
                val flag = buf[0].toInt() and 0xFF
                if (flag != FLAG_PLAIN && flag != FLAG_ENCRYPTED)
                    throw IllegalArgumentException("DMSDP控制帧标志0x${flag.toString(16)}不认识，原始=${buf.copyOf(minOf(32, buf.size)).toHexSpaced()}")
                val length = ((buf[1].toInt() and 0xFF) shl 8) or (buf[2].toInt() and 0xFF)
                if (length == 0) throw IllegalArgumentException("DMSDP控制帧长度为0")
                if (buf.size < 3 + length) break
                out.add(ControlFrame(flag == FLAG_ENCRYPTED, buf.copyOfRange(3, 3 + length)))
                buf = buf.copyOfRange(3 + length, buf.size)
            }
            return out
        }
    }

    /** AES-128-CTR: 计数器=IV，128位大端整体加一（与 JCE AES/CTR/NoPadding 相同语义，ECB 自实现）。 */
    class AesCtr(sessionKey: ByteArray) {
        private val ecb: Cipher = Cipher.getInstance("AES/ECB/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(sessionKey, "AES"))
        }
        init { require(sessionKey.size == 16) { "会话密钥必须16字节" } }

        fun transform(iv: ByteArray, input: ByteArray): ByteArray {
            require(iv.size == 16)
            val counter = iv.copyOf()
            val out = ByteArray(input.size)
            var done = 0
            while (done < input.size) {
                val n = minOf(4096, input.size - done)
                val blocks = (n + 15) / 16
                val counterBlocks = ByteArray(blocks * 16)
                for (b in 0 until blocks) {
                    System.arraycopy(counter, 0, counterBlocks, b * 16, 16)
                    for (i in 15 downTo 0) {
                        val v = (counter[i].toInt() and 0xFF) + 1
                        counter[i] = v.toByte()
                        if (v <= 0xFF) break
                    }
                }
                val keystream = ecb.doFinal(counterBlocks)
                for (i in 0 until n) out[done + i] = (input[done + i].toInt() xor keystream[i].toInt()).toByte()
                done += n
            }
            return out
        }

        fun seal(random: SecureRandom, plain: ByteArray): ByteArray {
            val iv = ByteArray(16).also { random.nextBytes(it) }
            return iv + transform(iv, plain)
        }

        fun open(sealed: ByteArray): ByteArray {
            if (sealed.size < 16) throw IllegalArgumentException("加密载荷只有${sealed.size}字节，缺完整IV")
            return transform(sealed.copyOfRange(0, 16), sealed.copyOfRange(16, sealed.size))
        }
    }

    // ---------- DMSDP 文本消息（RTSP 风格） ----------
    fun dmsdpText(startLine: String, headers: List<Pair<String, String>>): ByteArray {
        val sb = StringBuilder(startLine).append("\r\n")
        for ((k, v) in headers) sb.append(k).append(": ").append(v).append("\r\n")
        sb.append("\r\n")
        return sb.toString().toByteArray(Charsets.UTF_8)
    }

    class DmsdpText(val startLine: String, val headers: List<Pair<String, String>>, val body: ByteArray) {
        fun header(name: String): String? =
            headers.firstOrNull { it.first.equals(name, ignoreCase = true) }?.second
        val isResponse: Boolean get() = startLine.startsWith("DMSDP/1.0")
        val method: String? get() = if (isResponse) null else startLine.substringBefore(' ')
    }

    fun parseDmsdpText(payload: ByteArray): DmsdpText {
        val text = String(payload, Charsets.UTF_8)
        val headEnd = text.indexOf("\r\n\r\n")
        val head = if (headEnd >= 0) text.substring(0, headEnd) else text.trimEnd('\r', '\n')
        val body = if (headEnd >= 0) payload.copyOfRange(
            text.substring(0, headEnd + 4).toByteArray(Charsets.UTF_8).size, payload.size)
            else ByteArray(0)
        val lines = head.split("\r\n").flatMap { it.split('\n') }.filter { it.isNotEmpty() }
        if (lines.isEmpty()) throw IllegalArgumentException("DMSDP文本消息为空")
        val headers = ArrayList<Pair<String, String>>()
        for (line in lines.drop(1)) {
            val colon = line.indexOf(':')
            if (colon < 0) throw IllegalArgumentException("DMSDP头部行缺冒号: '$line'")
            headers.add(line.substring(0, colon).trim() to line.substring(colon + 1).trim())
        }
        return DmsdpText(lines[0].trim(), headers, body)
    }

    /** 加密选择: 车机 OPTIONS 声明 UdpKA:1, 真手机大概率选 UDP 保活并给端口;
     *  2026-12-23 真车选 UdpKA:0(TCP保活)时宣告后22秒被车机关闭, 改选 UDP 保活镜像真手机。 */
    fun cryptoSelectText(cseq: Int, udpKaPort: Int? = null): ByteArray = dmsdpText(
        "SET_PARAMETER * DMSDP/1.0",
        listOf(
            "CSeq" to cseq.toString(),
            "CryptoVer" to "1",
            "CryptoSwitch" to "222",
            "CryptoAlg" to "aes128-ctr",
            "UdpKA" to if (udpKaPort != null) "1" else "0",
        ) + if (udpKaPort != null) listOf("UdpKAport" to udpKaPort.toString()) else emptyList())

    fun timeSyncText(cseq: Int, timeServerPort: Int, monotonicUs: Long): ByteArray {
        val high = (monotonicUs ushr 32).toString()
        val low = (monotonicUs and 0xFFFF_FFFFL).toInt().toString() // 真手机按有符号写低32位
        return dmsdpText(
            "SET_PARAMETER * DMSDP/1.0",
            listOf(
                "CSeq" to cseq.toString(),
                "TimeServerPort" to timeServerPort.toString(),
                "TimeUsHigh" to high,
                "TimeUsLow" to low,
            ))
    }

    fun keepAliveText(cseq: Int): ByteArray =
        dmsdpText("GET_PARAMETER * DMSDP/1.0", listOf("CSeq" to cseq.toString()))

    fun okText(cseq: String): ByteArray =
        dmsdpText("DMSDP/1.0 200 OK", listOf("CSeq" to cseq))

    // ---------- 设备二进制记录 ----------
    // '$'(0x24) ‖ module(BE32) ‖ type(BE32有符号) ‖ 数据长(BE16) ‖ 数据
    // module3/type-1: EA(命令)‖命令体; 101设备信息 102服务信息 104服务请求(BE32掩码)
    // module5/type-1: EA(101)‖EA(HiSight控制端口)
    fun deviceRecord(module: Long, type: Int, data: ByteArray): ByteArray {
        val out = ByteArray(11 + data.size)
        out[0] = 0x24
        putBe32(out, 1, module.toInt())
        putBe32(out, 5, type)
        out[9] = (data.size ushr 8).toByte()
        out[10] = data.size.toByte()
        System.arraycopy(data, 0, out, 11, data.size)
        return out
    }

    private fun putBe32(out: ByteArray, at: Int, v: Int) {
        out[at] = (v ushr 24).toByte(); out[at + 1] = (v ushr 16).toByte()
        out[at + 2] = (v ushr 8).toByte(); out[at + 3] = v.toByte()
    }

    class DeviceRecord(val module: Long, val type: Int, val data: ByteArray) {
        fun describe(): String {
            val cmd = try {
                Protocol.decodeEa(data, 0, data.size)?.let { it.first to it.second }
            } catch (_: Exception) { null }
            val bodyText = if (cmd != null && data.size > cmd.second) {
                val body = data.copyOfRange(cmd.second, data.size)
                val asText = String(body, Charsets.UTF_8)
                if (asText.all { it == '\n' || it == '\r' || it == '\t' || !it.isISOControl() })
                    " 体=${asText.take(600)}" else " 体hex=${body.copyOf(minOf(64, body.size)).toHexSpaced()}"
            } else ""
            return "设备记录 module=$module type=$type 数据${data.size}B 命令=${cmd?.first ?: "?"}$bodyText"
        }
    }

    fun parseDeviceRecords(payload: ByteArray): List<DeviceRecord> {
        val out = ArrayList<DeviceRecord>()
        var pos = 0
        while (pos < payload.size) {
            if (payload.size - pos < 11 || payload[pos].toInt() != 0x24)
                throw IllegalArgumentException("设备记录头不完整或标记不是'$' @pos=$pos 原始=${payload.copyOf(minOf(32, payload.size)).toHexSpaced()}")
            fun be32(at: Int): Int =
                ((payload[at].toInt() and 0xFF) shl 24) or ((payload[at + 1].toInt() and 0xFF) shl 16) or
                    ((payload[at + 2].toInt() and 0xFF) shl 8) or (payload[at + 3].toInt() and 0xFF)
            val module = be32(pos + 1).toLong() and 0xFFFF_FFFFL
            val type = be32(pos + 5)
            val length = ((payload[pos + 9].toInt() and 0xFF) shl 8) or (payload[pos + 10].toInt() and 0xFF)
            if (pos + 11 + length > payload.size)
                throw IllegalArgumentException("设备记录数据被截断: 声明${length}B 只剩${payload.size - pos - 11}B")
            out.add(DeviceRecord(module, type, payload.copyOfRange(pos + 11, pos + 11 + length)))
            pos += 11 + length
        }
        return out
    }

    /** 手机设备信息 101（字段镜像 OpenHC 测试向量 PHONE_101: deviceType=1 为手机）。 */
    fun deviceInfo101(selfAuthId: String, deviceName: String, localIp: String): ByteArray {
        val json = "{\"deviceId\": ${MiniJson.quote(selfAuthId)}, \"deviceType\": 1, " +
            "\"deviceName\": ${MiniJson.quote(deviceName)}, \"localIp\": ${MiniJson.quote(localIp)}, " +
            "\"properties\": {\"5001\": true}}"
        return deviceRecord(3, -1, Protocol.ea(101) + json.toByteArray(Charsets.UTF_8))
    }

    /** 设备信息 101 全字段（基线）：字段集经 dmsdp 14.2.1.300 PackageTool 证实
     *  deviceId/deviceName/deviceType/bluetoothMac/btName/localIp/remoteIp/port/
     *  businessId/properties，deviceType=1 手机，连接建立时发送。
     *  properties: 2016=support_version(JSON字符串, 服务类型->版本, mic/speaker=2
     *  其余=1), 2031=ro.build.display.id。remoteIp 填车机 IP。 */
    fun deviceInfo101Full(
        selfAuthId: String, deviceName: String, localIp: String,
        remoteIp: String, bluetoothMac: String,
    ): ByteArray {
        val json = "{\"deviceId\": ${MiniJson.quote(selfAuthId)}, " +
            "\"deviceName\": ${MiniJson.quote(deviceName)}, \"deviceType\": 1, " +
            "\"bluetoothMac\": ${MiniJson.quote(bluetoothMac)}, " +
            "\"btName\": ${MiniJson.quote(deviceName)}, " +
            "\"localIp\": ${MiniJson.quote(localIp)}, " +
            "\"remoteIp\": ${MiniJson.quote(remoteIp)}, \"port\": -1, \"businessId\": 1, " +
            "\"properties\": {\"2016\": \"{\\\"1\\\":1,\\\"2\\\":2,\\\"4\\\":2,\\\"8\\\":1,\\\"16\\\":1," +
            "\\\"256\\\":1,\\\"512\\\":1,\\\"2048\\\":1,\\\"4096\\\":1}\", \"2031\": \"HUAWEI Mate 70\"}}"
        return deviceRecord(3, -1, Protocol.ea(101) + json.toByteArray(Charsets.UTF_8))
    }

    /** 手机侧服务声明 102（探针档位用）：dmsdp 源端不发 102（102 只在设备端发），
     *  车机若等手机声明 display/投屏服务才反连，此档可区分。
     *  serviceType=8 与车机 display1 一致，properties 给投屏能力占位。 */
    fun phoneService102(selfAuthId: String, deviceName: String): ByteArray {
        val json = "{\"deviceId\": ${MiniJson.quote(selfAuthId)}, " +
            "\"deviceName\": ${MiniJson.quote(deviceName)}, \"serviceType\": 8, " +
            "\"serviceId\": \"display1\", " +
            "\"properties\": {\"4001\": 1.0, \"1009\": 1920, \"1010\": 720, \"1002\": 1}, " +
            "\"status\": {}}"
        return deviceRecord(3, -1, Protocol.ea(102) + json.toByteArray(Charsets.UTF_8))
    }

    /** HiSight 宣告端口候选（探针矩阵）：真手机端口样本有 7000（OpenHC 测试向量），
     *  我们此前用随机高位 34k-37k 均无反连。候选覆盖低位/中位/高位，
     *  全部同时监听、逐档宣告，车机连哪个即定位端口范围限制。 */
    val HISIGHT_PORT_CANDIDATES = listOf(7000, 8000, 18080, 27015, 37005, 40078, 41000)

    /** 服务请求 104: BE32 服务类型掩码。真手机应用层在 DMSDP 通道建立后
     *  requestDeviceService(831)，831=1|2|4|8|16|32|256|512 正是其处理的
     *  服务类型集（2026-12-24 HiCar 14.2.0.400 静态分析）；此前镜像测试向量的
     *  0x0027FFFF 会多请求 remotectrl/mouse/partial 等服务，降为探针变体。 */
    fun serviceRequest104(mask: Int = 831): ByteArray {
        val body = ByteArray(4)
        putBe32(body, 0, mask)
        return deviceRecord(3, -1, Protocol.ea(104) + body)
    }

    /** HiSight 端口宣告: module5/type-1, EA(101)‖EA(端口)。 */
    fun displayPortAnnounce(port: Int): ByteArray =
        deviceRecord(5, -1, Protocol.ea(101) + Protocol.ea(port))

    fun parseDisplayPort(data: ByteArray): Int? {
        val cmd = Protocol.decodeEa(data, 0, data.size) ?: return null
        if (cmd.first != 101) return null
        val port = Protocol.decodeEa(data, cmd.second, data.size) ?: return null
        return if (port.second + cmd.second == data.size) port.first else null
    }

    /** 管理消息 module1/type17: JSON {"cmdId":"N"}。手机->车机: 1=请通告文件能力,
     *  2=请网络信息, 9=手机支持文件分享 (据 OpenHC IncomingFileTransfer 表)。 */
    fun managementRecord(cmdId: Int): ByteArray =
        deviceRecord(1, 17, "{\"cmdId\":\"$cmdId\"}".toByteArray(Charsets.UTF_8))

    /** 服务状态 103: EA(103)‖BE32(动作)‖服务JSON。dmsdp 14.2.1.300 证实:
     *  线上 103 只由 updateDeviceService 发出且只有 display 服务走此路,
     *  动作 202=暂停/203=恢复; startDeviceService 是本地启动不发线上消息
     *  (201=UPDATE/204=START 只是本地事件码)。serviceJson 用车机102原样回显。 */
    fun serviceStatus103(action: Int, serviceJson: String): ByteArray {
        val body = ByteArray(4)
        putBe32(body, 0, action)
        return deviceRecord(3, -1, Protocol.ea(103) + body + serviceJson.toByteArray(Charsets.UTF_8))
    }

    // ---------- UDP 保活 ----------
    // 明文16字节: BE32(0)‖BE16(10)‖10字节; 兼容格式后10字节全0,
    // 扩展格式 0a de‖BE32(30)‖4字节0。线上 AB‖BE16(32)‖IV16‖密文16, 共35字节。
    fun udpKeepAlivePlain(extended: Boolean): ByteArray {
        val plain = ByteArray(16)
        plain[5] = 0x0A
        if (extended) {
            plain[6] = 0x0A; plain[7] = 0xDE.toByte()
            putBe32(plain, 8, 30)
        }
        return plain
    }

    fun isUdpKeepAlivePlain(plain: ByteArray): Boolean =
        plain.size == 16 && plain[0].toInt() == 0 && plain[1].toInt() == 0 &&
            plain[2].toInt() == 0 && plain[3].toInt() == 0 &&
            plain[4].toInt() == 0 && plain[5].toInt() == 0x0A

    fun isExtendedKeepAlive(plain: ByteArray): Boolean =
        isUdpKeepAlivePlain(plain) && plain[6].toInt() == 0x0A &&
            plain[7].toInt() and 0xFF == 0xDE

    /** 解一个加密 UDP 数据报 (AB‖BE16长‖IV‖密文), 返回明文; 格式不对返回 null。 */
    fun openUdpDatagram(cipher: AesCtr, data: ByteArray): ByteArray? {
        if (data.size < 3 + 16 || data[0].toInt() and 0xFF != FLAG_ENCRYPTED) return null
        val declared = ((data[1].toInt() and 0xFF) shl 8) or (data[2].toInt() and 0xFF)
        if (declared != data.size - 3) return null
        return try { cipher.open(data.copyOfRange(3, data.size)) } catch (_: Exception) { null }
    }

    fun sealUdpDatagram(cipher: AesCtr, random: SecureRandom, plain: ByteArray): ByteArray =
        controlFrame(FLAG_ENCRYPTED, cipher.seal(random, plain))

    // ---------- 时间同步 UDP 应答试探 ----------
    // 真车(领克06)往 TimeServerPort 每0.5秒发51B加密数据报, 解密明文32B全随机
    // (多样本无常量/时间戳字段), 原样回送后车机仍持续发#120+不停。OpenHC/HiPlay/
    // HelloCar 三个接收端都只回200记录时钟、从不发UDP查询, 无发送端应答样本。
    // 故分时段轮换候选应答格式, 每切换一档重宣告HiSight端口; ANNOUNCE在哪档后
    // 到达即定位正确格式。策略1(原始数据报回送)与6(静默)由调用方特殊处理。
    val TIME_SYNC_STRATEGIES = listOf(
        "明文原样回送(基线)",
        "原始数据报原样回送",
        "首8B=BE64单调微秒+其余回显",
        "BE64单调微秒x4",
        "前后16B互换回显",
        "全零32B",
        "静默不应答",
        "首8B=BE64墙钟微秒+其余回显",
        "明文逆序回显",
    )
    const val TIME_SYNC_RAW_ECHO = 1
    const val TIME_SYNC_SILENCE = 6

    /** 按策略构造应答明文; 静默策略返回 null。plain 预期32B, 非32B时回显类策略原样返回。 */
    fun timeSyncReplyPlain(strategy: Int, plain: ByteArray, monotonicUs: Long, wallUs: Long): ByteArray? {
        fun be64(v: Long): ByteArray {
            val b = ByteArray(8)
            for (i in 0 until 8) b[i] = (v ushr (56 - 8 * i)).toByte()
            return b
        }
        return when (strategy) {
            TIME_SYNC_SILENCE -> null
            2 -> if (plain.size >= 8) be64(monotonicUs) + plain.copyOfRange(8, plain.size) else plain
            3 -> be64(monotonicUs) + be64(monotonicUs) + be64(monotonicUs) + be64(monotonicUs)
            4 -> if (plain.size == 32)
                plain.copyOfRange(16, 32) + plain.copyOfRange(0, 16) else plain
            5 -> ByteArray(32)
            7 -> if (plain.size >= 8) be64(wallUs) + plain.copyOfRange(8, plain.size) else plain
            8 -> plain.reversedArray()
            else -> plain
        }
    }

    /** 品牌图标请求 module1/type502 {"brandIconData":"PNG"} (dmsdp 包内无此消息,
     *  若真手机发也是 HiCar 应用层 sendData, 保留探针档)。 */
    fun brandIconRecord(): ByteArray =
        deviceRecord(1, 502, "{\"brandIconData\":\"PNG\"}".toByteArray(Charsets.UTF_8))

    /** speaker触发 SET_PARAMETER 文本 (真手机发, 原厂可能以音频触发为会话完整标志)。 */
    fun speakerTriggerText(cseq: Int): ByteArray = dmsdpText(
        "SET_PARAMETER * DMSDP/1.0",
        listOf(
            "CSeq" to cseq.toString(),
            "ServiceID" to "speaker1",
            "msdp_trigger_method" to "OPTIONS",
        ))
}
