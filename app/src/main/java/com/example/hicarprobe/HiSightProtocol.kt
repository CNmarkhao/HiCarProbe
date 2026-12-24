package com.example.hicarprobe

import java.security.SecureRandom
import java.util.Calendar
import java.util.Locale
import java.util.TimeZone

/**
 * HiSight 控制/视频协议（手机发送端视角，纯 Kotlin 可 JVM 自检）。
 * 依据 OpenHC 接收端实现镜像：控制帧 BE32长度||载荷；车机首发 ANNOUNCE(CSeq1)
 * 声明 encrypt_list，手机回 200 后发 ANNOUNCE(CSeq8) 选 aes128ctr，车机回 200
 * 后双向 AES-128-CTR（IV16||密文，会话密钥）。之后 OPTIONS/GET_PARAMETER/
 * SET_PARAMETER 选参/SET_PARAMETER 触发 SETUP/车机 SETUP 请求/PLAY。
 * 视频：BE32长度||RTP(PT96,marker拼PES)||PES头明文||IV16||AES-CTR(H.264 AnnexB)。
 */
object HiSightProtocol {
    const val ANNOUNCE_BODY = "encrypt_description: encrypt_list=aes128ctr;version=1\r\n"
    const val PUBLIC_METHODS = "hisight1.1, GET_PARAMETER, SET_PARAMETER"

    fun frame(payload: ByteArray): ByteArray {
        val out = ByteArray(4 + payload.size)
        out[0] = (payload.size ushr 24).toByte()
        out[1] = (payload.size ushr 16).toByte()
        out[2] = (payload.size ushr 8).toByte()
        out[3] = payload.size.toByte()
        System.arraycopy(payload, 0, out, 4, payload.size)
        return out
    }

    /** 增量拆帧：处理半包/粘包。 */
    class FrameDecoder {
        private var buf = ByteArray(0)
        fun append(data: ByteArray) { buf += data }
        fun next(): ByteArray? {
            if (buf.size < 4) return null
            val len = ((buf[0].toInt() and 0xFF) shl 24) or ((buf[1].toInt() and 0xFF) shl 16) or
                ((buf[2].toInt() and 0xFF) shl 8) or (buf[3].toInt() and 0xFF)
            require(len in 1..65000) { "控制帧长度${len}非法" }
            if (buf.size < 4 + len) return null
            val payload = buf.copyOfRange(4, 4 + len)
            buf = buf.copyOfRange(4 + len, buf.size)
            return payload
        }
    }

    class Rtsp(val firstLine: String, val headers: List<Pair<String, String>>, val body: String) {
        val isResponse get() = firstLine.startsWith("RTSP/1.0 ")
        val method get() = if (isResponse) null else firstLine.substringBefore(' ')
        val cseq: Int get() = header("CSeq")?.toIntOrNull() ?: header("Cseq")?.toIntOrNull() ?: -1
        fun header(name: String): String? =
            headers.firstOrNull { it.first.equals(name, true) }?.second
    }

    fun parseRtsp(payload: ByteArray): Rtsp {
        val text = String(payload, Charsets.UTF_8)
        val headEnd = text.indexOf("\r\n\r\n")
        val head = if (headEnd >= 0) text.substring(0, headEnd) else text.trimEnd('\r', '\n')
        val body = if (headEnd >= 0) text.substring(headEnd + 4) else ""
        val lines = head.split("\r\n")
        val headers = lines.drop(1).mapNotNull {
            val i = it.indexOf(':')
            if (i < 0) null else it.substring(0, i).trim() to it.substring(i + 1).trim()
        }
        return Rtsp(lines.firstOrNull() ?: "", headers, body)
    }

    fun date(wallClockMillis: Long, tz: TimeZone = TimeZone.getDefault()): String {
        val c = Calendar.getInstance(tz, Locale.US)
        c.timeInMillis = wallClockMillis
        val hour = c.get(Calendar.HOUR_OF_DAY)
        val weekdays = arrayOf("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat")
        fun p(v: Int, w: Int) = v.toString().padStart(w, '0')
        return "${p(c.get(Calendar.YEAR), 4)}-${p(c.get(Calendar.MONTH) + 1, 2)}-${p(c.get(Calendar.DAY_OF_MONTH), 2)} " +
            "${p(hour, 2)}:${p(c.get(Calendar.MINUTE), 2)}:${p(c.get(Calendar.SECOND), 2)}" +
            (if (hour < 12) " AM " else " PM ") + weekdays[c.get(Calendar.DAY_OF_WEEK) - Calendar.SUNDAY]
    }

    fun ok(cseq: Int, withPublic: Boolean = false, transport: String? = null): String =
        "RTSP/1.0 200 OK\r\nDate: ${date(System.currentTimeMillis())}\r\nCseq: $cseq\r\n" +
            (if (withPublic) "Public: $PUBLIC_METHODS\r\n" else "") +
            (if (transport != null) "Transport: $transport\r\n" else "") + "\r\n"

    fun request(method: String, cseq: Int, body: String = "", extraHeaders: List<Pair<String, String>> = emptyList()): String {
        val sb = StringBuilder("$method * RTSP/1.0\r\nCSeq: $cseq\r\n")
        for ((k, v) in extraHeaders) sb.append("$k: $v\r\n")
        if (body.isNotEmpty())
            sb.append("Content-Type: text/parameters\r\nContent-Length: ${body.toByteArray(Charsets.UTF_8).size}\r\n")
        sb.append("\r\n").append(body)
        return sb.toString()
    }

    fun phoneAnnounce(cseq: Int = 8): String = request("ANNOUNCE", cseq, ANNOUNCE_BODY)

    fun phoneOptions(cseq: Int): String =
        request("OPTIONS", cseq, "", listOf("Date" to date(System.currentTimeMillis()), "Require" to "hisight1.1"))

    const val CAPABILITY_QUERY =
        "his_version\r\nhis_video_formats\r\nhis_feature\r\nhis_uibc_capability\r\nhis_device_type\r\n"

    /** 车机 GET_PARAMETER 应答里解析出的能力。 */
    class CarCapability(
        val width: Int, val height: Int, val fps: Int, val dpi: Int,
        val scrW: Int, val scrH: Int, val bitrate: Int?, val gop: Int?,
        val uibcAdvertised: Boolean, val deviceType: Int,
    )

    fun parseCapability(body: String): CarCapability {
        val fields = HashMap<String, String>()
        for (line in body.split("\r\n", "\n")) {
            val i = line.indexOf(':')
            if (i > 0) fields[line.substring(0, i).trim()] = line.substring(i + 1).trim()
        }
        fun ints(value: String?): Map<String, Int> {
            val out = HashMap<String, Int>()
            for (part in (value ?: "").split(';')) {
                val t = part.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
                if (t.size == 2) t[1].toIntOrNull()?.let { out[t[0]] = it }
            }
            return out
        }
        val v = ints(fields["his_video_formats"])
        val d = ints(fields["his_device_type"])
        // 车机 102 display1 声明 1920x720；能力缺失时以此兜底
        val scrW = v["scr-w"] ?: v["width"] ?: 1920
        val scrH = v["scr-h"] ?: v["height"] ?: 720
        return CarCapability(
            width = minOf(v["width"] ?: scrW, 1920).let { it - it % 2 },
            height = minOf(v["height"] ?: scrH, 1080).let { it - it % 2 },
            fps = minOf(v["fps"] ?: 30, 30).coerceAtLeast(1),
            dpi = v["dpi"] ?: 160,
            scrW = scrW, scrH = scrH,
            bitrate = v["bitrate"], gop = v["gop"],
            uibcAdvertised = fields["his_uibc_capability"]?.contains("GENERIC") == true,
            deviceType = d["device_type"] ?: 4,
        )
    }

    /** 手机 SET_PARAMETER 能力选择正文（镜像接收端校验规则）。 */
    fun selectionBody(cap: CarCapability): String {
        val sb = StringBuilder()
        sb.append("his_version: 1.1\r\n")
        sb.append("his_video_formats: codecs 1;fps ${cap.fps}")
        cap.gop?.let { sb.append(";gop $it") }
        cap.bitrate?.let { sb.append(";bitrate $it") }
        sb.append(";dpi ${cap.dpi};scr-w ${cap.scrW};scr-h ${cap.scrH};width ${cap.width};height ${cap.height}\r\n")
        sb.append("his_audio_codecs: none\r\n")
        if (cap.uibcAdvertised)
            sb.append("his_uibc_capability: input_category_list=GENERIC;generic_cap_list=left_point_down, left_point_up, left_move;\r\n")
        sb.append("his_device_type: source_device_type 7;device_type ${cap.deviceType};subtype 0;\r\n")
        return sb.toString()
    }

    const val SETUP_TRIGGER_BODY = "his_trigger_method: SETUP\r\n"

    fun transport(videoPort: Int, remotePort: Int): String =
        "RTP/AVP/TCP;unicast;server_port=$videoPort;remotectl_port=$remotePort;rtcp_port=-1"

    // ---------- 视频封包 ----------
    /** PES 头 14B：00 00 01 E0 0000 84 80 05 + PTS(90k,5B)。 */
    fun pesHeader(pts90k: Long): ByteArray {
        val p = pts90k and 0x1FFFFFFFFL
        return byteArrayOf(
            0, 0, 1, 0xE0.toByte(), 0, 0, 0x84.toByte(), 0x80.toByte(), 5,
            (0x21 or (((p shr 30) and 7).toInt() shl 1)).toByte(),
            (p shr 22).toByte(),
            (0x01 or (((p shr 15) and 0x7F).toInt() shl 1)).toByte(),
            (p shr 7).toByte(),
            (0x01 or ((p and 0x7F).toInt() shl 1)).toByte(),
        )
    }

    /**
     * 一帧 H.264 AU 封成 BE32长度||RTP 包序列。
     * ES 先 AES-CTR 密封（IV16||密文），PES 头明文，RTP PT96、marker 拼 PES、序号 64999 回绕。
     * 返回 (字节流, 下一序号)。
     */
    fun packetizeVideo(
        cipher: Stage3Protocol.AesCtr, random: SecureRandom,
        au: ByteArray, pts90k: Long, seqStart: Int, ssrc: Int,
        maxPayload: Int = 1200,
    ): Pair<ByteArray, Int> {
        val pes = pesHeader(pts90k) + cipher.seal(random, au)
        val out = java.io.ByteArrayOutputStream()
        var seq = seqStart
        var off = 0
        while (off < pes.size) {
            val n = minOf(maxPayload, pes.size - off)
            val marker = off + n >= pes.size
            val rtp = ByteArray(12 + n)
            rtp[0] = 0x80.toByte()
            rtp[1] = (if (marker) 0xE0 else 0x60).toByte() // marker|PT96
            rtp[2] = (seq ushr 8).toByte(); rtp[3] = seq.toByte()
            val ts = pts90k.toInt()
            rtp[4] = (ts ushr 24).toByte(); rtp[5] = (ts ushr 16).toByte()
            rtp[6] = (ts ushr 8).toByte(); rtp[7] = ts.toByte()
            rtp[8] = (ssrc ushr 24).toByte(); rtp[9] = (ssrc ushr 16).toByte()
            rtp[10] = (ssrc ushr 8).toByte(); rtp[11] = ssrc.toByte()
            System.arraycopy(pes, off, rtp, 12, n)
            out.write(frame(rtp))
            seq = if (seq >= 64999) 0 else seq + 1
            off += n
        }
        return out.toByteArray() to seq
    }
}
