package com.example.hicarprobe

import android.media.MediaCodec
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * HiSight 手机发送端会话：车机反连控制端口后完成加密协商/能力协商/SETUP/PLAY，
 * 然后用 MediaCodec 编码测试图（色条+移动块+帧计数）推 H.264 到视频连接。
 * 回控连接只记录入站字节（触控 UIBC 下一阶段再解）。
 */
class HiSightSender(
    private val control: Socket,
    sessionKey: ByteArray,
    private val log: (String) -> Unit,
    private val registerServer: (ServerSocket) -> Unit,
    private val registerSocket: (Socket) -> Unit,
    /** PLAY 后首帧发出时回调（成功判据）。 */
    private val onStreaming: (String) -> Unit,
    /** 协商失败/会话结束回调：(原因, 类型 user_stop/car_teardown/abort)。 */
    private val onEnded: (String, String) -> Unit,
    /** 把投屏 socket 绑到车机网络（不绑全进程）。 */
    private val bindSocket: (Socket) -> Unit = {},
) {
    @Volatile private var teardownSent = false

    /** 正常退出：主动发 RTSP TEARDOWN 让车机清会话缓存（只发一次）。 */
    fun requestTeardown(reason: String) {
        if (teardownSent) return
        teardownSent = true
        ended = true
        try {
            if (encrypted) {
                val cs = nextCseq.getAndIncrement()
                sendEnc("TEARDOWN * RTSP/1.0\r\nCSeq: $cs\r\n\r\n", "TEARDOWN($reason) CSeq=$cs")
                log("已发HiSight TEARDOWN ($reason)，让车机清会话缓存")
            } else {
                log("HiSight尚未加密协商，跳过TEARDOWN ($reason)，直接关连接")
            }
        } catch (e: Exception) {
            log("发HiSight TEARDOWN失败: ${e.javaClass.simpleName}: ${e.message} (继续关闭)")
        }
        try { control.close() } catch (_: Exception) {}
    }
    private val cipher = Stage3Protocol.AesCtr(sessionKey)
    private val random = SecureRandom()
    private val decoder = HiSightProtocol.FrameDecoder()
    @Volatile private var encrypted = false
    @Volatile private var streaming = false
    @Volatile private var ended = false
    private val nextCseq = java.util.concurrent.atomic.AtomicInteger(8)
    private val sendLock = Any()
    @Volatile private var lastRxMs = System.currentTimeMillis()
    private var capability: HiSightProtocol.CarCapability? = null
    private val videoSocket = AtomicReference<Socket?>(null)
    private val playReceived = AtomicBoolean(false)
    private var videoServer: ServerSocket? = null
    private var remoteServer: ServerSocket? = null
    @Volatile private var framesSent = 0L
    @Volatile private var endKind = "abort"

    fun run() {
        try {
            control.soTimeout = 5_000
            val deadline = System.currentTimeMillis() + 60_000
            var stage = "等车机ANNOUNCE"
            while (!ended) {
                val payload = readFrame(deadline, stage) ?: break
                lastRxMs = System.currentTimeMillis()
                val plain = if (encrypted) cipher.open(payload) else payload
                val msg = HiSightProtocol.parseRtsp(plain)
                log("HiSight RX ${if (encrypted) "加密" else "明文"}: ${msg.firstLine} CSeq=${msg.cseq}" +
                    if (msg.body.isNotEmpty()) " 正文=${msg.body.replace("\r\n", "\\r\\n").take(400)}" else "")
                when {
                    msg.method == "ANNOUNCE" -> {
                        sendPlain(HiSightProtocol.ok(msg.cseq), "回200(车机ANNOUNCE)")
                        sendPlain(HiSightProtocol.phoneAnnounce(nextCseq.getAndIncrement()), "手机ANNOUNCE选加密 CSeq=8")
                        stage = "等加密选择200"
                    }
                    msg.isResponse && !encrypted -> {
                        encrypted = true
                        log("HiSight 加密协商完成, 后续双向AES-128-CTR")
                        sendEnc(HiSightProtocol.phoneOptions(nextCseq.getAndIncrement()), "手机OPTIONS CSeq=9")
                        stage = "等OPTIONS应答/车机OPTIONS"
                    }
                    msg.method == "OPTIONS" -> {
                        sendEnc(HiSightProtocol.ok(msg.cseq, withPublic = true), "回200+Public(车机OPTIONS)")
                    }
                    msg.isResponse && stage.startsWith("等OPTIONS") -> {
                        sendEnc(HiSightProtocol.request("GET_PARAMETER", nextCseq.getAndIncrement(),
                            HiSightProtocol.CAPABILITY_QUERY), "GET_PARAMETER查能力")
                        stage = "等能力应答"
                    }
                    msg.isResponse && stage == "等能力应答" -> {
                        val cap = HiSightProtocol.parseCapability(msg.body)
                        capability = cap
                        log("HiSight 车机能力: ${cap.width}x${cap.height}@${cap.fps} scr=${cap.scrW}x${cap.scrH} " +
                            "dpi=${cap.dpi} bitrate=${cap.bitrate} uibc=${cap.uibcAdvertised} deviceType=${cap.deviceType}")
                        sendEnc(HiSightProtocol.request("SET_PARAMETER", nextCseq.getAndIncrement(),
                            HiSightProtocol.selectionBody(cap)), "SET_PARAMETER选参数")
                        stage = "等选参应答"
                    }
                    msg.isResponse && stage == "等选参应答" -> {
                        sendEnc(HiSightProtocol.request("SET_PARAMETER", nextCseq.getAndIncrement(),
                            HiSightProtocol.SETUP_TRIGGER_BODY), "SET_PARAMETER触发SETUP")
                        stage = "等SETUP触发应答/车机SETUP"
                    }
                    msg.method == "SETUP" -> {
                        openMediaServers()
                        val t = HiSightProtocol.transport(videoServer!!.localPort, remoteServer!!.localPort)
                        sendEnc(HiSightProtocol.ok(msg.cseq, transport = t), "回200+Transport($t)")
                        stage = "等车机连视频/回控+PLAY"
                    }
                    msg.method == "PLAY" -> {
                        sendEnc(HiSightProtocol.ok(msg.cseq), "回200(PLAY)")
                        playReceived.set(true)
                        val mirror = MirrorState.mirrorMode && MirrorState.projection != null && !MirrorState.projectionUsed
                        log("HiSight PLAY已应答, 启动推流 模式=${if (mirror) "手机镜像" else "测试画面"}" +
                            if (MirrorState.mirrorMode && !mirror) " (镜像未授权/授权已用过, 回退测试画面, 请回主界面重新点授权录屏)" else "")
                        Thread { streamVideo(mirror) }.apply { isDaemon = true }.start()
                        stage = "推流中"
                        control.soTimeout = 15_000
                        startRtspKeepAlive()
                    }
                    msg.method == "GET_PARAMETER" ->
                        sendEnc("RTSP/1.0 200 OK\r\nCseq: ${msg.cseq}\r\n\r\n", "回200(车机GET保活)")
                    msg.method == "SET_PARAMETER" ->
                        sendEnc(HiSightProtocol.ok(msg.cseq), "回200(车机SET_PARAMETER)")
                    msg.method == "TEARDOWN" -> {
                        sendEnc(HiSightProtocol.ok(msg.cseq), "回200(TEARDOWN)")
                        endKind = "car_teardown"
                        ended = true
                    }
                    msg.isResponse -> log("HiSight RX 应答(阶段=$stage) 已记录")
                    else -> {
                        log("HiSight RX 未处理方法 ${msg.method}, 回200继续")
                        sendEnc(HiSightProtocol.ok(msg.cseq), "回200(${msg.method})")
                    }
                }
                if (!streaming && System.currentTimeMillis() > deadline)
                    throw Exception("HiSight协商60秒未到PLAY, 卡在[$stage]")
            }
            if (SessionControl.stopRequested || teardownSent) endKind = "user_stop"
            onEnded("HiSight会话结束(推流帧数=$framesSent)", endKind)
        } catch (e: Exception) {
            log("HiSight会话异常: ${e.javaClass.simpleName}: ${e.message} (推流帧数=$framesSent)")
            val kind = if (SessionControl.stopRequested || teardownSent) "user_stop" else "abort"
            onEnded("HiSight异常: ${e.message} (推流帧数=$framesSent)", kind)
        } finally {
            ended = true
            try { control.close() } catch (_: Exception) {}
        }
    }

    private fun readFrame(deadline: Long, stage: String): ByteArray? {
        val buf = ByteArray(8192)
        while (true) {
            decoder.next()?.let { return it }
            val n = try { control.inputStream.read(buf) }
                catch (_: java.net.SocketTimeoutException) {
                    if (SessionControl.stopRequested) { requestTeardown("用户正常停止"); return null }
                    if (!streaming && System.currentTimeMillis() > deadline)
                        throw Exception("等帧超时, 卡在[$stage]")
                    if (streaming) {
                        // 关键修复: 推流中车机控制通道可长时间静默(不发RTSP保活),
                        // 静默绝不能当会话结束。旧版在此return null导致PLAY后整15秒被我方拆连接。
                        log("HiSight控制通道静默15秒(正常, 继续推流, 已发${framesSent}帧)")
                        continue
                    }
                    continue
                }
            if (n < 0) return null
            decoder.append(buf.copyOf(n))
        }
    }

    private fun sendPlain(text: String, why: String) {
        synchronized(sendLock) {
        control.outputStream.write(HiSightProtocol.frame(text.toByteArray(Charsets.UTF_8)))
        control.outputStream.flush()
        }
        log("HiSight TX 明文 $why: ${text.replace("\r\n", "\\r\\n").take(200)}")
    }

    private fun sendEnc(text: String, why: String) {
        synchronized(sendLock) {
        val sealed = cipher.seal(random, text.toByteArray(Charsets.UTF_8))
        control.outputStream.write(HiSightProtocol.frame(sealed))
        control.outputStream.flush()
        }
        log("HiSight TX 加密 $why: ${text.replace("\r\n", "\\r\\n").take(200)}")
    }

    /** 推流中每10秒发RTSP GET_PARAMETER保活, 防车机侧控制通道空闲超时拆连接。 */
    private fun startRtspKeepAlive() {
        Thread {
            while (!ended) {
                try { Thread.sleep(30_000) } catch (_: InterruptedException) { break }
                if (ended) break
                try {
                    val cs = nextCseq.getAndIncrement()
                    sendEnc("GET_PARAMETER * RTSP/1.0\r\nCSeq: $cs\r\n\r\n", "RTSP保活GET_PARAMETER CSeq=$cs")
                } catch (e: Exception) {
                    log("HiSight RTSP保活发送失败: ${e.message} (控制通道可能已断)")
                    break
                }
            }
        }.apply { isDaemon = true; name = "hisight-keepalive" }.start()
        log("HiSight RTSP保活已启动: 每30秒GET_PARAMETER, 控制通道静默不再拆会话")
    }

    private fun openMediaServers() {
        if (videoServer != null) return
        videoServer = ServerSocket(0).also { registerServer(it) }
        remoteServer = ServerSocket(0).also { registerServer(it) }
        log("HiSight 视频监听端口=${videoServer!!.localPort} 回控监听端口=${remoteServer!!.localPort}")
        Thread {
            try {
                val s = videoServer!!.accept()
                registerSocket(s); bindSocket(s)
                s.tcpNoDelay = true; try { s.sendBufferSize = 512 * 1024 } catch (_: Exception) {}
                videoSocket.set(s)
                log("★ HiSight视频连接已建立 ${s.inetAddress.hostAddress}:${s.port}")
            } catch (e: Exception) { log("HiSight视频accept结束: ${e.message}") }
        }.apply { isDaemon = true }.start()
        Thread {
            try {
                val s = remoteServer!!.accept()
                registerSocket(s); bindSocket(s)
                log("★ HiSight回控连接已建立 ${s.inetAddress.hostAddress}:${s.port}")
                val buf = ByteArray(4096)
                while (true) {
                    val n = s.inputStream.read(buf)
                    if (n < 0) break
                    val chunk = buf.copyOf(n)
                    log("HiSight回控 RX ${n}B: ${chunk.toHexSpaced()}")
                    parseUibc(chunk)
                }
                log("HiSight回控连接关闭")
            } catch (e: Exception) { log("HiSight回控结束: ${e.message}") }
        }.apply { isDaemon = true }.start()
    }

    /** UIBC 回控解析（本版只记录验证，不注入）：通用格式 version/category/length + 触控条目。 */
    private fun parseUibc(b: ByteArray) {
        try {
            if (b.size < 4) { log("UIBC 短包 ${b.size}B, 原文已记"); return }
            val version = b[0].toInt() and 0xFF
            val category = b[1].toInt() and 0xFF
            val len = ((b[2].toInt() and 0xFF) shl 8) or (b[3].toInt() and 0xFF)
            log("UIBC 解析: version=$version category=$category length=$len 实际=${b.size}B" +
                when (category) { 0 -> " (通用输入)"; 1 -> " (HIDC)"; else -> "" })
            // 触控条目常见布局: type(1) numPointers(1) pointerId(1) x(2 BE) y(2 BE) ...
            if (b.size >= 11) {
                val type = b[4].toInt() and 0xFF
                val num = b[5].toInt() and 0xFF
                val pid = b[6].toInt() and 0xFF
                val x = ((b[7].toInt() and 0xFF) shl 8) or (b[8].toInt() and 0xFF)
                val y = ((b[9].toInt() and 0xFF) shl 8) or (b[10].toInt() and 0xFF)
                log("UIBC 触控候选: type=$type numPointers=$num pointerId=$pid x=$x y=$y (坐标系待实车标定, 本版不注入)")
            }
        } catch (e: Exception) { log("UIBC 解析异常: ${e.message}") }
    }

    /**
     * 编码推流（后台编码修复版）：与自测预览共用 MirrorEncoder GL 管线。
     * 旧 CPU 位图拷贝 + lockCanvas 软件合成在退后台时编码输出归零（采集仍在进图），
     * 新管线 SurfaceTexture -> OpenGL 合成 -> eglSwapBuffers 直送编码器，
     * 静态画面持续渲染保活、横竖只改 viewport、编码器看门狗无输出自动重建，
     * 录屏重新授权热换采集面，均在 MirrorEncoder 内统一处理。
     */
    private fun streamVideo(mirror: Boolean) {
        val cap = capability ?: HiSightProtocol.parseCapability("")
        val (width, height) = AutoFallback.canvasSize(cap.width, cap.height)
        val fps = if (mirror) minOf(cap.fps, 30) else cap.fps
        try {
            val waitDeadline = System.currentTimeMillis() + 20_000
            while (videoSocket.get() == null && System.currentTimeMillis() < waitDeadline)
                Thread.sleep(100)
            val sock = videoSocket.get() ?: throw Exception("PLAY后20秒车机未连视频端口")
            log("编码参数: 画布${width}x$height(协商${cap.width}x${cap.height},固定画布) 帧率$fps " +
                "模式=${if (mirror) "手机镜像" else "测试图"} GL共享管线(与自测同一条)")
            var seq = 0
            val ssrc = random.nextInt()
            var csd: ByteArray? = null
            var firstFrameLogged = false
            val encoder = MirrorEncoder(width, height, fps, log,
                onFrame = { data, ptsUs, flags ->
                    if (flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG != 0) {
                        csd = data
                        log("HiSight 编码器CSD(SPS/PPS) ${data.size}B: ${data.toHexSpaced().take(120)}")
                    } else {
                        var au = data
                        val isKey = flags and MediaCodec.BUFFER_FLAG_KEY_FRAME != 0
                        if (isKey && csd != null && !au.startsWithAnnexB(csd!!))
                            au = csd!! + au
                        val pts90k = ptsUs * 9 / 100
                        val (bytes, nextSeq) = HiSightProtocol.packetizeVideo(
                            cipher, random, au, pts90k, seq, ssrc)
                        seq = nextSeq
                        sock.outputStream.write(bytes)
                        sock.outputStream.flush()
                        framesSent++
                        if (!firstFrameLogged) {
                            firstFrameLogged = true
                            log("★ HiSight首帧已发出 ${au.size}B key=$isKey, 车机应显示${if (mirror) "手机镜像画面" else "测试画面"}")
                            streaming = true
                            onStreaming("车机已反连并完成HiSight协商, ${if (mirror) "手机镜像" else "测试画面"}推流中(${width}x$height@$fps)")
                        }
                        if (framesSent % 150 == 0L)
                            log("HiSight 推流中 已发${framesSent}帧 seq=$seq 码率自适应中 静态保活见编码管线日志")
                    }
                },
                onEncoderRestart = {
                    csd = null
                    log("HiSight: 编码器已重建，等待新CSD(SPS/PPS)后继续推流，会话不中断")
                })
            encoder.run(mirror) { !ended && playReceived.get() && !SessionControl.stopRequested }
            if (SessionControl.stopRequested) requestTeardown("用户正常停止")
        } catch (e: Exception) {
            log("HiSight推流异常: ${e.javaClass.simpleName}: ${e.message} (已发${framesSent}帧)")
            ended = true
            try { control.close() } catch (_: Exception) {}
        }
    }

    private fun ByteArray.startsWithAnnexB(prefix: ByteArray): Boolean {
        if (size < prefix.size) return false
        for (i in prefix.indices) if (this[i] != prefix[i]) return false
        return true
    }
}
