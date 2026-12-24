package com.example.hicarprobe

import android.graphics.SurfaceTexture
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaFormat
import android.opengl.EGL14
import android.opengl.EGLConfig
import android.opengl.EGLContext
import android.opengl.EGLDisplay
import android.opengl.EGLExt
import android.opengl.EGLSurface
import android.opengl.GLES11Ext
import android.opengl.GLES20
import android.os.Handler
import android.os.HandlerThread
import android.os.Process
import android.os.SystemClock
import android.view.Surface
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.FloatBuffer
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * 共享镜像编码管线（自测预览与真实 HiCar 投屏共用同一条路径）。
 *
 * 后台编码停滞根因（2026-12-24 晚日志）：旧管线是 ImageReader 回调线程把
 * 700x1440 帧逐帧 copyPixelsFromBuffer 成 Bitmap（采集计数约 100 次/秒，
 * 全程持有 bmpLock），编码线程再 lockCanvas 软件绘制到编码器输入 Surface。
 * 退后台后编码输出归零但采集计数继续涨、统计日志继续打，说明线程没死，
 * 死的是「CPU 位图拷贝 + lockCanvas 软件合成」这条输入路径（锁竞争 +
 * 软件画布在后台被节流/不再产出），且所有异常都被吞掉、无诊断日志。
 *
 * 新管线：VirtualDisplay -> SurfaceTexture(OES 纹理) -> OpenGL ES 合成
 * （等比居中、黑边）-> eglSwapBuffers 直送编码器输入 Surface。
 * 无 CPU 逐帧拷贝、无 lockCanvas、无位图锁；采集帧只更新纹理，
 * 编码线程按目标帧率采样渲染，静态画面也持续 swap 保活输出。
 * 编码器输出看门狗：渲染在走但编码器 >4 秒无输出时先请求 I 帧，
 * 再无输出则原地重建编码器（不拆会话），并打诊断日志。
 */
class MirrorEncoder(
    private val width: Int,
    private val height: Int,
    private val fps: Int,
    private val log: (String) -> Unit,
    /** 编码帧回调：data/ptsUs/flags。回调抛异常将终止推流（socket 断等）。 */
    private val onFrame: (ByteArray, Long, Int) -> Unit,
    /** 编码器被看门狗重建时回调（调用方清 CSD / 重建解码器）。 */
    private val onEncoderRestart: () -> Unit = {},
) {
    @Volatile var framesEncoded = 0L; private set
    @Volatile var bytesEncoded = 0L; private set
    @Volatile var renderedFrames = 0L; private set
    @Volatile var captureFrames = 0L; private set
    @Volatile var staticMode = false; private set
    @Volatile var capW = 0; private set
    @Volatile var capH = 0; private set
    @Volatile var bitrate = AutoFallback.BITRATE_LADDER[AutoFallback.BITRATE_START_INDEX]; private set
    @Volatile var encoderRestarts = 0; private set
    @Volatile var swapFailures = 0L; private set

    private val adapter = AutoFallback.BitrateAdapter()
    private val lastNewFrameMs = AtomicLong(SystemClock.elapsedRealtime())
    private val frameAvailable = AtomicBoolean(false)
    @Volatile private var stopRequested = false
    fun requestStop() { stopRequested = true }

    // EGL / GL 状态（只在 run() 所在线程访问）
    private var eglDisplay: EGLDisplay = EGL14.EGL_NO_DISPLAY
    private var eglContext: EGLContext = EGL14.EGL_NO_CONTEXT
    private var eglSurface: EGLSurface = EGL14.EGL_NO_SURFACE
    private var eglConfig: EGLConfig? = null
    private var program = 0
    private var texId = 0
    private var surfaceTexture: SurfaceTexture? = null
    private var captureSurface: Surface? = null
    private var vdisplay: VirtualDisplay? = null
    private var codec: MediaCodec? = null
    private var codecInputSurface: Surface? = null
    private var handlerThread: HandlerThread? = null
    private var currentProjVersion = -1
    private var hasTextureFrame = false
    private val texMatrix = FloatArray(16)
    private var lastPresentationNs = 0L

    fun run(mirror: Boolean, shouldContinue: () -> Boolean) {
        try { Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_DISPLAY) } catch (_: Exception) {}
        handlerThread = HandlerThread("mirror-capture").apply { start() }
        try {
            setupEncoder()
            setupEgl()
            setupGl()
            if (mirror) {
                if (!startCapture()) throw Exception("镜像投影为空或录屏授权已用过，请重新授权")
            } else {
                log("测试画面模式: GL色条+移动块直送编码器")
            }
            log("编码管线: GL合成(SurfaceTexture->OpenGL->编码器) 画布${width}x$height " +
                "码率${bitrate / 1_000_000.0}Mbps自适应 帧率$fps I帧间隔${AutoFallback.I_FRAME_INTERVAL_SEC}s " +
                "采集长边${AutoFallback.CAPTURE_LONG_EDGE} 模式=${if (mirror) "手机镜像" else "测试图"}")
            loop(mirror, shouldContinue)
        } finally {
            teardown()
        }
    }

    // ---------- 编码器 ----------
    private fun setupEncoder() {
        val format = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, width, height).apply {
            setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface)
            setInteger(MediaFormat.KEY_BIT_RATE, adapter.bitrate)
            setInteger(MediaFormat.KEY_FRAME_RATE, fps)
            setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, AutoFallback.I_FRAME_INTERVAL_SEC)
            try { setInteger(MediaFormat.KEY_BITRATE_MODE, MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_CBR) } catch (_: Exception) {}
            try { setInteger(MediaFormat.KEY_PRIORITY, 0) } catch (_: Exception) {}
            try { setInteger("max-bframes", 0) } catch (_: Exception) {}
            try { setInteger(MediaFormat.KEY_OPERATING_RATE, fps) } catch (_: Exception) {}
            try {
                setInteger(MediaFormat.KEY_PROFILE, MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline)
                setInteger(MediaFormat.KEY_LEVEL, MediaCodecInfo.CodecProfileLevel.AVCLevel41)
            } catch (_: Exception) {}
        }
        val c = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
        c.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
        codecInputSurface = c.createInputSurface()
        c.start()
        codec = c
        bitrate = adapter.bitrate
    }

    private fun requestSyncFrame(why: String) {
        try {
            val params = android.os.Bundle()
            params.putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0)
            codec?.setParameters(params)
            log("编码器请求I帧 ($why)")
        } catch (e: Exception) { log("请求I帧失败: ${e.javaClass.simpleName}: ${e.message}") }
    }

    /** 看门狗重建编码器：拆旧 EGL 窗口面+编码器，建新编码器并把 GL 绑到新输入面。 */
    private fun restartEncoder(why: String) {
        encoderRestarts++
        log("★ 编码器看门狗重建第${encoderRestarts}次 ($why)，会话/采集不中断")
        try { EGL14.eglMakeCurrent(eglDisplay, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_SURFACE, eglContext) } catch (_: Exception) {}
        try { if (eglSurface != EGL14.EGL_NO_SURFACE) EGL14.eglDestroySurface(eglDisplay, eglSurface) } catch (_: Exception) {}
        eglSurface = EGL14.EGL_NO_SURFACE
        try { codec?.stop() } catch (_: Exception) {}
        try { codec?.release() } catch (_: Exception) {}
        codec = null
        try { codecInputSurface?.release() } catch (_: Exception) {}
        codecInputSurface = null
        setupEncoder()
        createEglWindowSurface()
        try { onEncoderRestart() } catch (_: Exception) {}
        requestSyncFrame("编码器重建后")
    }

    // ---------- EGL ----------
    private fun setupEgl() {
        eglDisplay = EGL14.eglGetDisplay(EGL14.EGL_DEFAULT_DISPLAY)
        check(eglDisplay != EGL14.EGL_NO_DISPLAY) { "eglGetDisplay失败" }
        val version = IntArray(2)
        check(EGL14.eglInitialize(eglDisplay, version, 0, version, 1)) { "eglInitialize失败" }
        // EGL_RECORDABLE_ANDROID(0x3142)=1：编码器输入面必须带此标记，否则部分机型 swap 不产出
        val configAttribs = intArrayOf(
            EGL14.EGL_RED_SIZE, 8, EGL14.EGL_GREEN_SIZE, 8, EGL14.EGL_BLUE_SIZE, 8,
            EGL14.EGL_ALPHA_SIZE, 8, EGL14.EGL_RENDERABLE_TYPE, EGL14.EGL_OPENGL_ES2_BIT,
            0x3142, 1, EGL14.EGL_NONE)
        val configs = arrayOfNulls<EGLConfig>(1)
        val num = IntArray(1)
        if (!EGL14.eglChooseConfig(eglDisplay, configAttribs, 0, configs, 0, 1, num, 0) || num[0] == 0) {
            // 个别机型不认 recordable 标记时退回普通配置
            val fallback = intArrayOf(
                EGL14.EGL_RED_SIZE, 8, EGL14.EGL_GREEN_SIZE, 8, EGL14.EGL_BLUE_SIZE, 8,
                EGL14.EGL_ALPHA_SIZE, 8, EGL14.EGL_RENDERABLE_TYPE, EGL14.EGL_OPENGL_ES2_BIT,
                EGL14.EGL_NONE)
            check(EGL14.eglChooseConfig(eglDisplay, fallback, 0, configs, 0, 1, num, 0) && num[0] > 0) {
                "eglChooseConfig失败 err=0x${Integer.toHexString(EGL14.eglGetError())}" }
            log("EGL配置: recordable标记不被接受，已退回普通配置")
        }
        eglConfig = configs[0]
        val ctxAttribs = intArrayOf(EGL14.EGL_CONTEXT_CLIENT_VERSION, 2, EGL14.EGL_NONE)
        eglContext = EGL14.eglCreateContext(eglDisplay, eglConfig, EGL14.EGL_NO_CONTEXT, ctxAttribs, 0)
        check(eglContext != EGL14.EGL_NO_CONTEXT) { "eglCreateContext失败" }
        createEglWindowSurface()
    }

    private fun createEglWindowSurface() {
        val surfAttribs = intArrayOf(EGL14.EGL_NONE)
        eglSurface = EGL14.eglCreateWindowSurface(eglDisplay, eglConfig, codecInputSurface, surfAttribs, 0)
        check(eglSurface != EGL14.EGL_NO_SURFACE) {
            "eglCreateWindowSurface失败 err=0x${Integer.toHexString(EGL14.eglGetError())}" }
        check(EGL14.eglMakeCurrent(eglDisplay, eglSurface, eglSurface, eglContext)) {
            "eglMakeCurrent失败 err=0x${Integer.toHexString(EGL14.eglGetError())}" }
        // 不等 vsync：后台 vsync 停摆不能拖住编码输入
        try { EGL14.eglSwapInterval(eglDisplay, 0) } catch (_: Exception) {}
    }

    // ---------- GL 程序 ----------
    private fun setupGl() {
        val vs = """
            attribute vec4 aPosition;
            attribute vec2 aTexCoord;
            uniform mat4 uTexMatrix;
            varying vec2 vTexCoord;
            void main() {
                gl_Position = aPosition;
                vTexCoord = (uTexMatrix * vec4(aTexCoord, 0.0, 1.0)).xy;
            }
        """.trimIndent()
        val fs = """
            #extension GL_OES_EGL_image_external : require
            precision mediump float;
            varying vec2 vTexCoord;
            uniform samplerExternalOES uTexture;
            uniform int uMode;
            uniform float uTime;
            uniform vec2 uResolution;
            void main() {
                if (uMode == 0) {
                    gl_FragColor = texture2D(uTexture, vTexCoord);
                } else {
                    vec2 uv = gl_FragCoord.xy / uResolution;
                    vec3 col;
                    if (uv.y > 0.333) {
                        float idx = floor(uv.x * 8.0);
                        if (idx < 0.5) col = vec3(1.0);
                        else if (idx < 1.5) col = vec3(1.0, 1.0, 0.0);
                        else if (idx < 2.5) col = vec3(0.0, 1.0, 1.0);
                        else if (idx < 3.5) col = vec3(0.0, 1.0, 0.0);
                        else if (idx < 4.5) col = vec3(1.0, 0.0, 1.0);
                        else if (idx < 5.5) col = vec3(1.0, 0.0, 0.0);
                        else if (idx < 6.5) col = vec3(0.0, 0.0, 1.0);
                        else col = vec3(0.0);
                    } else {
                        col = vec3(0.25);
                        float boxX = fract(uTime * 0.15) * 0.85;
                        if (uv.x > boxX && uv.x < boxX + 0.09 && uv.y > 0.08 && uv.y < 0.26)
                            col = vec3(1.0);
                    }
                    gl_FragColor = vec4(col, 1.0);
                }
            }
        """.trimIndent()
        program = buildProgram(vs, fs)
        check(program != 0) { "GL程序构建失败" }
        createTexture()
    }

    private fun buildProgram(vsSrc: String, fsSrc: String): Int {
        fun shader(type: Int, src: String): Int {
            val s = GLES20.glCreateShader(type)
            GLES20.glShaderSource(s, src)
            GLES20.glCompileShader(s)
            val st = IntArray(1)
            GLES20.glGetShaderiv(s, GLES20.GL_COMPILE_STATUS, st, 0)
            if (st[0] == 0) {
                log("GL着色器编译失败: ${GLES20.glGetShaderInfoLog(s)}")
                GLES20.glDeleteShader(s); return 0
            }
            return s
        }
        val vs = shader(GLES20.GL_VERTEX_SHADER, vsSrc)
        val fs = shader(GLES20.GL_FRAGMENT_SHADER, fsSrc)
        if (vs == 0 || fs == 0) return 0
        val p = GLES20.glCreateProgram()
        GLES20.glAttachShader(p, vs); GLES20.glAttachShader(p, fs)
        GLES20.glLinkProgram(p)
        val st = IntArray(1)
        GLES20.glGetProgramiv(p, GLES20.GL_LINK_STATUS, st, 0)
        if (st[0] == 0) { log("GL程序链接失败: ${GLES20.glGetProgramInfoLog(p)}"); return 0 }
        return p
    }

    private fun createTexture() {
        val ids = IntArray(1)
        GLES20.glGenTextures(1, ids, 0)
        texId = ids[0]
        GLES20.glBindTexture(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, texId)
        GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, GLES20.GL_TEXTURE_MIN_FILTER, GLES20.GL_LINEAR)
        GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, GLES20.GL_TEXTURE_MAG_FILTER, GLES20.GL_LINEAR)
        GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, GLES20.GL_TEXTURE_WRAP_S, GLES20.GL_CLAMP_TO_EDGE)
        GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, GLES20.GL_TEXTURE_WRAP_T, GLES20.GL_CLAMP_TO_EDGE)
        hasTextureFrame = false
    }

    // ---------- 采集 ----------
    private fun captureSize(): Pair<Int, Int> {
        val cw = MirrorState.captureW.takeIf { it > 0 } ?: MirrorState.phoneW
        val ch = MirrorState.captureH.takeIf { it > 0 } ?: MirrorState.phoneH
        return AutoFallback.captureSize(cw, ch, width, height)
    }

    private fun startCapture(): Boolean {
        val proj = MirrorState.projection ?: return false
        if (MirrorState.projectionUsed) return false
        val (cw, ch) = captureSize()
        // 热换时旧纹理可能已被旧 SurfaceTexture 占用，重建纹理避免 Released/占用异常
        if (surfaceTexture != null) {
            try { surfaceTexture?.release() } catch (_: Exception) {}
            surfaceTexture = null
            if (texId != 0) { GLES20.glDeleteTextures(1, intArrayOf(texId), 0); texId = 0 }
            createTexture()
        }
        try { captureSurface?.release() } catch (_: Exception) {}
        val st = SurfaceTexture(texId)
        st.setDefaultBufferSize(cw, ch)
        st.setOnFrameAvailableListener({
            captureFrames++
            lastNewFrameMs.set(SystemClock.elapsedRealtime())
            frameAvailable.set(true)
        }, Handler(handlerThread!!.looper))
        surfaceTexture = st
        captureSurface = Surface(st)
        vdisplay = proj.createVirtualDisplay(
            "HiCarMirror", cw, ch, MirrorState.densityDpi,
            DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR, captureSurface, null, null)
        MirrorState.projectionUsed = true
        currentProjVersion = MirrorState.projectionVersion
        capW = cw; capH = ch
        hasTextureFrame = false
        frameAvailable.set(false)
        lastNewFrameMs.set(SystemClock.elapsedRealtime())
        log("★ 镜像采集启动 VirtualDisplay ${cw}x$ch dpi=${MirrorState.densityDpi} -> GL合成固定画布 ${width}x$height 等比居中")
        return true
    }

    // ---------- 主循环 ----------
    private fun loop(mirror: Boolean, shouldContinue: () -> Boolean) {
        val debouncer = AutoFallback.ResizeDebouncer().apply { init(capW, capH) }
        val info = MediaCodec.BufferInfo()
        val startMs = SystemClock.elapsedRealtime()
        var lastOutputMs = startMs
        var renderedAtLastOutput = 0L
        var watchdogStage = 0
        var evalStartMs = startMs
        var evalFramesStart = 0L
        var callbackMsSum = 0.0
        var callbackCount = 0
        var staticRecoverAt = 0L
        var staticRecoverCount = 0
        var lastSwapFailLogMs = 0L

        while (!stopRequested && shouldContinue()) {
            val frameStart = SystemClock.elapsedRealtime()

            // 录屏重新授权热换采集面（编码器/GL 不动）
            if (mirror && MirrorState.projectionVersion != currentProjVersion &&
                MirrorState.projection != null && !MirrorState.projectionUsed) {
                try {
                    try { vdisplay?.release() } catch (_: Exception) {}
                    vdisplay = null
                    if (startCapture()) {
                        debouncer.init(capW, capH)
                        requestSyncFrame("录屏重新授权热换采集面")
                        log("★ 录屏重新授权后采集面已热换，投屏不中断")
                    }
                } catch (e: Exception) { log("采集面热换失败: ${e.javaClass.simpleName}: ${e.message}") }
            }

            // 横竖翻转：只 resize VirtualDisplay + 纹理缓冲，画布/编码器不变
            if (mirror && vdisplay != null) {
                val (cw, ch) = captureSize()
                if (debouncer.shouldAdjust(cw, ch, frameStart)) {
                    try {
                        vdisplay!!.resize(cw, ch, MirrorState.densityDpi)
                        surfaceTexture?.setDefaultBufferSize(cw, ch)
                        capW = cw; capH = ch
                        requestSyncFrame("横竖翻转${cw}x$ch")
                        log("★ 横竖翻转: 采集面调整为 ${cw}x$ch，固定画布${width}x${height}不变，编码器不重建")
                    } catch (e: Exception) { log("采集面调整失败: ${e.javaClass.simpleName}: ${e.message} (继续推旧帧保活)") }
                }
            }

            // 静态保活判定：无新采集帧只降渲染帧率，仍持续 swap 让编码器产出
            if (mirror) {
                val isStatic = AutoFallback.isStatic(frameStart, lastNewFrameMs.get())
                if (isStatic && !staticMode) {
                    staticMode = true; staticRecoverCount = 0; staticRecoverAt = frameStart
                    log("采集无新帧超${AutoFallback.STATIC_AFTER_MS / 1000}秒: 进入静态保活 " +
                        "${AutoFallback.STATIC_FPS}帧/秒渲染静态帧 (后台冻结或画面静止; 编码器保持产出)")
                } else if (!isStatic && staticMode) {
                    staticMode = false
                    requestSyncFrame("采集恢复")
                    log("★ 采集新帧恢复: 退出静态保活，恢复${fps}帧/秒")
                }
                if (staticMode && frameStart >= staticRecoverAt && staticRecoverCount < 3) {
                    staticRecoverCount++; staticRecoverAt = frameStart + 5_000
                    log("静态保活恢复尝试第${staticRecoverCount}次: 检查采集面" +
                        if (MirrorState.projection == null) " (录屏授权已失效，等待自动重新授权，期间推静态帧不断流)"
                        else " (授权正常，等待新帧；静态帧持续编码)")
                }
            }

            // 取最新采集帧到纹理（只在有新帧时 update，静态时复用上一帧纹理）
            if (mirror && frameAvailable.getAndSet(false)) {
                try {
                    surfaceTexture?.updateTexImage()
                    surfaceTexture?.getTransformMatrix(texMatrix)
                    hasTextureFrame = true
                } catch (e: Exception) {
                    log("采集纹理更新失败: ${e.javaClass.simpleName}: ${e.message} (继续渲染上一帧)")
                }
            }

            renderFrame(mirror, frameStart - startMs)

            // 呈现时间戳单调递增后 swap 直送编码器
            var ptsNs = System.nanoTime()
            if (ptsNs <= lastPresentationNs) ptsNs = lastPresentationNs + 1_000_000
            lastPresentationNs = ptsNs
            try { EGLExt.eglPresentationTimeANDROID(eglDisplay, eglSurface, ptsNs) } catch (_: Exception) {}
            if (!EGL14.eglSwapBuffers(eglDisplay, eglSurface)) {
                swapFailures++
                val err = EGL14.eglGetError()
                if (frameStart - lastSwapFailLogMs > 2_000) {
                    lastSwapFailLogMs = frameStart
                    log("eglSwapBuffers失败 err=0x${Integer.toHexString(err)} 累计${swapFailures}次 (看门狗将处理)")
                }
            } else {
                renderedFrames++
            }

            // 排空编码器输出
            var gotOutput = false
            try {
                var outIndex = codec!!.dequeueOutputBuffer(info, 5_000)
                while (outIndex >= 0) {
                    val buf = codec!!.getOutputBuffer(outIndex)
                    if (buf != null && info.size > 0) {
                        val data = ByteArray(info.size)
                        buf.position(info.offset); buf.get(data)
                        val cbStart = SystemClock.elapsedRealtime()
                        onFrame(data, info.presentationTimeUs, info.flags)
                        callbackMsSum += (SystemClock.elapsedRealtime() - cbStart).toDouble()
                        callbackCount++
                        if (info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG == 0) {
                            framesEncoded++; bytesEncoded += data.size
                        }
                        gotOutput = true
                    }
                    try { codec!!.releaseOutputBuffer(outIndex, false) } catch (_: Exception) {}
                    outIndex = codec!!.dequeueOutputBuffer(info, 0)
                }
            } catch (e: IllegalStateException) {
                // Released state 等编码器状态异常：不崩，原地重建
                log("编码器状态异常(Released类): ${e.message}，看门狗重建编码器")
                restartEncoder("编码器Released状态异常")
                lastOutputMs = SystemClock.elapsedRealtime()
                renderedAtLastOutput = renderedFrames
                watchdogStage = 0
            }
            if (gotOutput) {
                lastOutputMs = SystemClock.elapsedRealtime()
                renderedAtLastOutput = renderedFrames
                watchdogStage = 0
            }

            // 看门狗：渲染在走但编码器无输出（旧版后台停滞的直接判据）
            val nowMs = SystemClock.elapsedRealtime()
            val watchdog = AutoFallback.encoderWatchdog(renderedFrames - renderedAtLastOutput, nowMs - lastOutputMs, fps, watchdogStage)
            if (watchdog != 0) {
                if (watchdog == 1) {
                    watchdogStage = 1
                    log("⚠ 编码看门狗: 已渲染${renderedFrames}帧但编码器${(nowMs - lastOutputMs) / 1000}秒无输出 " +
                        "(已编码${framesEncoded} 采集新图${captureFrames} swap失败${swapFailures} 静态保活=$staticMode)，先请求I帧")
                    requestSyncFrame("看门狗无输出")
                    lastOutputMs = nowMs // 给 I 帧请求一个窗口
                } else {
                    restartEncoder("渲染持续但编码器无输出")
                    lastOutputMs = SystemClock.elapsedRealtime()
                    renderedAtLastOutput = renderedFrames
                    watchdogStage = 0
                }
            }

            // 自适应码率（静态保活期不评估）
            if (!staticMode && nowMs - evalStartMs >= 2_000) {
                val sentFps = (framesEncoded - evalFramesStart) * 1000.0 / (nowMs - evalStartMs)
                val avgCb = if (callbackCount > 0) callbackMsSum / callbackCount else 0.0
                if (adapter.evaluate(sentFps, fps, avgCb)) {
                    try {
                        val params = android.os.Bundle()
                        params.putInt(MediaCodec.PARAMETER_KEY_VIDEO_BITRATE, adapter.bitrate)
                        codec?.setParameters(params)
                    } catch (_: Exception) {}
                    bitrate = adapter.bitrate
                    log("编码参数变化: 码率调整为${bitrate / 1_000_000.0}Mbps " +
                        "(实发${"%.1f".format(sentFps)}帧/秒 目标$fps 回调平均${"%.1f".format(avgCb)}ms 画布${width}x$height)")
                }
                evalStartMs = nowMs; evalFramesStart = framesEncoded
                callbackMsSum = 0.0; callbackCount = 0
            }

            // 节拍：静态期有新帧立即唤醒恢复
            val effFps = AutoFallback.effectiveFps(fps, staticMode)
            val target = 1000L / effFps
            var remain = frameStart + target - SystemClock.elapsedRealtime()
            val countAtSleep = captureFrames
            while (remain > 0 && !stopRequested && shouldContinue()) {
                Thread.sleep(minOf(remain, 10L))
                if (staticMode && captureFrames != countAtSleep) break
                remain = frameStart + target - SystemClock.elapsedRealtime()
            }
        }
    }

    private fun renderFrame(mirror: Boolean, elapsedMs: Long) {
        GLES20.glBindFramebuffer(GLES20.GL_FRAMEBUFFER, 0)
        GLES20.glViewport(0, 0, width, height)
        GLES20.glClearColor(0f, 0f, 0f, 1f)
        GLES20.glClear(GLES20.GL_COLOR_BUFFER_BIT)
        GLES20.glUseProgram(program)
        val posLoc = GLES20.glGetAttribLocation(program, "aPosition")
        val texLoc = GLES20.glGetAttribLocation(program, "aTexCoord")
        val matLoc = GLES20.glGetUniformLocation(program, "uTexMatrix")
        val modeLoc = GLES20.glGetUniformLocation(program, "uMode")
        val timeLoc = GLES20.glGetUniformLocation(program, "uTime")
        val resLoc = GLES20.glGetUniformLocation(program, "uResolution")
        val samplerLoc = GLES20.glGetUniformLocation(program, "uTexture")

        val useTexture = mirror && hasTextureFrame
        if (useTexture) {
            val r = AutoFallback.fitRect(capW, capH, width, height)
            // GL viewport 原点在左下，fitRect 的 dy 是左上原点，需翻转
            GLES20.glViewport(r[0], height - r[1] - r[3], r[2], r[3])
            GLES20.glActiveTexture(GLES20.GL_TEXTURE0)
            GLES20.glBindTexture(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, texId)
            GLES20.glUniform1i(samplerLoc, 0)
            GLES20.glUniformMatrix4fv(matLoc, 1, false, texMatrix, 0)
            GLES20.glUniform1i(modeLoc, 0)
        } else {
            // 测试图，或镜像尚无首帧时用测试图占位（车机/自测能看出在推流而非黑屏冻住）
            GLES20.glUniformMatrix4fv(matLoc, 1, false, IDENTITY, 0)
            GLES20.glUniform1i(modeLoc, 1)
            GLES20.glUniform1f(timeLoc, elapsedMs / 1000f)
            GLES20.glUniform2f(resLoc, width.toFloat(), height.toFloat())
        }
        GLES20.glEnableVertexAttribArray(posLoc)
        GLES20.glVertexAttribPointer(posLoc, 2, GLES20.GL_FLOAT, false, 0, QUAD_POS)
        GLES20.glEnableVertexAttribArray(texLoc)
        GLES20.glVertexAttribPointer(texLoc, 2, GLES20.GL_FLOAT, false, 0, QUAD_TEX)
        GLES20.glDrawArrays(GLES20.GL_TRIANGLE_STRIP, 0, 4)
        GLES20.glDisableVertexAttribArray(posLoc)
        GLES20.glDisableVertexAttribArray(texLoc)
        // 不 glFinish：swapBuffers 的队列背压足够，避免后台 GPU 停摆时堵死编码线程/看门狗
    }

    private fun teardown() {
        try { vdisplay?.release() } catch (_: Exception) {}
        vdisplay = null
        try { surfaceTexture?.release() } catch (_: Exception) {}
        surfaceTexture = null
        try { captureSurface?.release() } catch (_: Exception) {}
        captureSurface = null
        try { codec?.stop() } catch (_: Exception) {}
        try { codec?.release() } catch (_: Exception) {}
        codec = null
        try { codecInputSurface?.release() } catch (_: Exception) {}
        codecInputSurface = null
        try {
            if (eglDisplay != EGL14.EGL_NO_DISPLAY) {
                EGL14.eglMakeCurrent(eglDisplay, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_CONTEXT)
                if (eglSurface != EGL14.EGL_NO_SURFACE) EGL14.eglDestroySurface(eglDisplay, eglSurface)
                if (eglContext != EGL14.EGL_NO_CONTEXT) EGL14.eglDestroyContext(eglDisplay, eglContext)
                EGL14.eglTerminate(eglDisplay)
            }
        } catch (_: Exception) {}
        eglSurface = EGL14.EGL_NO_SURFACE; eglContext = EGL14.EGL_NO_CONTEXT; eglDisplay = EGL14.EGL_NO_DISPLAY
        try { handlerThread?.quitSafely() } catch (_: Exception) {}
        handlerThread = null
    }

    companion object {
        private val IDENTITY = floatArrayOf(
            1f, 0f, 0f, 0f, 0f, 1f, 0f, 0f, 0f, 0f, 1f, 0f, 0f, 0f, 0f, 1f)
        private fun floatBuffer(values: FloatArray): FloatBuffer =
            ByteBuffer.allocateDirect(values.size * 4).order(ByteOrder.nativeOrder())
                .asFloatBuffer().apply { put(values); position(0) }
        // 全屏四边形（位置与纹理坐标对应，纹理原点左下）
        private val QUAD_POS = floatBuffer(floatArrayOf(-1f, -1f, 1f, -1f, -1f, 1f, 1f, 1f))
        private val QUAD_TEX = floatBuffer(floatArrayOf(0f, 0f, 1f, 0f, 0f, 1f, 1f, 1f))
    }
}
