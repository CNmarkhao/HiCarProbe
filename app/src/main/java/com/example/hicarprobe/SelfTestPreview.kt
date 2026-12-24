package com.example.hicarprobe

import android.graphics.ImageFormat
import android.media.ImageReader
import android.media.MediaCodec
import android.media.MediaFormat
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import android.view.Surface

/**
 * 本机自测预览（不用上车）：与真实投屏共用 MirrorEncoder GL 编码管线，
 * 编码输出回环喂本机解码器计数/预览。验证采集/编码/横竖屏/后台/清晰度。
 *
 * 后台修复要点（2026-12-24 晚日志：退后台编码归零 + Released state 异常）：
 * - 编码走共享 GL 管线，不再 CPU 位图拷贝 + lockCanvas；
 * - 解码器默认输出到本机 dummy ImageReader 表面，不绑 Activity 的 SurfaceView：
 *   退后台预览表面销毁只切换显示目标，解码/编码计数继续，不再 Released 崩溃；
 *   回前台预览表面恢复时再切回显示；
 * - 独立统计线程每秒打日志，编码真停滞时也能看出停在哪一环。
 */
class SelfTestPreview(
    private val log: (String) -> Unit,
    private val onStats: (String) -> Unit,
) {
    @Volatile var running = false
        private set
    @Volatile var previewSurface: Surface? = null
    private var thread: Thread? = null
    private var statsThread: Thread? = null
    @Volatile private var encoder: MirrorEncoder? = null

    fun start(): Boolean {
        if (running) return true
        if (MirrorState.projection == null || MirrorState.projectionUsed) {
            log("自测预览: 需要录屏授权（授权后自动开始）")
            return false
        }
        running = true
        thread = Thread { runLoop() }.apply { isDaemon = true; name = "selftest-preview"; start() }
        return true
    }

    fun stop() {
        if (!running) return
        running = false
        encoder?.requestStop()
        log("自测预览: 停止中…")
    }

    private fun runLoop() {
        val width = AutoFallback.CANVAS_W
        val height = AutoFallback.CANVAS_H
        val fps = 30
        val decoderLock = Any()
        var decoder: MediaCodec? = null
        var dummyReader: ImageReader? = null
        var dummyThread: HandlerThread? = null
        var appliedPreview: Surface? = null
        var framesDecoded = 0L
        var decoderRestarts = 0
        val decInfo = MediaCodec.BufferInfo()

        fun makeDummyReader(): ImageReader {
            if (dummyThread == null) dummyThread = HandlerThread("selftest-dummy").apply { start() }
            val r = ImageReader.newInstance(width, height, ImageFormat.PRIVATE, 2)
            r.setOnImageAvailableListener({ rr ->
                try { rr.acquireLatestImage()?.close() } catch (_: Exception) {}
            }, Handler(dummyThread!!.looper))
            return r
        }
        fun buildDecoderLocked() {
            try { decoder?.stop() } catch (_: Exception) {}
            try { decoder?.release() } catch (_: Exception) {}
            if (dummyReader == null) dummyReader = makeDummyReader()
            val target = previewSurface?.takeIf { it.isValid } ?: dummyReader!!.surface
            appliedPreview = if (target === dummyReader!!.surface) null else target
            val format = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, width, height)
            val d = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
            d.configure(format, target, null, 0)
            d.start()
            decoder = d
        }
        fun feedDecoder(data: ByteArray, ptsUs: Long, flags: Int) {
            synchronized(decoderLock) {
                // 预览表面变化（退后台销毁/回前台恢复）：只切换解码显示目标，不动编码
                val want = previewSurface?.takeIf { it.isValid }
                if (want !== appliedPreview && decoder != null) {
                    try {
                        if (dummyReader == null) dummyReader = makeDummyReader()
                        decoder!!.setOutputSurface(want ?: dummyReader!!.surface)
                        appliedPreview = want
                        log(if (want == null) "自测预览表面已销毁(退后台): 解码切到后台计数模式，编码继续"
                            else "自测预览表面已恢复: 解码切回画面显示")
                    } catch (e: Exception) {
                        log("自测解码切换显示目标失败: ${e.javaClass.simpleName}: ${e.message}，重建解码器")
                        try { buildDecoderLocked() } catch (_: Exception) {}
                    }
                }
                try {
                    val d = decoder ?: return
                    val inIdx = d.dequeueInputBuffer(10_000)
                    if (inIdx >= 0) {
                        val inBuf = d.getInputBuffer(inIdx)
                        if (inBuf != null) {
                            inBuf.clear(); inBuf.put(data)
                            d.queueInputBuffer(inIdx, 0, data.size, ptsUs, flags)
                        }
                    }
                    var decIdx = d.dequeueOutputBuffer(decInfo, 0)
                    while (decIdx >= 0) {
                        try { d.releaseOutputBuffer(decIdx, true) } catch (_: Exception) {}
                        framesDecoded++
                        decIdx = d.dequeueOutputBuffer(decInfo, 0)
                    }
                } catch (e: IllegalStateException) {
                    // Released state：只重建解码器，绝不拖死编码管线
                    decoderRestarts++
                    log("自测解码器状态异常(Released类): ${e.message}，重建解码器第${decoderRestarts}次，编码不中断")
                    try { buildDecoderLocked() } catch (e2: Exception) {
                        log("自测解码器重建失败: ${e2.message}（编码仍继续，解码计数暂停）")
                        decoder = null
                    }
                } catch (e: Exception) {
                    log("自测解码异常: ${e.javaClass.simpleName}: ${e.message}（编码继续）")
                }
            }
        }

        try {
            synchronized(decoderLock) { buildDecoderLocked() }
            log("自测预览启动: 共享GL编码管线 采集长边${AutoFallback.CAPTURE_LONG_EDGE} -> 画布${width}x$height " +
                "-> 本机解码回环（退后台切后台计数模式，编码不中断）")
            val enc = MirrorEncoder(width, height, fps, log,
                onFrame = { data, ptsUs, flags -> feedDecoder(data, ptsUs, flags) },
                onEncoderRestart = {
                    synchronized(decoderLock) {
                        try { buildDecoderLocked() } catch (_: Exception) {}
                    }
                    log("自测: 编码器已重建，解码器已同步重建")
                })
            encoder = enc

            // 独立统计线程：编码停滞时也能每秒看出各计数停在哪
            statsThread = Thread {
                var lastMs = SystemClock.elapsedRealtime()
                var lastFrames = 0L
                var lastBytes = 0L
                while (running) {
                    try { Thread.sleep(1_000) } catch (_: InterruptedException) { break }
                    if (!running) break
                    val now = SystemClock.elapsedRealtime()
                    val frames = enc.framesEncoded
                    val bytes = enc.bytesEncoded
                    val realFps = (frames - lastFrames) * 1000.0 / (now - lastMs)
                    val realMbps = (bytes - lastBytes) * 8.0 / (now - lastMs) / 1000.0
                    val text = "自测预览中: 采集${enc.capW}x${enc.capH} 画布${width}x$height " +
                        "实发${"%.1f".format(realFps)}帧/秒 实测码率${"%.2f".format(realMbps)}Mbps " +
                        "已编码${frames}帧 已解码${framesDecoded}帧 采集新图${enc.captureFrames} " +
                        "已渲染${enc.renderedFrames}帧" +
                        (if (enc.staticMode) " 静态保活中(无新采集帧，编码持续)" else "") +
                        (if (previewSurface?.isValid != true) " [后台计数模式]" else "") +
                        (if (enc.encoderRestarts > 0) " 编码器重建${enc.encoderRestarts}次" else "")
                    onStats(text)
                    log(text)
                    lastMs = now; lastFrames = frames; lastBytes = bytes
                }
            }.apply { isDaemon = true; name = "selftest-stats"; start() }

            enc.run(mirror = true) { running }
        } catch (e: Exception) {
            log("自测预览异常: ${e.javaClass.simpleName}: ${e.message}")
            onStats("自测预览异常: ${e.message}（重新点自测预览可重试）")
        } finally {
            running = false
            encoder = null
            try { statsThread?.interrupt() } catch (_: Exception) {}
            synchronized(decoderLock) {
                try { decoder?.stop() } catch (_: Exception) {}
                try { decoder?.release() } catch (_: Exception) {}
                decoder = null
            }
            try { dummyReader?.close() } catch (_: Exception) {}
            try { dummyThread?.quitSafely() } catch (_: Exception) {}
            log("自测预览已停止（本次录屏授权已用，投屏前点连接投屏会重新授权）")
            onStats("自测预览已停止。投屏点上方「连接投屏」（会重新授权）")
        }
    }
}
