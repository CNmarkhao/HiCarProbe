package com.example.hicarprobe

/**
 * 自动兜底版纯逻辑（无 Android 依赖，可 JVM 自检）：
 * 连接重试阶梯分类、RFCOMM 通道轮换、固定画布合成、横竖翻转防抖、
 * 自适应码率与静态帧保活判定。协议基线不在此文件内，不做任何改动。
 */
object AutoFallback {
    /** 自动重连最多 3 次（首次连接之外），界面显示「正在自动重连第N次」N=1..3。 */
    const val MAX_AUTO_RETRIES = 3

    enum class FailKind { BLUETOOTH, WIFI_INITIATOR, WIFI_JOIN, ANNOUNCE, DMSDP, SESSION_ABORT, PROJECTION, OTHER }

    /** 按失败步骤/信息分类，决定重试动作与等待时长。 */
    fun classify(step: String, message: String): FailKind {
        val s = step + " " + message
        return when {
            s.contains("WiFi发起帧") || s.contains("发起帧超时") -> FailKind.WIFI_INITIATOR
            s.contains("WiFi入网") || s.contains("网络不可用") || s.contains("热点") -> FailKind.WIFI_JOIN
            s.contains("等ANNOUNCE") || s.contains("ANNOUNCE") -> FailKind.ANNOUNCE
            s.contains("会话abort") || s.contains("HiSight异常") || s.contains("推流异常") ||
                s.contains("控制连接已被车机关闭") || s.contains("DMSDP控制连接已被") -> FailKind.SESSION_ABORT
            s.contains("录屏") || s.contains("投影") || s.contains("projection", true) -> FailKind.PROJECTION
            s.contains("DMSDP") || s.contains("业务20") -> FailKind.DMSDP
            s.contains("蓝牙") || s.contains("控制通道") || s.contains("握手") || s.contains("TLV6") ||
                s.contains("子通道") || s.contains("HiChain") || s.contains("认证") ||
                s.contains("数据通道协商") || s.contains("WiFi组网") -> FailKind.BLUETOOTH
            else -> FailKind.OTHER
        }
    }

    /** 重试前等待：WiFi 发起帧超时按方案等 5 秒让车机拆热点清缓存；其余 2~5 秒。 */
    fun retryDelayMs(kind: FailKind): Long = when (kind) {
        FailKind.WIFI_INITIATOR -> 5_000
        FailKind.WIFI_JOIN -> 5_000
        FailKind.ANNOUNCE -> 5_000
        FailKind.SESSION_ABORT -> 3_000
        FailKind.BLUETOOTH -> 2_000
        FailKind.DMSDP -> 3_000
        FailKind.PROJECTION -> 1_000
        FailKind.OTHER -> 3_000
    }

    fun retryActionText(kind: FailKind): String = when (kind) {
        FailKind.BLUETOOTH -> "断开蓝牙并换RFCOMM通道/刷新SDP缓存后重连"
        FailKind.WIFI_INITIATOR -> "注销WiFi网络请求，等5秒让车机清会话缓存后重走PIN"
        FailKind.WIFI_JOIN -> "注销WiFi网络请求，等5秒后重走PIN重新入网"
        FailKind.ANNOUNCE -> "完整清理会话，等5秒让车机清缓存后重走PIN"
        FailKind.DMSDP -> "完整清理会话后重走PIN"
        FailKind.SESSION_ABORT -> "会话异常中断，自动重走完整连接闭环"
        FailKind.PROJECTION -> "录屏授权失效，自动重新弹授权后继续"
        FailKind.OTHER -> "自动重走完整连接闭环"
    }

    /** attempt=0 首次；1..3 为自动重连轮次。超过上限不再重试。 */
    fun shouldRetry(attempt: Int, userStopped: Boolean): Boolean =
        !userStopped && attempt < MAX_AUTO_RETRIES

    /**
     * RFCOMM 通道轮换：0=安全优先（已验证基线），1=非安全优先，
     * 2=安全优先+刷新SDP缓存，3=非安全优先+刷新SDP缓存。
     */
    fun rfcommInsecureFirst(attempt: Int): Boolean = attempt % 2 == 1
    fun rfcommRefreshSdpCache(attempt: Int): Boolean = attempt >= 2

    // ---------- 固定画布（横竖屏） ----------
    const val CANVAS_W = 1750
    const val CANVAS_H = 720

    /**
     * 编码画布固定 1750x720：协商高度为 720 且宽度足够时一律用固定画布，
     * 编码器只创建一次、永不因横竖翻转重建；协商尺寸更小时退回协商尺寸（偶数）。
     */
    fun canvasSize(capW: Int, capH: Int): Pair<Int, Int> =
        if (capH == CANVAS_H && capW >= CANVAS_W) CANVAS_W to CANVAS_H
        else (capW - capW % 2).coerceAtLeast(2) to (capH - capH % 2).coerceAtLeast(2)

    /** 等比居中合成矩形（dx,dy,dw,dh）：横竖只改缩放，不改画布。 */
    fun fitRect(srcW: Int, srcH: Int, canvasW: Int, canvasH: Int): IntArray {
        if (srcW <= 0 || srcH <= 0) return intArrayOf(0, 0, canvasW, canvasH)
        val scale = minOf(canvasW.toFloat() / srcW, canvasH.toFloat() / srcH)
        val dw = (srcW * scale).toInt().coerceIn(1, canvasW)
        val dh = (srcH * scale).toInt().coerceIn(1, canvasH)
        return intArrayOf((canvasW - dw) / 2, (canvasH - dh) / 2, dw, dh)
    }

    /** 采集长边：960 太糊（竖屏内容还要再缩、横屏还要放大），提到 1440 并靠位图池控分配。 */
    const val CAPTURE_LONG_EDGE = 1440
    fun captureSize(srcW: Int, srcH: Int, fallbackW: Int, fallbackH: Int): Pair<Int, Int> {
        var cw = if (srcW > 0) srcW else fallbackW
        var ch = if (srcH > 0) srcH else fallbackH
        val longEdge = maxOf(cw, ch)
        if (longEdge > CAPTURE_LONG_EDGE) {
            val sc = CAPTURE_LONG_EDGE.toFloat() / longEdge
            cw = (cw * sc).toInt(); ch = (ch * sc).toInt()
        }
        return maxOf(2, cw - cw % 2) to maxOf(2, ch - ch % 2)
    }

    /**
     * 横竖翻转防抖：同尺寸忽略；同方向尺寸抖动忽略（只改合成缩放）；
     * 真翻转且距上次调整 >=1 秒才允许调整采集面。
     */
    class ResizeDebouncer(private val debounceMs: Long = 1_000) {
        private var curW = 0
        private var curH = 0
        private var lastAdjustMs = Long.MIN_VALUE / 2
        fun init(w: Int, h: Int) { curW = w; curH = h }
        fun shouldAdjust(newW: Int, newH: Int, nowMs: Long): Boolean {
            if (newW == curW && newH == curH) return false
            val flip = (newW > newH) != (curW > curH)
            if (!flip) return false
            if (nowMs - lastAdjustMs < debounceMs) return false
            lastAdjustMs = nowMs
            curW = newW; curH = newH
            return true
        }
    }

    // ---------- 自适应码率 / 静态保活 ----------
    /** 码率阶梯（bps）：起步 6Mbps（旧封顶 4Mbps 是模糊主因之一），好时升 8M，卡时降到 2.5M。 */
    val BITRATE_LADDER = intArrayOf(2_500_000, 4_000_000, 6_000_000, 8_000_000)
    const val BITRATE_START_INDEX = 2
    const val I_FRAME_INTERVAL_SEC = 2

    /**
     * 每评估窗口（约2秒）调一档：发送帧率明显低于目标或写socket平均耗时过高 -> 降一档；
     * 连续健康窗口累计达标 -> 升一档。返回新档位下标。
     */
    class BitrateAdapter(startIndex: Int = BITRATE_START_INDEX) {
        var index = startIndex.coerceIn(0, BITRATE_LADDER.lastIndex)
            private set
        private var healthyWindows = 0
        val bitrate: Int get() = BITRATE_LADDER[index]

        /** 返回 true 表示档位变化（调用方需 setParameters 并打日志）。 */
        fun evaluate(sentFps: Double, targetFps: Int, avgWriteMs: Double): Boolean {
            val congested = sentFps < targetFps * 0.7 || avgWriteMs > 25.0
            val healthy = sentFps >= targetFps * 0.9 && avgWriteMs < 8.0
            return when {
                congested -> {
                    healthyWindows = 0
                    if (index > 0) { index--; true } else false
                }
                healthy -> {
                    healthyWindows++
                    if (healthyWindows >= 3 && index < BITRATE_LADDER.lastIndex) {
                        healthyWindows = 0; index++; true
                    } else false
                }
                else -> { healthyWindows = 0; false }
            }
        }
    }

    /** 采集无新帧超过 2 秒进入静态保活（降帧推静态帧）；有新帧立即恢复。 */
    const val STATIC_AFTER_MS = 2_000L
    const val STATIC_FPS = 5
    fun isStatic(nowMs: Long, lastNewImageMs: Long): Boolean =
        nowMs - lastNewImageMs > STATIC_AFTER_MS
    fun effectiveFps(normalFps: Int, staticMode: Boolean): Int =
        if (staticMode) minOf(STATIC_FPS, normalFps) else normalFps

    /**
     * 编码器看门狗判定（后台编码修复版）：渲染持续但编码器无输出是旧版后台停滞判据。
     * 返回 0=正常，1=先请求I帧，2=原地重建编码器。
     */
    fun encoderWatchdog(renderedSinceOutput: Long, msSinceOutput: Long, fps: Int, stage: Int): Int =
        if (renderedSinceOutput >= fps && msSinceOutput > 4_000) {
            if (stage == 0) 1 else 2
        } else 0
}

/** 跨组件会话控制：用户正常停止标志（Stage3/HiSight/MainActivity 共用）。 */
object SessionControl {
    @Volatile var stopRequested = false
    @Volatile var sessionActive = false
}
