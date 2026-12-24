package com.example.hicarprobe

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.IBinder

/** 手机镜像状态：模式开关 + 已授权的 MediaProjection（前台服务保活）。 */
object MirrorState {
    @Volatile var mirrorMode = true
    @Volatile var projection: MediaProjection? = null
    @Volatile var projectionUsed = false
    /** 每次新授权递增；推流中检测到变化可热换采集面（授权失效自动恢复）。 */
    @Volatile var projectionVersion = 0
    @Volatile var densityDpi = 320
    @Volatile var phoneW = 0
    @Volatile var phoneH = 0
    @Volatile var captureW = 0
    @Volatile var captureH = 0
    @Volatile var log: ((String) -> Unit)? = null
    /** 录屏被系统停止时回调（MainActivity 自动弹授权）。 */
    @Volatile var onProjectionStopped: (() -> Unit)? = null
    fun say(m: String) { log?.invoke(m) }
    /** 镜像是否需要（重新）授权才能采集。 */
    fun needsAuth(): Boolean = mirrorMode && (projection == null || projectionUsed)
}

/**
 * 保活前台服务（自动兜底版）：
 * - 双类型 mediaProjection+connectedDevice（Manifest 同步声明），后台不易被 HyperOS 冻结/杀；
 * - 通知栏常驻，点击一键回主界面恢复；进程被杀后系统以 START_STICKY 重启本服务，
 *   重启时发「点击恢复投屏」通知（带 recover 标记，主界面自动走一键投屏）；
 * - 授权数据经 Intent 传入（resultCode + data），只在本进程内使用。
 */
class MirrorService : Service() {
    private var wakeLock: android.os.PowerManager.WakeLock? = null
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val restarted = intent == null
        val resultCode = intent?.getIntExtra("resultCode", 0) ?: 0
        @Suppress("DEPRECATION")
        val data: Intent? = intent?.getParcelableExtra("data")
        val hasGrant = resultCode != 0 && data != null
        // 先进前台再取 projection。双类型优先，系统拒绝时逐级降级，绝不因类型崩溃。
        val title = if (restarted) "HiCar 投屏进程已重启" else "HiCar 手机镜像"
        val text = when {
            restarted -> "点击恢复投屏（自动重新授权并连接车机）"
            hasGrant -> "录屏授权已生效，连接车机后将镜像手机画面"
            else -> "投屏保活中，点击回主界面"
        }
        startForegroundCompat(title, text, withProjectionType = hasGrant || MirrorState.projection != null)
        if (restarted) {
            MirrorState.say("保活服务被系统重启（进程曾被杀），通知栏可一键恢复投屏")
        }
        if (hasGrant) {
            // 自测/投屏后台保活：旧版只有 Stage3 有 WakeLock，自测退后台无锁易被系统节流
            try {
                if (wakeLock?.isHeld != true) {
                    val pm = getSystemService(android.os.PowerManager::class.java)
                    wakeLock = pm.newWakeLock(
                        android.os.PowerManager.PARTIAL_WAKE_LOCK, "HiCarProbe:Mirror").apply {
                        setReferenceCounted(false)
                        acquire(12 * 60 * 60 * 1000L)
                    }
                    MirrorState.say("后台保活: WakeLock已持有（自测/投屏退后台编码不被节流）")
                }
            } catch (e: Exception) {
                MirrorState.say("WakeLock获取失败: ${e.message}（请保持亮屏并确认电量无限制）")
            }
            try {
                val mpm = getSystemService(MediaProjectionManager::class.java)
                val proj = mpm.getMediaProjection(resultCode, data)
                val dm = resources.displayMetrics
                MirrorState.phoneW = dm.widthPixels; MirrorState.phoneH = dm.heightPixels
                MirrorState.densityDpi = dm.densityDpi
                MirrorState.captureW = dm.widthPixels; MirrorState.captureH = dm.heightPixels
                var lastResizeLogMs = 0L
                proj.registerCallback(object : MediaProjection.Callback() {
                    override fun onCapturedContentResize(width: Int, height: Int) {
                        // 同尺寸忽略；只更新尺寸供合成缩放，日志节流防刷屏（旧版一轮93条）
                        if (width == MirrorState.captureW && height == MirrorState.captureH) return
                        MirrorState.captureW = width; MirrorState.captureH = height
                        val now = System.currentTimeMillis()
                        if (now - lastResizeLogMs > 1_000) {
                            lastResizeLogMs = now
                            MirrorState.say("镜像采集内容尺寸变化 ${width}x$height (横竖屏切换), 固定画布只改合成缩放")
                        }
                    }
                    override fun onStop() {
                        MirrorState.say("镜像录屏已被系统停止（授权失效），将自动重新弹授权")
                        MirrorState.projection = null
                        MirrorState.projectionUsed = false
                        try { MirrorState.onProjectionStopped?.invoke() } catch (_: Exception) {}
                    }
                }, null)
                MirrorState.projection = proj
                MirrorState.projectionUsed = false
                MirrorState.projectionVersion++
                MirrorState.mirrorMode = true
                MirrorState.say("★ 录屏授权成功，镜像模式已开启：连接车机后车机将显示手机画面")
            } catch (e: Exception) {
                MirrorState.say("录屏授权失败: ${e.javaClass.simpleName}: ${e.message}，将回退测试画面")
            }
        }
        return START_STICKY
    }

    private fun startForegroundCompat(title: String, text: String, withProjectionType: Boolean) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel("mirror", "HiCar手机镜像", NotificationManager.IMPORTANCE_LOW))
        val openIntent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            putExtra("recover", true)
        }
        val pi = PendingIntent.getActivity(
            this, 7002, openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val notif = Notification.Builder(this, "mirror")
            .setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_menu_share)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT < 29) {
            startForeground(7001, notif); return
        }
        val dual = ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION or
            ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
        val attempts = if (withProjectionType) listOf(dual, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION)
            else listOf(ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE, dual)
        var lastError: Exception? = null
        for (type in attempts) {
            try {
                startForeground(7001, notif, type)
                MirrorState.say("保活前台服务已启动 类型=${typeName(type)}")
                return
            } catch (e: Exception) { lastError = e }
        }
        // 最后兜底：无类型启动（旧系统路径），失败也不崩
        try { startForeground(7001, notif) } catch (e: Exception) {
            MirrorState.say("保活前台服务启动失败: ${e.javaClass.simpleName}: ${e.message} (此前=${lastError?.message})")
        }
    }

    private fun typeName(type: Int): String = when (type) {
        ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION or
            ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE -> "mediaProjection+connectedDevice双类型"
        ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION -> "mediaProjection"
        ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE -> "connectedDevice"
        else -> type.toString()
    }
}
