package com.example.hicarprobe

import android.Manifest
import android.app.Activity
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothSocket
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.ContentValues
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.provider.MediaStore
import android.provider.Settings
import android.text.method.ScrollingMovementMethod
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/**
 * HiCar 发送端探测: 阶段0+1 BLE 发现 + nearby 控制通道明文握手 (已真车通过);
 * 阶段2 HiChain 配对认证 (PIN 首次配对 / STS 免码重连);
 * 阶段3 WiFi入网 + DMSDP 会话 (收到车机 ANNOUNCE 为成功)。不做投屏、不含任何厂商密钥。
 * 判读: 车机回 TLV6=0 且帧明文 => 明文通过; TLV6!=0 或回加密帧(flag奇数) => 强制加密。
 */
class MainActivity : Activity() {

    private val ui = Handler(Looper.getMainLooper())
    private lateinit var verdictView: TextView
    @Volatile private var pendingAutoConnect = false
    @Volatile private var pendingAttempt = 0
    @Volatile private var lastUsePin = true
    @Volatile private var logExpanded = false
    @Volatile private var pendingConnectAfterScan = false
    @Volatile private var pendingSelfTest = false
    private var selfTest: SelfTestPreview? = null
    private lateinit var selfTestStats: TextView
    private lateinit var selfTestSurface: android.view.SurfaceView
    private val pendingUiLog = StringBuilder()
    @Volatile private var uiLogScheduled = false
    private lateinit var logPathView: TextView
    private lateinit var macInput: EditText
    private lateinit var qrInput: EditText
    private lateinit var pinInput: EditText
    private lateinit var pkgInput: EditText
    private lateinit var svcInput: EditText
    private lateinit var envInput: EditText
    private lateinit var identity: IdentityStore
    private lateinit var logView: TextView
    private lateinit var logScroll: ScrollView
    private val logBuf = StringBuilder()
    private val timeFmt = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)

    // 日志落盘: Download/HiCarProbe/hicarprobe-<时间戳>.log (MediaStore, 无需 root)
    private val logFileLock = Any()
    private var logFileOut: OutputStream? = null
    @Volatile private var logFileDisplayPath: String = "初始化中..."
    private var logFileErrorReported = false
    private var logFileFallbackTried = false

    private var scanning = false
    private val seenBle = HashSet<String>()
    @Volatile private var probing = false

    companion object {
        val FDEE: ParcelUuid = ParcelUuid.fromString("0000FDEE-0000-1000-8000-00805F9B34FB")
        val FE35: UUID = UUID.fromString("0000FE35-0000-1000-8000-00805F9B34FB")
        const val VERSION_TAG = "2026.12.24-bg-encode-fix"
        const val GITHUB_REPO_URL = "https://github.com/CNmarkhao/HiCarProbe"
        const val GITHUB_RELEASES_URL = "https://github.com/CNmarkhao/HiCarProbe/releases"
        const val LOG_EMAIL = "kaseygu@muse.ai"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // 防锁屏断连: 锁屏后系统可能暂停网络/进程, DMSDP保活中断会被车机判死
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        fun label(t: String, size: Float = 15f, bold: Boolean = false) = TextView(this).apply {
            text = t; textSize = size
            if (bold) setTypeface(typeface, Typeface.BOLD)
        }
        fun btn(t: String, fn: () -> Unit) = Button(this).apply {
            text = t; setOnClickListener { fn() }
        }
        fun row(vararg vs: android.view.View) = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            vs.forEach { addView(it, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)) }
        }

        // ===== 面向用户版布局：主操作固定顶部，次级/调试/日志在下方滚动区且默认折叠 =====
        val outer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 32, 32, 16)
        }
        val header = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        header.addView(label("HiCar 投屏", 22f, true))
        header.addView(label("★ 版本标识：12月24日晚 后台编码修复版（实测用这个）", 18f, true).apply {
            setTextColor(Color.RED)
            setBackgroundColor(Color.rgb(0xFF, 0xF3, 0xB0))
            setPadding(16, 12, 16, 12)
        })
        // 大字状态区：断连/失败时醒目提醒并告知下一步操作
        verdictView = label("状态: 输入车机连接码，点「连接投屏」", 20f, true).apply {
            setTextColor(Color.DKGRAY)
            setBackgroundColor(Color.rgb(0xEE, 0xF3, 0xF8))
            setPadding(16, 16, 16, 16)
        }
        header.addView(verdictView)
        header.addView(label("车机 HiCar 界面显示的 6 位连接码：", 14f))
        pinInput = EditText(this).apply {
            hint = "6位连接码"; setSingleLine(true); textSize = 22f
            inputType = android.text.InputType.TYPE_CLASS_NUMBER
        }
        header.addView(pinInput)
        header.addView(btn("★ 连接投屏") { connectOneKey() }.apply {
            textSize = 22f
            setPadding(16, 28, 16, 28)
        })
        header.addView(row(
            btn("停止投屏") {
                SessionControl.stopRequested = true
                log("用户点停止投屏: 将发TEARDOWN+DMSDP停止消息让车机清会话缓存，不再自动重连")
                setVerdict("正在正常停止投屏…", Color.DKGRAY)
            },
            btn("返回桌面用手机") {
                startActivity(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            },
        ))
        header.addView(label("点连接后：录屏弹窗选「开始」→ WiFi弹窗点「连接」，其余自动完成；失败会自动重连最多3次。投屏后可切导航用手机，别锁屏。", 12f))
        outer.addView(header)

        // 下方滚动区（次级功能），不抢主操作
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, 16, 0, 32)
        }
        logPathView = label("日志文件: 初始化中...", 13f).apply {
            setTextColor(Color.rgb(0x15, 0x65, 0xC0))
            setTextIsSelectable(true)
        }
        root.addView(logPathView)

        root.addView(label("便捷通道（小米直达，不经iPhone/夸克）", 16f, true))
        root.addView(row(
            btn("一键发送日志（邮件）") { sendLogsByEmail() },
            btn("打包全部日志ZIP") { packLogsOnly() },
        ))
        root.addView(label("发送日志: 自动打包全部日志zip，调邮件发到 kaseygu@muse.ai（小米需登录邮箱点发送；无邮件应用时走系统分享）。", 12f))
        root.addView(row(
            btn("检查更新/下载新版") { checkUpdate(openBrowserAfter = true) },
            btn("复制GitHub链接") { copyText("GitHub链接", GITHUB_RELEASES_URL) },
        ))
        root.addView(label("新版下载（小米浏览器直接打开）: https://github.com/CNmarkhao/HiCarProbe/releases", 12f).apply {
            setTextIsSelectable(true)
        })

        root.addView(label("自测预览（不用上车）", 16f, true))
        root.addView(label("小米自己投给自己：本机采集→编码→解码显示预览，验证横竖屏/后台/清晰度。会用掉本次录屏授权，之后投屏会重新授权。", 12f))
        selfTestStats = label("自测未启动", 13f)
        root.addView(selfTestStats)
        selfTestSurface = android.view.SurfaceView(this).apply {
            visibility = android.view.View.GONE
            holder.addCallback(object : android.view.SurfaceHolder.Callback {
                override fun surfaceCreated(holder: android.view.SurfaceHolder) {
                    selfTest?.previewSurface = holder.surface
                }
                override fun surfaceChanged(holder: android.view.SurfaceHolder, f: Int, w: Int, h: Int) {
                    selfTest?.previewSurface = holder.surface
                }
                override fun surfaceDestroyed(holder: android.view.SurfaceHolder) {
                    selfTest?.previewSurface = null
                }
            })
        }
        val previewHeightPx = (220 * resources.displayMetrics.density).toInt()
        root.addView(selfTestSurface, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, previewHeightPx))
        root.addView(row(
            btn("自测预览") { startSelfTest() },
            btn("停止自测") { selfTest?.stop() },
        ))
        root.addView(label("设置与说明", 16f, true))
        root.addView(btn("电量设无限制（后台保活必做）") { requestBatteryUnrestricted() })
        root.addView(label("后台保活: 电量设「无限制」并允许自启动/后台运行，退后台导航画面才持续更新。", 12f))
        root.addView(label("网络说明: 无HiCar接口可借车机网络（官方共享是手机→车机方向）。本版只绑投屏socket、不绑全进程：①iPhone开个人热点→小米蓝牙配对iPhone→小米蓝牙设置对iPhone开「互联网访问」(蓝牙PAN，够导航/消息)；②小米若支持双WiFi并发，一路连车机一路连iPhone热点；③出发前离线下载导航地图/音乐最稳。", 12f))
        root.addView(label("断连怎么办: 先重新点「连接投屏」（会自动重连3次）；仍失败开关一次车机 WLAN 后再连；提示授权失效时点录屏弹窗「开始」。", 12f))

        // 日志默认折叠：展开才看，不抢滚动、不挡按钮；刷新已节流
        val logToggle = btn("展开日志（平时不用看）") {}
        root.addView(logToggle)
        logView = TextView(this).apply {
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
        }
        logScroll = ScrollView(this).apply {
            addView(logView)
            visibility = android.view.View.GONE
            setOnTouchListener { v, _ ->
                v.parent?.requestDisallowInterceptTouchEvent(true)
                false
            }
        }
        val logHeightPx = (320 * resources.displayMetrics.density).toInt()
        root.addView(logScroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, logHeightPx))
        logToggle.setOnClickListener {
            logExpanded = !logExpanded
            logScroll.visibility = if (logExpanded) android.view.View.VISIBLE else android.view.View.GONE
            logToggle.text = if (logExpanded) "收起日志" else "展开日志（平时不用看）"
            if (logExpanded) {
                synchronized(logBuf) { logView.text = logBuf.toString().takeLast(40000) }
                logScroll.post { logScroll.fullScroll(ScrollView.FOCUS_DOWN) }
            }
        }

        // 调试区默认折叠：协议细节不暴露在主界面
        val debugToggle = btn("调试工具（一般不用）") {}
        root.addView(debugToggle)
        val debugBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = android.view.View.GONE
        }
        root.addView(debugBox)
        debugToggle.setOnClickListener {
            val show = debugBox.visibility != android.view.View.VISIBLE
            debugBox.visibility = if (show) android.view.View.VISIBLE else android.view.View.GONE
            debugToggle.text = if (show) "收起调试工具" else "调试工具（一般不用）"
        }
        debugBox.addView(row(
            btn("测试画面模式") {
                MirrorState.mirrorMode = false
                log("已切换测试画面模式: 连接车机后推色条测试图")
                setVerdict("测试画面模式 (连接车机后推色条图)", Color.DKGRAY)
            },
            btn("请求权限") { requestPerms() },
        ))
        debugBox.addView(label("BLE 扫描（车机打开 HiCar 后点扫描，自动填 MAC）"))
        debugBox.addView(btn("开始/停止 BLE 扫描") { toggleScan() })
        debugBox.addView(label("车机蓝牙 MAC（自动填入，也可手输）"))
        macInput = EditText(this).apply { hint = "AA:BB:CC:DD:EE:FF"; setSingleLine(true) }
        debugBox.addView(macInput)
        debugBox.addView(row(
            btn("阶段3 PIN版") { startStage3(usePin = true) },
            btn("阶段3 STS版") { startStage3(usePin = false) },
        ))
        debugBox.addView(btn("USB有线探测") { probeUsb() })
        debugBox.addView(row(
            btn("阶段2 PIN配对") { startStage2(useSts = false) },
            btn("阶段2 STS免码") { startStage2(useSts = true) },
        ))
        debugBox.addView(label("二维码内容（粘贴 hicar://... 全文）"))
        qrInput = EditText(this).apply { hint = "hicar://car/connect?..." }
        debugBox.addView(qrInput)
        debugBox.addView(btn("解析二维码文本") { parseQr() })
        debugBox.addView(btn("RFCOMM 明文握手探测") { startProbe() })
        debugBox.addView(label("高级选项（一般不用改）"))
        pkgInput = EditText(this).apply { setText("com.example.hicarprobe"); setSingleLine(true) }
        svcInput = EditText(this).apply { setText("HICAR"); setSingleLine(true) }
        envInput = EditText(this).apply { setText("P_0@00000000000000"); setSingleLine(true) }
        debugBox.addView(row(pkgInput, svcInput))
        debugBox.addView(envInput)
        debugBox.addView(btn("清除长期身份与配对记录") {
            if (::identity.isInitialized) identity.clear()
        })
        debugBox.addView(row(
            btn("分享/导出日志") { shareLog() },
            btn("清空日志") { synchronized(logBuf) { logBuf.clear() }; logView.text = "" },
        ))

        val pageScroll = ScrollView(this).apply {
            isFillViewport = true
            addView(root, ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }
        outer.addView(pageScroll, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        setContentView(outer)


        initLogFile()
        MirrorState.log = { log(it) }
        MirrorState.densityDpi = resources.displayMetrics.densityDpi
        log("★ 版本标识：12月24日晚 后台编码修复版（实测用这个）")
        identity = IdentityStore(File(filesDir, "hichain-identity.properties")) { log(it) }
        log("HiCarProbe 启动. Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}), ${Build.MANUFACTURER} ${Build.MODEL}")
        log("日志文件: $logFileDisplayPath (用文件管理器到 Download/HiCarProbe 即可取, 无需 root)")
        log("摘要(TLV3)将用 ANDROID_ID 哈希前12位大写十六进制: ${summary()}")
        requestPerms()
        installGlobalExceptionHandler()
        // 录屏授权失效自动弹授权（投屏中热换采集面；非投屏时只提示）
        MirrorState.onProjectionStopped = {
            ui.post {
                when {
                    SessionControl.sessionActive && MirrorState.mirrorMode -> {
                        log("录屏授权失效且投屏中: 自动弹授权，点「开始」后采集面热换、投屏不中断；授权前持续推静态帧不断流")
                        setVerdict("录屏授权失效：请点「开始」重新授权，投屏自动恢复", Color.rgb(0xB0, 0x6A, 0x00))
                        requestMirror()
                    }
                    selfTest?.running == true -> {
                        // 旧版只处理投屏中，自测中授权被系统停止时无状态无恢复路径
                        log("录屏授权失效且自测中: 自动弹授权，点「开始」后自测采集面热换、编码不中断；授权前推静态帧")
                        setVerdict("录屏授权失效：请点「开始」重新授权，自测自动恢复", Color.rgb(0xB0, 0x6A, 0x00))
                        requestMirror()
                    }
                    else -> {
                        log("录屏授权已被系统停止（当前未投屏/未自测）: 下次点「连接投屏」或「自测预览」会重新弹授权")
                        setVerdict("录屏授权已失效，下次连接投屏/自测时重新授权即可", Color.rgb(0xB0, 0x6A, 0x00))
                    }
                }
            }
        }
        // 恢复最近连接参数（进程被杀/通知栏恢复）
        val prefs = getSharedPreferences("hicarprobe", MODE_PRIVATE)
        prefs.getString("lastMac", "")?.takeIf { it.isNotEmpty() }?.let {
            if (macInput.text.isNullOrBlank()) macInput.setText(it)
        }
        prefs.getString("lastPin", "")?.takeIf { it.isNotEmpty() }?.let {
            if (pinInput.text.isNullOrBlank()) pinInput.setText(it)
        }
        if (intent?.getBooleanExtra("recover", false) == true) handleRecoverIntent()
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (intent?.getBooleanExtra("recover", false) == true) handleRecoverIntent()
    }

    /** 通知栏一键恢复：填回上次MAC/连接码后自动走一键投屏（授权+连接）。 */
    private fun handleRecoverIntent() {
        log("通知栏一键恢复: 自动重新授权并连接车机（连接码若已变化请改后点一键投屏）")
        setVerdict("正在恢复投屏：授权后自动连接…", Color.DKGRAY)
        if (MirrorState.projection != null && !MirrorState.projectionUsed &&
            pinInput.text.toString().trim().length == 6) {
            startStage3(usePin = true)
        } else {
            pendingAutoConnect = true
            pendingAttempt = 0
            requestMirror()
        }
    }

    /** 全局异常兜底：写日志落盘 + 保存恢复标记 + 拉起主界面恢复，再交回系统默认处理。 */
    private fun installGlobalExceptionHandler() {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, e ->
            try {
                log("全局异常捕获 [${thread.name}]: ${e.javaClass.simpleName}: ${e.message}")
                log(e.stackTraceToString().take(3000))
                getSharedPreferences("hicarprobe", MODE_PRIVATE).edit()
                    .putBoolean("crashedRecover", true).apply()
                if (SessionControl.sessionActive) {
                    val intent = Intent(this, MainActivity::class.java).apply {
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                        putExtra("recover", true)
                    }
                    startActivity(intent)
                }
            } catch (_: Exception) {}
            previous?.uncaughtException(thread, e)
        }
    }

    /** 主按钮一键全流程：校验连接码 -> 缺MAC自动扫车机 -> 录屏授权 -> 连接投屏。 */
    private fun connectOneKey() {
        if (probing) { setVerdict("正在连接/投屏中，请稍等；要重连先点「停止投屏」", Color.DKGRAY); return }
        val pin = pinInput.text.toString().trim()
        if (pin.length != 6 || !pin.all { it.isDigit() }) {
            setVerdict("请先输入车机 HiCar 界面显示的 6 位连接码", Color.RED)
            pinInput.requestFocus()
            return
        }
        val mac = macInput.text.toString().trim().uppercase()
        if (!BluetoothAdapter.checkBluetoothAddress(mac)) {
            log("尚未保存车机MAC，自动扫描车机蓝牙广播…")
            setVerdict("正在寻找车机…请确认车机已打开 HiCar 界面", Color.DKGRAY)
            pendingConnectAfterScan = true
            if (!scanning) toggleScan()
            ui.postDelayed({
                if (pendingConnectAfterScan) {
                    pendingConnectAfterScan = false
                    setVerdict("没找到车机\n请确认车机 HiCar 界面已打开、手机蓝牙已开，再点「连接投屏」", Color.RED)
                }
            }, 20_000)
            return
        }
        MirrorState.mirrorMode = true
        lastUsePin = true
        if (MirrorState.projection != null && !MirrorState.projectionUsed) {
            startStage3(usePin = true)
        } else {
            pendingAutoConnect = true
            pendingAttempt = 0
            setVerdict("请点录屏弹窗「开始」，之后自动连接车机", Color.DKGRAY)
            requestMirror()
        }
    }

    private fun startSelfTest() {
        if (probing) { setVerdict("投屏进行中，不能同时自测；先停止投屏", Color.RED); return }
        if (selfTest?.running == true) { setVerdict("自测预览进行中（下方看画面与参数）", Color.DKGRAY); return }
        selfTestSurface.visibility = android.view.View.VISIBLE
        if (selfTest == null) selfTest = SelfTestPreview(
            log = { log(it) },
            onStats = { s -> ui.post { if (::selfTestStats.isInitialized) selfTestStats.text = s } })
        selfTest?.previewSurface = selfTestSurface.holder.surface
        if (MirrorState.projection == null || MirrorState.projectionUsed) {
            pendingSelfTest = true
            setVerdict("自测预览：请点录屏弹窗「开始」", Color.DKGRAY)
            requestMirror()
        } else {
            // 等 Surface 就绪一小会儿再启动
            ui.postDelayed({
                selfTest?.previewSurface = selfTestSurface.holder.surface
                if (selfTest?.start() == true) setVerdict("自测预览中（下方画面+实时参数），横竖翻转/退后台都可测", Color.rgb(0x1B, 0x7A, 0x2E))
            }, 300)
        }
    }

    // ---------- 手机镜像授权 ----------
    private fun requestMirror() {
        MirrorState.log = { log(it) }
        MirrorState.densityDpi = resources.displayMetrics.densityDpi
        try {
            val mpm = getSystemService(android.media.projection.MediaProjectionManager::class.java)
            @Suppress("DEPRECATION")
            startActivityForResult(mpm.createScreenCaptureIntent(), 7001)
            log("已弹出系统录屏授权, 请选「开始/立即开始」; 授权后前台服务保活, 再输连接码连车机")
        } catch (e: Exception) {
            log("录屏授权弹窗失败: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != 7001) return
        if (resultCode == RESULT_OK && data != null) {
            val svc = Intent(this, MirrorService::class.java).apply {
                putExtra("resultCode", resultCode)
                putExtra("data", data)
            }
            if (Build.VERSION.SDK_INT >= 26) startForegroundService(svc) else startService(svc)
            if (pendingSelfTest) {
                pendingSelfTest = false
                ui.postDelayed({ startSelfTest() }, 900)
            } else {
            setVerdict("录屏授权成功, 正在自动连接车机…", Color.rgb(0x1B, 0x7A, 0x2E))
            if (pendingAutoConnect) { pendingAutoConnect=false
                val att = pendingAttempt; pendingAttempt = 0
                ui.postDelayed({ if (pinInput.text.toString().trim().length==6) startStage3(usePin=lastUsePin, attempt=att)
                    else setVerdict("授权成功: 请输入6位连接码再点一键投屏", Color.rgb(0x1B,0x7A,0x2E)) }, 900) }
            }
        } else {
            log("用户取消录屏授权" + if (selfTest?.running == true || SessionControl.sessionActive)
                "（自测/投屏进行中：继续推静态帧，重新点「连接投屏」或「自测预览」可再授权恢复）"
                else ", 将推测试画面; 想镜像请重新点「授权录屏」")
            if (pendingAutoConnect) {
                pendingAutoConnect = false
                setVerdict("已取消授权，自动重连暂停；点一键投屏可继续", Color.rgb(0xB0, 0x6A, 0x00))
            }
            if (selfTest?.running != true && !SessionControl.sessionActive) MirrorState.mirrorMode = false
            pendingSelfTest = false
        }
    }

    // ---------- 日志 (内存 + 界面 + 实时落盘) ----------
    private fun log(msg: String) {
        val line = "[${timeFmt.format(Date())}] $msg\n"
        writeLogLine(line)
        // 界面日志节流批量刷新: 旧版每行append+全滚动在主线程造成卡顿/手机难用
        synchronized(pendingUiLog) { pendingUiLog.append(line)
            if (pendingUiLog.length > 20000) pendingUiLog.delete(0, pendingUiLog.length - 20000) }
        if (!uiLogScheduled) { uiLogScheduled = true
            ui.postDelayed({ uiLogScheduled = false
                val batch = synchronized(pendingUiLog) { val b = pendingUiLog.toString(); pendingUiLog.setLength(0); b }
                if (batch.isNotEmpty()) {
                    synchronized(logBuf) { logBuf.append(batch)
                        if (logBuf.length > 120000) logBuf.delete(0, logBuf.length - 120000) }
                    // 日志折叠时不刷新界面，避免抢滚动/挡按钮；展开时一次性显示
                    if (logExpanded && ::logView.isInitialized) {
                        logView.append(batch)
                        if (logView.text.length > 60000) logView.text = logView.text.takeLast(40000)
                        logScroll.fullScroll(ScrollView.FOCUS_DOWN)
                    }
                }
            }, 600) }
    }

    /** 创建日志文件: Android 10+ 走 MediaStore 写公共 Download/HiCarProbe (分区存储合规, 无需权限/root);
     *  Android 9 及以下直写公共 Download (需 WRITE_EXTERNAL_STORAGE, 见 Manifest maxSdk=28)。
     *  主路径失败时回退到应用外部目录, 并在界面明确报错, 不静默失败。 */
    private fun initLogFile() {
        val fileName = "hicarprobe-" +
            SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date()) + ".log"
        try {
            val out: OutputStream
            val display: String
            if (Build.VERSION.SDK_INT >= 29) {
                val values = ContentValues().apply {
                    put(MediaStore.MediaColumns.DISPLAY_NAME, fileName)
                    put(MediaStore.MediaColumns.MIME_TYPE, "text/plain")
                    put(MediaStore.MediaColumns.RELATIVE_PATH,
                        Environment.DIRECTORY_DOWNLOADS + "/HiCarProbe")
                }
                val uri = contentResolver.insert(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                    ?: throw IllegalStateException("MediaStore insert 返回 null")
                out = contentResolver.openOutputStream(uri, "wa")
                    ?: throw IllegalStateException("MediaStore openOutputStream 返回 null: $uri")
                // MediaStore 同名时会自动改名, 查回实际文件名保证显示路径准确
                var actualName = fileName
                try {
                    contentResolver.query(uri,
                        arrayOf(MediaStore.MediaColumns.DISPLAY_NAME), null, null, null)
                        ?.use { c -> if (c.moveToFirst()) c.getString(0)?.let { actualName = it } }
                } catch (_: Exception) { /* 查不到就用原名 */ }
                @Suppress("DEPRECATION")
                display = File(Environment.getExternalStorageDirectory(),
                    "Download/HiCarProbe/$actualName").absolutePath
            } else {
                @Suppress("DEPRECATION")
                val dir = File(
                    Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                    "HiCarProbe")
                if (!dir.exists() && !dir.mkdirs())
                    throw IllegalStateException("创建目录失败: ${dir.absolutePath} (是否已授予存储权限?)")
                val file = File(dir, fileName)
                out = FileOutputStream(file, true)
                display = file.absolutePath
            }
            synchronized(logFileLock) {
                logFileOut = BufferedOutputStream(out)
                logFileDisplayPath = display
            }
        } catch (e: Exception) {
            reportLogFileError("创建 Download/HiCarProbe 日志失败: ${e.javaClass.simpleName}: ${e.message}")
            openFallbackLogFile(fileName)
        }
        ui.post { logPathView.text = "日志文件: $logFileDisplayPath" }
    }

    /** 回退: /sdcard/Android/data/<包名>/files/logs/ (文件管理器可直接访问, 无需 root) */
    private fun openFallbackLogFile(fileName: String) {
        try {
            val base = getExternalFilesDir(null) ?: filesDir
            val dir = File(base, "logs")
            if (!dir.exists() && !dir.mkdirs())
                throw IllegalStateException("创建回退目录失败: ${dir.absolutePath}")
            val file = File(dir, fileName)
            synchronized(logFileLock) {
                try { logFileOut?.close() } catch (_: Exception) {}
                logFileOut = BufferedOutputStream(FileOutputStream(file, true))
                logFileDisplayPath = file.absolutePath
                logFileFallbackTried = true
            }
            reportLogFileError("已回退到应用外部目录日志: ${file.absolutePath}")
        } catch (e: Exception) {
            synchronized(logFileLock) {
                logFileOut = null
                logFileDisplayPath = "(落盘失败, 仅内存/分享导出)"
                logFileFallbackTried = true
            }
            reportLogFileError("回退日志也失败: ${e.javaClass.simpleName}: ${e.message}。日志仅存内存, 请用「分享/导出日志」导出")
        }
        ui.post { logPathView.text = "日志文件: $logFileDisplayPath" }
    }

    /** 同步追加一行并 flush; 失败时界面报错 (只报一次状态变化, 避免刷屏/递归) 并尝试回退。 */
    private fun writeLogLine(line: String) {
        synchronized(logFileLock) {
            val out = logFileOut ?: return
            try {
                out.write(line.toByteArray(Charsets.UTF_8))
                out.flush()
                logFileErrorReported = false
            } catch (e: Exception) {
                try { out.close() } catch (_: Exception) {}
                logFileOut = null
                if (!logFileErrorReported) {
                    logFileErrorReported = true
                    reportLogFileError("日志写入失败 ($logFileDisplayPath): ${e.javaClass.simpleName}: ${e.message}")
                }
                if (!logFileFallbackTried) {
                    val fileName = "hicarprobe-" +
                        SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date()) + ".log"
                    // openFallbackLogFile 内部会再次 synchronized 同一把锁 (Kotlin synchronized 可重入)
                    openFallbackLogFile(fileName)
                    try {
                        logFileOut?.let { it.write(line.toByteArray(Charsets.UTF_8)); it.flush() }
                    } catch (e2: Exception) {
                        reportLogFileError("回退日志写入也失败: ${e2.javaClass.simpleName}: ${e2.message}")
                    }
                }
            }
        }
    }

    /** 直接写界面+内存, 不走 log() 以免落盘失败时递归。 */
    private fun reportLogFileError(msg: String) {
        val line = "[${timeFmt.format(Date())}] ⚠️ $msg\n"
        ui.post {
            logBuf.append(line)
            if (::logView.isInitialized) {
                logView.append(line)
                logScroll.post { logScroll.fullScroll(ScrollView.FOCUS_DOWN) }
            }
        }
    }


    // ---------- USB有线探测 (骨架: 枚举+插拔日志, 判断有线通道角色) ----------
    private var usbReceiver: android.content.BroadcastReceiver? = null

    private fun probeUsb() {
        try {
            val um = getSystemService(android.content.Context.USB_SERVICE)
                as android.hardware.usb.UsbManager
            log("USB探测: accessoryList=${um.accessoryList?.map { "${it.manufacturer}/${it.model}/${it.version}" }}")
            val devices = um.deviceList
            log("USB探测: deviceList共${devices.size}个 (手机作host时枚举到的外设; 插车机线后若为空, 说明手机是device角色被车机枚举)")
            for ((name, dev) in devices) {
                log("USB设备 $name VID=0x${dev.vendorId.toString(16)} PID=0x${dev.productId.toString(16)} " +
                    "class=${dev.deviceClass}/${dev.deviceSubclass}/${dev.deviceProtocol} " +
                    "厂商=${dev.manufacturerName} 产品=${dev.productName} 接口数=${dev.interfaceCount} " +
                    "已有权限=${um.hasPermission(dev)}")
                for (i in 0 until dev.interfaceCount) {
                    val iface = dev.getInterface(i)
                    val eps = (0 until iface.endpointCount).map {
                        val ep = iface.getEndpoint(it)
                        "ep${ep.address} dir=${ep.direction} type=${ep.type} maxPkt=${ep.maxPacketSize}"
                    }
                    log("  接口$i id=${iface.id} class=${iface.interfaceClass}/${iface.interfaceSubclass}/${iface.interfaceProtocol} 端点=$eps")
                }
            }
            if (usbReceiver == null) {
                usbReceiver = object : android.content.BroadcastReceiver() {
                    override fun onReceive(ctx: android.content.Context?, intent: Intent?) {
                        log("USB广播: ${intent?.action} extras=${intent?.extras?.keySet()?.map { k -> "$k=${intent.extras?.get(k)}" }}")
                    }
                }
                val filter = android.content.IntentFilter().apply {
                    addAction(android.hardware.usb.UsbManager.ACTION_USB_DEVICE_ATTACHED)
                    addAction(android.hardware.usb.UsbManager.ACTION_USB_DEVICE_DETACHED)
                    addAction(android.hardware.usb.UsbManager.ACTION_USB_ACCESSORY_ATTACHED)
                    addAction(android.hardware.usb.UsbManager.ACTION_USB_ACCESSORY_DETACHED)
                    addAction("android.hardware.usb.action.USB_STATE")
                }
                if (Build.VERSION.SDK_INT >= 33) {
                    registerReceiver(usbReceiver, filter, android.content.Context.RECEIVER_EXPORTED)
                } else {
                    @Suppress("UnspecifiedRegisterReceiverFlag")
                    registerReceiver(usbReceiver, filter)
                }
                log("USB探测: 插拔广播监听已注册, 现在插/拔USB线都会落日志")
            }
            // 网卡快照: 插线/开USB网络共享后看 rndis0/ncm0/usb0 是否出现及IP
            try {
                val ifaces = java.net.NetworkInterface.getNetworkInterfaces()
                while (ifaces.hasMoreElements()) {
                    val ni = ifaces.nextElement()
                    val addrs = ni.inetAddresses.toList().map { it.hostAddress }
                    log("USB探测网卡: ${ni.name} up=${ni.isUp} mtu=${ni.mtu} 地址=$addrs")
                }
            } catch (e: Exception) { log("USB探测网卡枚举失败: ${e.message}") }
            // mDNS被动监听60秒: 车机若广播IP/端口(华为文档兼容兜底), 记录原始包
            Thread {
                try {
                    val sock = java.net.MulticastSocket(5353)
                    sock.soTimeout = 60_000
                    try {
                        sock.joinGroup(java.net.InetAddress.getByName("224.0.0.251"))
                    } catch (e: Exception) { log("USB mDNS加入组播失败: ${e.message} (仍单播监听)") }
                    log("USB mDNS监听开始 (60秒, 5353端口)")
                    val buf = ByteArray(4096)
                    val end = System.currentTimeMillis() + 60_000
                    while (System.currentTimeMillis() < end) {
                        val pkt = java.net.DatagramPacket(buf, buf.size)
                        try { sock.receive(pkt) } catch (_: java.net.SocketTimeoutException) { break }
                        val data = pkt.data.copyOf(pkt.length)
                        val printable = String(data, Charsets.UTF_8)
                            .filter { it.code in 32..126 }
                        log("USB mDNS RX ${pkt.length}B from ${pkt.address.hostAddress}: 可读串=$printable")
                    }
                    sock.close()
                    log("USB mDNS监听结束")
                } catch (e: Exception) {
                    log("USB mDNS监听失败: ${e.javaClass.simpleName}: ${e.message}")
                }
            }.apply { isDaemon = true }.start()
            log("USB探测提示: 有线完整通道需手机扮华为VID+NCM网卡, 无root不可行; 本探针证伪: 默认插线/USB网络共享RNDIS/NCM三组各等60秒看车机反应与mDNS")
            setVerdict("USB探测已记录日志 (插线后再点一次对比)", Color.DKGRAY)
        } catch (e: Exception) {
            log("USB探测失败: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    override fun onDestroy() {
        synchronized(logFileLock) {
            try { logFileOut?.flush(); logFileOut?.close() } catch (_: Exception) {}
            logFileOut = null
        }
        super.onDestroy()
    }

    private fun setVerdict(text: String, color: Int) {
        ui.post {
            verdictView.text = "状态: $text"
            verdictView.setTextColor(color)
        }
        log("=== 状态: $text ===")
    }

    private fun shareLog() {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "HiCarProbe 日志")
            putExtra(Intent.EXTRA_TEXT, logBuf.toString())
        }
        startActivity(Intent.createChooser(intent, "分享日志"))
    }

    // ---------- 权限 ----------
    private fun neededPerms(): Array<String> =
        if (Build.VERSION.SDK_INT >= 33)
            arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.NEARBY_WIFI_DEVICES)
        else if (Build.VERSION.SDK_INT >= 31)
            arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
        else
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)

    private fun hasPerms(): Boolean =
        neededPerms().all { checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }

    private fun requestPerms() {
        // Android 9 及以下写公共 Download 需存储权限 (不作蓝牙探测门槛, 没授予则日志走回退目录)
        val extra = (if (Build.VERSION.SDK_INT < 29)
            arrayOf(Manifest.permission.WRITE_EXTERNAL_STORAGE) else emptyArray()) +
            (if (Build.VERSION.SDK_INT >= 33)
                arrayOf(Manifest.permission.POST_NOTIFICATIONS) else emptyArray())
        val missing = (neededPerms() + extra)
            .filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        if (missing.isEmpty()) log("蓝牙权限已授予")
        else requestPermissions(missing.toTypedArray(), 1)
    }

    override fun onRequestPermissionsResult(code: Int, perms: Array<out String>, results: IntArray) {
        super.onRequestPermissionsResult(code, perms, results)
        log("权限结果: " + perms.indices.joinToString { "${perms[it]}=${if (results[it] == PackageManager.PERMISSION_GRANTED) "授予" else "拒绝"}" })
    }

    private fun adapter(): BluetoothAdapter? =
        (getSystemService(BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter

    // ---------- BLE 扫描 ----------
    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            val data = result.scanRecord?.getServiceData(FDEE) ?: return
            val addr = result.device.address ?: "?"
            val key = addr + "|" + data.toHex()
            if (!seenBle.add(key)) return
            log("BLE FDEE 广播: 地址=$addr RSSI=${result.rssi} 载荷(${data.size}B)=${data.toHexSpaced()}")
            log("  解析: " + parseBlePayload(data))
            ui.post {
                if (macInput.text.isNullOrBlank()) {
                    macInput.setText(addr)
                    log("  已自动填入 MAC (注意: 若为随机地址则连不上, 以二维码 mac 为准)")
                    if (pendingConnectAfterScan) {
                        pendingConnectAfterScan = false
                        log("已找到车机，自动继续连接投屏")
                        connectOneKey()
                    }
                }
            }
        }

        override fun onScanFailed(errorCode: Int) {
            log("BLE 扫描失败 errorCode=$errorCode")
            scanning = false
        }
    }

    private fun parseBlePayload(d: ByteArray): String {
        if (d.size < 11) return "长度不足11字节, 原始=${d.toHex()}"
        val sb = StringBuilder()
        sb.append("版本=${d[0].toInt() and 0xFF} 固定=${d[1].toInt() and 0xFF} ")
        val ability = d[2].toInt() and 0xFF
        sb.append("能力=0x%02X%s ".format(ability, if (ability == 0x0F) "(声明随机地址广播!)" else ""))
        if ((d[3].toInt() and 0xFF) == 0x03 && (d[7].toInt() and 0xFF) == 0x04) {
            val model = d.copyOfRange(4, 7).toHex().uppercase()
            val sub = d.copyOfRange(8, 9).toHex().uppercase()
            sb.append("车型编号 moduleid=$model submoduleid=$sub ")
        } else sb.append("tag03/04 位置异常 ")
        if ((d[9].toInt() and 0xFF) == 0x10) sb.append("序列号=${d[10].toInt() and 0xFF} ")
        if (d.size > 11) sb.append("附加=${d.copyOfRange(11, d.size).toHexSpaced()}")
        return sb.toString()
    }

    private fun toggleScan() {
        if (!hasPerms()) { log("缺权限, 先点请求权限"); requestPerms(); return }
        val ad = adapter()
        if (ad == null || !ad.isEnabled) { log("蓝牙未开启"); return }
        val scanner = ad.bluetoothLeScanner ?: run { log("无 BLE 扫描器"); return }
        if (scanning) {
            scanner.stopScan(scanCallback); scanning = false; log("BLE 扫描已停止")
        } else {
            seenBle.clear()
            val settings = ScanSettings.Builder()
                .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
            scanner.startScan(null, settings, scanCallback)
            scanning = true
            log("BLE 扫描中 (只显示 FDEE 广播)... 车机打开 HiCar 界面后应出现")
        }
    }

    // ---------- 二维码解析 ----------
    private fun parseQr() {
        val text = qrInput.text.toString().trim()
        if (text.isEmpty()) { log("二维码文本为空"); return }
        log("二维码原文: $text")
        val params = LinkedHashMap<String, String>()
        val q = text.substringAfter('?', "")
        for (part in q.split('&')) {
            val kv = part.split('=', limit = 2)
            if (kv.size == 2) params[kv[0]] = kv[1]
        }
        if (params.isEmpty()) { log("解析失败: 不是 hicar://car/connect?... 格式"); return }
        params.forEach { (k, v) -> log("  $k = $v") }
        params["mac"]?.let {
            macInput.setText(it.uppercase())
            log("已填入 MAC=${it.uppercase()}")
        } ?: log("警告: 二维码里没有 mac 参数")
        params["pin"]?.let {
            pinInput.setText(it)
            log("已填入连接码 pin=$it (阶段2 PIN配对用)")
        }
    }

    // ---------- 握手探测 ----------
    private fun summary(): String {
        val id = Settings.Secure.getString(contentResolver, Settings.Secure.ANDROID_ID) ?: "hicarprobe"
        val digest = MessageDigest.getInstance("SHA-256").digest(id.toByteArray())
        return digest.toHex().uppercase().substring(0, 12)
    }

    private fun startProbe() {
        if (probing) { log("探测进行中, 请等结束"); return }
        if (!hasPerms()) { log("缺权限, 先点请求权限"); requestPerms(); return }
        val mac = macInput.text.toString().trim().uppercase()
        if (!BluetoothAdapter.checkBluetoothAddress(mac)) {
            log("MAC 格式不对: '$mac' (应为 AA:BB:CC:DD:EE:FF)"); return
        }
        val ad = adapter()
        if (ad == null || !ad.isEnabled) { log("蓝牙未开启"); return }
        probing = true
        setVerdict("探测中...", Color.DKGRAY)
        Thread { probe(ad, mac) }.start()
    }

    private fun probe(ad: BluetoothAdapter, mac: String) {
        var socket: BluetoothSocket? = null
        try {
            if (scanning) { try { ad.bluetoothLeScanner?.stopScan(scanCallback) } catch (_: Exception) {}; scanning = false }
            ad.cancelDiscovery()
            val device: BluetoothDevice = ad.getRemoteDevice(mac)
            log("连接 RFCOMM FE35 -> $mac (安全通道优先)")
            socket = try {
                device.createRfcommSocketToServiceRecord(FE35).also { it.connect() }
            } catch (e: Exception) {
                log("安全 RFCOMM 失败(${e.message}), 改试非安全通道")
                device.createInsecureRfcommSocketToServiceRecord(FE35).also { it.connect() }
            }
            log("RFCOMM 已连接")
            runHandshake(socket)
        } catch (e: Exception) {
            log("连接失败: ${e.javaClass.simpleName}: ${e.message}")
            log("排查: 车机 HiCar 界面是否打开? MAC 是否为经典蓝牙公共地址(二维码 mac)? 手机与车机距离?")
            setVerdict("无法判定 (连接失败, 非协议结论)", Color.rgb(0xB0, 0x6A, 0x00))
        } finally {
            try { socket?.close() } catch (_: Exception) {}
            probing = false
            log("探测结束, socket 已关闭")
        }
    }

    private fun runHandshake(socket: BluetoothSocket) {
        val input: InputStream = socket.inputStream
        val output: OutputStream = socket.outputStream
        val decoder = Protocol.FrameDecoder()
        val frames = ArrayList<Protocol.Frame>()
        val readerDone = AtomicBoolean(false)

        val reader = Thread {
            val chunk = ByteArray(1024)
            try {
                while (true) {
                    val n = input.read(chunk)
                    if (n < 0) { log("对端关闭连接 (EOF)"); break }
                    if (n == 0) continue
                    val data = chunk.copyOf(n)
                    log("RX ${n}B: ${data.toHexSpaced()}")
                    for (f in decoder.feed(data)) {
                        synchronized(frames) { frames.add(f) }
                        describeFrame(f)
                    }
                }
            } catch (e: Exception) {
                log("读线程结束: ${e.javaClass.simpleName}: ${e.message}")
            } finally {
                readerDone.set(true)
            }
        }
        reader.isDaemon = true
        reader.start()

        // 车机连接建立后应先发明文 connectId 帧; 等最多 2.5s, 没等到也照发握手
        val waitStart = System.currentTimeMillis()
        while (System.currentTimeMillis() - waitStart < 2500 && !readerDone.get()) {
            val got = synchronized(frames) { frames.isNotEmpty() }
            if (got) break
            Thread.sleep(50)
        }
        synchronized(frames) {
            if (frames.isEmpty()) log("2.5s 内未收到车机首帧(connectId), 仍发送握手帧试探")
            else log("已收到车机首帧, 发送握手帧")
        }

        val hs = Protocol.handshakeFrame(summary())
        log("TX 握手帧 ${hs.size}B: ${hs.toHexSpaced()}")
        log("  载荷: TLV1{05} TLV3{\"${summary()}\\0\"} TLV5{00=声明不加密}")
        val sentAt = System.currentTimeMillis()
        output.write(hs); output.flush()

        // 等回复最多 10s; 收到明确 TLV6 后再多观察 2s 看后续帧是否明文
        var verdictAt = 0L
        while (System.currentTimeMillis() - sentAt < 10_000 && !readerDone.get()) {
            val v = judge(frames, sentAt)
            if (v != null && verdictAt == 0L) verdictAt = System.currentTimeMillis()
            if (verdictAt != 0L && System.currentTimeMillis() - verdictAt > 2000) break
            Thread.sleep(100)
        }
        Thread.sleep(300)
        if (decoder.buffered() > 0) log("缓冲残留未成帧 ${decoder.buffered()}B: ${decoder.bufferedHex()} (丢弃字节累计 ${decoder.discardedBytes})")

        when (judge(frames, sentAt)) {
            true -> setVerdict("明文通过 ✅ 车机接受 TLV5=0, 回 TLV6=0 且明文帧", Color.rgb(0x1B, 0x7A, 0x2E))
            false -> setVerdict("强制加密 ❌ 车机回 TLV6!=0 或加密帧, 明文路线不通", Color.RED)
            null -> {
                synchronized(frames) {
                    if (frames.isEmpty()) setVerdict("无法判定 (无任何回复帧, 可能车机未进入 HiCar 等待或 MAC/通道不对)", Color.rgb(0xB0, 0x6A, 0x00))
                    else setVerdict("无法判定 (收到帧但无 TLV6, 看日志原始字节分析)", Color.rgb(0xB0, 0x6A, 0x00))
                }
            }
        }
    }

    // ---------- 阶段2 HiChain ----------
    private fun androidId(): String =
        Settings.Secure.getString(contentResolver, Settings.Secure.ANDROID_ID) ?: "hicarprobe"

    private fun pseudoWifiMac(): String {
        // Android 应用拿不到真实 WiFi MAC (恒 02:00:00:00:00:00), 用 ANDROID_ID 派生
        // 稳定的本地管理单播地址上报车机; 车机是否校验未知, 日志里会注明。
        val h = MessageDigest.getInstance("SHA-256").digest(androidId().toByteArray(Charsets.UTF_8))
        val b = byteArrayOf(((h[0].toInt() and 0xFE) or 0x02).toByte(), h[1], h[2], h[3], h[4], h[5])
        return b.joinToString(":") { "%02x".format(it) }
    }

    /**
     * 尽量上报真实 wlan MAC: 车机连接串给的建议 IP (192.168.43.2) 疑似按上报 MAC 做
     * DHCP 预留, 上报伪 MAC 时实际分到 .123, 车机反连 HiSight 可能仍找建议 IP。
     * NetworkInterface 在部分机型/系统上能读到 wlan0 硬件地址; 读不到或为占位值时回退伪 MAC。
     */
    private fun wifiMacForCar(): Pair<String, String> {
        try {
            val ifaces = java.net.NetworkInterface.getNetworkInterfaces()
            while (ifaces.hasMoreElements()) {
                val iface = ifaces.nextElement()
                if (!iface.name.startsWith("wlan")) continue
                val hw = iface.hardwareAddress ?: continue
                if (hw.size != 6) continue
                val text = hw.joinToString(":") { "%02x".format(it) }
                if (text == "02:00:00:00:00:00" || text == "00:00:00:00:00:00") continue
                return text to "真实${iface.name}硬件地址"
            }
        } catch (e: Exception) {
            log("读wlan硬件地址失败: ${e.javaClass.simpleName}: ${e.message} (回退伪MAC)")
        }
        return pseudoWifiMac() to "伪MAC(读不到真实值)"
    }

    /**
     * 连接自动重试阶梯（自动兜底版）：首次失败后最多自动重连 3 次，用户零操作。
     * 蓝牙超时换 RFCOMM 通道/清 SDP 缓存；WiFi 发起帧超时注销网络请求等5秒重走 PIN；
     * 会话 abort 自动重走闭环；镜像授权已用/失效时自动弹授权（系统要求点一次「开始」），
     * 授权后自动继续剩余重连轮次。用户点「停止投屏」则不再重试并正常通知车机清缓存。
     */
    private fun startStage3(usePin: Boolean, attempt: Int = 0) {
        if (probing) { log("已有探测/认证进行中, 请等结束"); return }
        if (!hasPerms()) { log("缺权限, 先点请求权限"); requestPerms(); return }
        val mac = macInput.text.toString().trim().uppercase()
        if (!BluetoothAdapter.checkBluetoothAddress(mac)) {
            log("MAC 格式不对: '$mac' (应为 AA:BB:CC:DD:EE:FF)"); return
        }
        val ad = adapter()
        if (ad == null || !ad.isEnabled) { log("蓝牙未开启"); return }
        val pin = if (usePin) pinInput.text.toString().trim() else null
        if (usePin && (pin == null || pin.length != 6 || !pin.all { it.isDigit() })) {
            log("阶段3 PIN版需要先在下方连接码框输入车机当前显示的6位连接码"); return
        }
        if (attempt == 0) SessionControl.stopRequested = false
        lastUsePin = usePin
        // 保存最近连接参数：进程被杀后通知栏一键恢复时自动填回
        getSharedPreferences("hicarprobe", MODE_PRIVATE).edit()
            .putString("lastMac", mac).putString("lastPin", pin ?: "").apply()
        // 启动保活前台服务（双类型；已有授权时不覆盖投影）
        try {
            val svc = Intent(this, MirrorService::class.java)
            if (Build.VERSION.SDK_INT >= 26) startForegroundService(svc) else startService(svc)
        } catch (e: Exception) { log("保活服务启动失败: ${e.message} (继续连接)") }
        probing = true
        SessionControl.sessionActive = true
        setVerdict(
            if (attempt == 0) "阶段3运行中: ${if (usePin) "PIN配对" else "STS免码"} → WiFi协商 → 加入车机热点 → DMSDP → 等 ANNOUNCE…"
            else "正在自动重连第${attempt}次…", Color.DKGRAY)
        log("===== 阶段3 开始 (${if (usePin) "PIN版" else "STS版"}${if (attempt > 0) " 自动重连第${attempt}次" else ""}) 目标MAC=$mac =====")
        log("提醒: 手机无SIM靠WiFi, 加入车机热点后无外网属正常; 中途会弹系统WiFi连接确认框, 请点连接")
        val pkg = pkgInput.text.toString().trim().ifEmpty { "com.example.hicarprobe" }
        val svcName = svcInput.text.toString().trim().ifEmpty { "HICAR" }
        val env = envInput.text.toString().trim().ifEmpty { "P_0@00000000000000" }
        Thread {
            var curAttempt = attempt
            try {
                while (true) {
                    // 镜像重连需新授权（Android 每份录屏授权只能建一次采集面）：
                    // 自动弹授权，授权成功后由 onActivityResult 继续剩余轮次。
                    if (curAttempt > 0 && MirrorState.needsAuth() && !SessionControl.stopRequested) {
                        log("自动重连第${curAttempt}次需要新的录屏授权，自动弹授权框，点「开始」后自动继续连接")
                        pendingAutoConnect = true
                        pendingAttempt = curAttempt
                        probing = false
                        ui.post {
                            setVerdict("正在自动重连第${curAttempt}次：请点录屏授权「开始」，之后自动连接", Color.rgb(0xB0, 0x6A, 0x00))
                            requestMirror()
                        }
                        return@Thread
                    }
                    try {
                        if (scanning) {
                            try { ad.bluetoothLeScanner?.stopScan(scanCallback) } catch (_: Exception) {}
                            scanning = false
                        }
                        ad.cancelDiscovery()
                        val (wifiMac, wifiMacSource) = wifiMacForCar()
                        log("上报车机的WiFi MAC($wifiMacSource): $wifiMac")
                        val session = Stage3Session(
                            context = applicationContext,
                            adapter = ad,
                            mac = mac,
                            summary12Hex = summary(),
                            identity = identity,
                            selfAuthIdSeed = androidId(),
                            packageName = pkg,
                            serviceType = svcName,
                            envelopeVersion = env,
                            deviceName = (Build.MODEL ?: "Android").take(32),
                            wifiMac = wifiMac,
                            pin = pin,
                            log = { log(it) },
                            describeFrame = { describeFrame(it) },
                            onPrompt = { msg -> setVerdict(msg, Color.rgb(0xB0, 0x6A, 0x00)) },
                            attempt = curAttempt,
                        )
                        val desc = session.run()
                        when {
                            SessionControl.stopRequested || session.lastEndKind == "user_stop" -> {
                                setVerdict("已正常停止投屏（已通知车机清会话缓存）", Color.DKGRAY)
                                break
                            }
                            session.lastEndKind == "car_teardown" -> {
                                setVerdict("投屏已断开（车机结束会话）\n重新点「连接投屏」即可恢复；反复断开请开关一次车机 WLAN", Color.rgb(0xB0, 0x6A, 0x00))
                                break
                            }
                            session.lastEndKind == "abort" &&
                                AutoFallback.shouldRetry(curAttempt, SessionControl.stopRequested) -> {
                                // 会话 abort 自动重走连接闭环
                                curAttempt++
                                val delay = AutoFallback.retryDelayMs(AutoFallback.FailKind.SESSION_ABORT)
                                log("会话异常中断(abort): ${AutoFallback.retryActionText(AutoFallback.FailKind.SESSION_ABORT)}，${delay / 1000}秒后自动重连")
                                setVerdict("正在自动重连第${curAttempt}次（会话中断，自动恢复中，无需操作）", Color.rgb(0xB0, 0x6A, 0x00))
                                if (!sleepInterruptible(delay)) break
                                continue
                            }
                            else -> {
                                setVerdict("阶段3成功 ✅ $desc", Color.rgb(0x1B, 0x7A, 0x2E))
                                break
                            }
                        }
                    } catch (e: Exception) {
                        val step = when (e) {
                            is Stage3Session.Stage3Exception -> e.step
                            is Stage2Session.Stage2Exception -> e.step
                            else -> e.javaClass.simpleName
                        }
                        log("阶段3失败 [$step]: ${e.message}")
                        if (SessionControl.stopRequested || step == "用户停止") {
                            setVerdict("已正常停止投屏（已通知车机清会话缓存）", Color.DKGRAY)
                            break
                        }
                        if (!AutoFallback.shouldRetry(curAttempt, SessionControl.stopRequested)) {
                            setVerdict("连接失败（已自动重连${curAttempt}次）\n请这样做：1) 重新点「连接投屏」 2) 仍失败开关一次车机 WLAN 再连 3) 还不行点下方「一键发送日志」发回分析", Color.RED)
                            break
                        }
                        val kind = AutoFallback.classify(step, e.message ?: "")
                        curAttempt++
                        val delay = AutoFallback.retryDelayMs(kind)
                        log("自动兜底: 失败类型=$kind，${AutoFallback.retryActionText(kind)}，${delay / 1000}秒后自动重连第${curAttempt}次（共最多${AutoFallback.MAX_AUTO_RETRIES}次）")
                        setVerdict("正在自动重连第${curAttempt}次（${AutoFallback.retryActionText(kind)}，无需操作）", Color.rgb(0xB0, 0x6A, 0x00))
                        if (!sleepInterruptible(delay)) {
                            setVerdict("已正常停止投屏", Color.DKGRAY)
                            break
                        }
                        // 继续下一轮（蓝牙换通道/WiFi重走PIN均在会话内按轮次执行）
                    }
                }
            } catch (e: Throwable) {
                log("阶段3未捕获异常: ${e.javaClass.simpleName}: ${e.message}")
                setVerdict("阶段3异常 ❌ ${e.javaClass.simpleName}: ${e.message}", Color.RED)
            } finally {
                probing = false
                SessionControl.sessionActive = false
                log("===== 阶段3 结束, 日志文件: $logFileDisplayPath =====")
            }
        }.start()
    }

    /** 可被用户停止打断的等待；返回 false 表示用户已停止。 */
    private fun sleepInterruptible(ms: Long): Boolean {
        val end = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < end) {
            if (SessionControl.stopRequested) return false
            Thread.sleep(minOf(200L, end - System.currentTimeMillis()).coerceAtLeast(1L))
        }
        return !SessionControl.stopRequested
    }


    // ---------- 便捷通道：日志打包/邮件发送/检查更新（小米直达，不经iPhone/夸克） ----------
    /**
     * 打包 Download/HiCarProbe 全部日志为 zip 并写回同一目录，返回 zip 的 content Uri 与显示路径。
     * 经 MediaStore 读写（安卓17分区存储免root）；当前日志已实时落盘，打包前再补一行标记。
     */
    private fun packAllLogsZip(): Pair<android.net.Uri, String>? {
        return try {
            log("一键打包日志: 开始收集 Download/HiCarProbe 全部日志…")
            val zipName = "hicarprobe-logs-" +
                SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date()) + ".zip"
            val tmp = File(cacheDir, zipName)
            var count = 0
            java.util.zip.ZipOutputStream(BufferedOutputStream(FileOutputStream(tmp))).use { zip ->
                // 当前内存日志也打包一份，保证最新内容不丢
                zip.putNextEntry(java.util.zip.ZipEntry("current-session.log"))
                zip.write(logBuf.toString().toByteArray(Charsets.UTF_8))
                zip.closeEntry(); count++
                if (Build.VERSION.SDK_INT >= 29) {
                    val projection = arrayOf(
                        MediaStore.MediaColumns._ID,
                        MediaStore.MediaColumns.DISPLAY_NAME,
                        MediaStore.MediaColumns.RELATIVE_PATH)
                    contentResolver.query(
                        MediaStore.Downloads.EXTERNAL_CONTENT_URI, projection,
                        null, null, MediaStore.MediaColumns.DATE_ADDED + " DESC")?.use { c ->
                        val idIdx = c.getColumnIndexOrThrow(MediaStore.MediaColumns._ID)
                        val nameIdx = c.getColumnIndexOrThrow(MediaStore.MediaColumns.DISPLAY_NAME)
                        val pathIdx = c.getColumnIndex(MediaStore.MediaColumns.RELATIVE_PATH)
                        val seen = HashSet<String>()
                        while (c.moveToNext()) {
                            val name = c.getString(nameIdx) ?: continue
                            val rel = if (pathIdx >= 0) c.getString(pathIdx) ?: "" else ""
                            if (!name.endsWith(".log") || !rel.contains("HiCarProbe")) continue
                            if (!seen.add(name)) continue
                            val uri = android.content.ContentUris.withAppendedId(
                                MediaStore.Downloads.EXTERNAL_CONTENT_URI, c.getLong(idIdx))
                            try {
                                contentResolver.openInputStream(uri)?.use { input ->
                                    zip.putNextEntry(java.util.zip.ZipEntry(name))
                                    input.copyTo(zip)
                                    zip.closeEntry(); count++
                                }
                            } catch (e: Exception) {
                                log("打包跳过 $name: ${e.message}")
                            }
                        }
                    }
                }
            }
            // 写回 Download/HiCarProbe
            val display: String
            val outUri: android.net.Uri
            if (Build.VERSION.SDK_INT >= 29) {
                val values = ContentValues().apply {
                    put(MediaStore.MediaColumns.DISPLAY_NAME, zipName)
                    put(MediaStore.MediaColumns.MIME_TYPE, "application/zip")
                    put(MediaStore.MediaColumns.RELATIVE_PATH,
                        Environment.DIRECTORY_DOWNLOADS + "/HiCarProbe")
                }
                outUri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                    ?: throw IllegalStateException("MediaStore insert zip 返回 null")
                contentResolver.openOutputStream(outUri, "w")?.use { out ->
                    tmp.inputStream().use { it.copyTo(out) }
                } ?: throw IllegalStateException("MediaStore openOutputStream zip 返回 null")
                @Suppress("DEPRECATION")
                display = File(Environment.getExternalStorageDirectory(),
                    "Download/HiCarProbe/$zipName").absolutePath
            } else {
                @Suppress("DEPRECATION")
                val dir = File(Environment.getExternalStoragePublicDirectory(
                    Environment.DIRECTORY_DOWNLOADS), "HiCarProbe")
                dir.mkdirs()
                val dest = File(dir, zipName)
                tmp.copyTo(dest, overwrite = true)
                outUri = android.net.Uri.fromFile(dest)
                display = dest.absolutePath
            }
            log("★ 日志打包完成: 共${count}个日志文件 -> $display (${tmp.length()}字节)")
            outUri to display
        } catch (e: Exception) {
            log("日志打包失败: ${e.javaClass.simpleName}: ${e.message}")
            null
        }
    }

    /** 一键发送日志：打包 zip 后调邮件应用发到 kaseygu@muse.ai；无邮件应用时系统分享兜底。 */
    private fun sendLogsByEmail() {
        Thread {
            val packed = packAllLogsZip()
            ui.post {
                if (packed == null) {
                    setVerdict("日志打包失败，看日志区原因；也可手动到 Download/HiCarProbe 取日志", Color.RED)
                    return@post
                }
                val (uri, display) = packed
                val subject = "HiCarProbe 日志 ${SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date())} 后台编码修复版"
                val body = "HiCarProbe 后台编码修复版日志打包（附件zip）。\n日志包: $display\n版本: $VERSION_TAG"
                val mail = Intent(Intent.ACTION_SEND).apply {
                    type = "application/zip"
                    putExtra(Intent.EXTRA_EMAIL, arrayOf(LOG_EMAIL))
                    putExtra(Intent.EXTRA_SUBJECT, subject)
                    putExtra(Intent.EXTRA_TEXT, body)
                    putExtra(Intent.EXTRA_STREAM, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                try {
                    startActivity(Intent.createChooser(mail, "发送日志到 $LOG_EMAIL"))
                    log("已调起邮件/分享发送日志zip到 $LOG_EMAIL，请在邮件应用点发送（小米需已登录邮箱或选分享应用）")
                    setVerdict("日志已打包，请在弹出的邮件应用点「发送」", Color.rgb(0x1B, 0x7A, 0x2E))
                } catch (e: Exception) {
                    log("调起邮件失败: ${e.message}，改系统分享兜底")
                    try {
                        val share = Intent(Intent.ACTION_SEND).apply {
                            type = "application/zip"
                            putExtra(Intent.EXTRA_SUBJECT, subject)
                            putExtra(Intent.EXTRA_TEXT, body)
                            putExtra(Intent.EXTRA_STREAM, uri)
                            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        }
                        startActivity(Intent.createChooser(share, "分享日志zip"))
                    } catch (e2: Exception) {
                        log("系统分享也失败: ${e2.message}；zip已在 $display，可手动发送")
                        setVerdict("无可用邮件/分享应用，日志zip已存 Download/HiCarProbe", Color.RED)
                    }
                }
            }
        }.apply { isDaemon = true }.start()
    }

    private fun packLogsOnly() {
        Thread {
            val packed = packAllLogsZip()
            ui.post {
                if (packed != null) setVerdict("全部日志已打包: ${packed.second}", Color.rgb(0x1B, 0x7A, 0x2E))
                else setVerdict("日志打包失败，看日志区原因", Color.RED)
            }
        }.apply { isDaemon = true }.start()
    }

    /**
     * 检查更新：拉 GitHub Releases 最新版 tag 与本机版本比对；网络不可用静默（只记日志）。
     * 无论结果如何都可点开 Releases 页在小米浏览器直接下载新版 APK。
     */
    private fun checkUpdate(openBrowserAfter: Boolean) {
        log("检查更新: 本机版本=$VERSION_TAG，查询 $GITHUB_RELEASES_URL …")
        Thread {
            var latest: String? = null
            try {
                val conn = java.net.URL(
                    "https://api.github.com/repos/CNmarkhao/HiCarProbe/releases/latest")
                    .openConnection() as java.net.HttpURLConnection
                conn.connectTimeout = 5_000; conn.readTimeout = 5_000
                conn.setRequestProperty("Accept", "application/vnd.github+json")
                if (conn.responseCode == 200) {
                    val text = conn.inputStream.bufferedReader().readText()
                    latest = Regex("\"tag_name\"\\s*:\\s*\"([^\"]+)\"").find(text)?.groupValues?.get(1)
                } else {
                    log("检查更新: GitHub返回${conn.responseCode}（可能尚无Release），静默跳过")
                }
                conn.disconnect()
            } catch (e: Exception) {
                log("检查更新: 网络不可用静默跳过 (${e.javaClass.simpleName}: ${e.message})")
            }
            ui.post {
                when {
                    latest == null -> setVerdict("检查更新无结果（无网或尚无Release），可打开GitHub页手动看", Color.DKGRAY)
                    latest == VERSION_TAG -> setVerdict("已是最新版 $VERSION_TAG", Color.rgb(0x1B, 0x7A, 0x2E))
                    else -> setVerdict("发现新版 $latest（本机 $VERSION_TAG），打开GitHub下载页", Color.rgb(0xB0, 0x6A, 0x00))
                }
                if (openBrowserAfter) openUrl(GITHUB_RELEASES_URL)
            }
        }.apply { isDaemon = true }.start()
    }

    private fun openUrl(url: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(url)))
            log("已打开浏览器: $url（在小米上直接下载新版APK安装，不经iPhone/夸克）")
        } catch (e: Exception) {
            log("打开浏览器失败: ${e.message}；链接已显示在界面，可复制后手动打开: $url")
        }
    }

    private fun copyText(label: String, text: String) {
        try {
            val cm = getSystemService(android.content.ClipboardManager::class.java)
            cm.setPrimaryClip(android.content.ClipData.newPlainText(label, text))
            log("已复制$label: $text")
            setVerdict("已复制$label，可粘贴到浏览器打开", Color.rgb(0x1B, 0x7A, 0x2E))
        } catch (e: Exception) { log("复制失败: ${e.message}") }
    }

    /** 电量无限制：跳系统设置请求忽略电池优化（后台保活关键一步）。 */
    private fun requestBatteryUnrestricted() {
        try {
            val pm = getSystemService(android.os.PowerManager::class.java)
            if (pm.isIgnoringBatteryOptimizations(packageName)) {
                log("电量优化: 本应用已是无限制，后台保活条件满足")
                setVerdict("电量已设为无限制 ✅", Color.rgb(0x1B, 0x7A, 0x2E))
                return
            }
            log("电量优化: 正在跳系统设置，请选「无限制/允许后台运行」；小米还需在应用信息里开自启动+后台弹出")
            startActivity(Intent(
                android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                android.net.Uri.parse("package:$packageName")))
        } catch (e: Exception) {
            log("跳电量设置失败: ${e.message}，请手动: 设置→应用→HiCarProbe→电量→无限制")
            try {
                startActivity(Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    android.net.Uri.parse("package:$packageName")))
            } catch (_: Exception) {}
        }
    }

    private fun startStage2(useSts: Boolean) {
        if (probing) { log("已有探测/认证进行中, 请等结束"); return }
        if (!hasPerms()) { log("缺权限, 先点请求权限"); requestPerms(); return }
        val mac = macInput.text.toString().trim().uppercase()
        if (!BluetoothAdapter.checkBluetoothAddress(mac)) {
            log("MAC 格式不对: '$mac' (应为 AA:BB:CC:DD:EE:FF)"); return
        }
        val pin = pinInput.text.toString().trim()
        if (!useSts && !(pin.length == 6 && pin.all { it in '0'..'9' })) {
            log("连接码必须是6位数字, 当前='$pin' (车机 HiCar 界面显示的码, 或扫码解析自动填)")
            return
        }
        val ad = adapter()
        if (ad == null || !ad.isEnabled) { log("蓝牙未开启"); return }
        probing = true
        setVerdict("阶段2 ${if (useSts) "STS免码" else "PIN配对"} 进行中...", Color.DKGRAY)
        val pkg = pkgInput.text.toString().trim().ifEmpty { "com.example.hicarprobe" }
        val svc = svcInput.text.toString().trim().ifEmpty { "HICAR" }
        val env = envInput.text.toString().trim().ifEmpty { "P_0@00000000000000" }
        Thread {
            try {
                if (scanning) {
                    try { ad.bluetoothLeScanner?.stopScan(scanCallback) } catch (_: Exception) {}
                    scanning = false
                }
                ad.cancelDiscovery()
                val session = Stage2Session(
                    adapter = ad,
                    mac = mac,
                    summary12Hex = summary(),
                    identity = identity,
                    selfAuthIdSeed = Settings.Secure.getString(
                        contentResolver, Settings.Secure.ANDROID_ID) ?: "hicarprobe",
                    pin = if (useSts) null else pin,
                    packageName = pkg,
                    serviceType = svc,
                    envelopeVersion = env,
                    log = { log(it) },
                    describeFrame = { describeFrame(it) },
                )
                val result = session.run()
                result.sessionKey.fill(0) // 阶段2单独测试不保留会话密钥本体
                setVerdict(
                    "阶段2成功 ✅ ${result.mode} 会话密钥指纹=${result.sessionKeyFingerprint} " +
                        "车机=${result.peerAuthId.take(16)}…",
                    Color.rgb(0x1B, 0x7A, 0x2E))
            } catch (e: Stage2Session.Stage2Exception) {
                log("阶段2失败: ${e.message}")
                setVerdict("阶段2失败 ❌ ${e.message}", Color.RED)
            } catch (e: Exception) {
                log("阶段2异常: ${e.javaClass.simpleName}: ${e.message}")
                setVerdict("阶段2异常 ❌ ${e.javaClass.simpleName}: ${e.message}", Color.RED)
            } finally {
                probing = false
            }
        }.start()
    }

    /** true=明文通过, false=强制加密, null=未定 */
    private fun judge(frames: ArrayList<Protocol.Frame>, sentAt: Long): Boolean? {
        synchronized(frames) {
            for (f in frames) {
                if (f.encrypted) return false
                if (f.outerType == 0 && f.crcOk) {
                    try {
                        for (t in Protocol.parseTlvs(f.payload)) {
                            if (t.tag == 6 && t.value.isNotEmpty()) {
                                return t.value[0].toInt() == 0
                            }
                        }
                    } catch (_: Exception) { /* 继续看下一帧 */ }
                }
            }
        }
        return null
    }

    private fun describeFrame(f: Protocol.Frame) {
        val head = "帧: 外层类型=${f.outerType} 标志=${f.flag}(${if (f.encrypted) "加密" else "明文"}) " +
            "载荷${f.payload.size}B CRC=${if (f.crcOk) "OK" else "不符!"} 原始=${f.raw.toHexSpaced()}"
        log(head)
        if (f.encrypted) {
            log("  ⚠️ 加密帧: 标志值=${f.flagValue.toHexSpaced()} (含8字节种子), 载荷为密文=${f.payload.toHexSpaced()}")
            return
        }
        try {
            val tlvs = Protocol.parseTlvs(f.payload)
            log("  TLV解析: " + tlvs.joinToString(" | ") { it.describe() })
        } catch (e: Exception) {
            log("  载荷非 TLV 结构 (${e.message}): ${f.payload.toHexSpaced()}")
        }
    }
}
