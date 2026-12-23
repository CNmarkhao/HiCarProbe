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
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // 防锁屏断连: 锁屏后系统可能暂停网络/进程, DMSDP保活中断会被车机判死
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 32, 32, 32)
        }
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

        root.addView(label("HiCar 发送端探测 (阶段1 明文 / 阶段2 HiChain / 阶段3 WiFi+DMSDP)", 20f, true))
        verdictView = label("结论: 尚未探测", 17f, true).apply { setTextColor(Color.DKGRAY) }
        root.addView(verdictView)
        logPathView = label("日志文件: 初始化中...", 13f).apply {
            setTextColor(Color.rgb(0x15, 0x65, 0xC0))
            setTextIsSelectable(true)
        }
        root.addView(logPathView)

        root.addView(label("1) BLE 扫描 FDEE 广播 (车机打开 HiCar 后点扫描)"))
        root.addView(row(
            btn("开始/停止 BLE 扫描") { toggleScan() },
            btn("请求权限") { requestPerms() },
        ))

        root.addView(label("2) 车机蓝牙 MAC (扫码解析或 BLE 扫描自动填入, 也可手输)"))
        macInput = EditText(this).apply { hint = "AA:BB:CC:DD:EE:FF"; setSingleLine(true) }
        root.addView(macInput)

        // 阶段3 PIN版入口最靠前 (STS仍报26, PIN版是主测入口; 连接码框紧贴按钮上方)
        root.addView(label("★ 阶段3 多路探针版 (PIN配对→WiFi入网→DMSDP→探针矩阵等ANNOUNCE)", 16f, true))
        root.addView(label("测试前: 车机停HiCar等待界面, 先开关一次车机WLAN (吉利系已知毛病临时恢复), 手机蓝牙+WiFi打开, 保持亮屏别锁屏。", 12f))
        pinInput = EditText(this).apply {
            hint = "6位连接码 (车机当前显示)"; setSingleLine(true)
            inputType = android.text.InputType.TYPE_CLASS_NUMBER
        }
        root.addView(pinInput)
        root.addView(btn("★ 阶段3 PIN版: 多路探针 (主测入口)") { startStage3(usePin = true) })
        root.addView(btn("阶段3 STS版 (STS仍报26, 一般不用)") { startStage3(usePin = false) })
        root.addView(label("阶段3说明: 点按钮后弹系统WiFi连接确认请点「连接」加入车机热点 (无外网正常), 等满约2分钟别退出, 探针矩阵逐档试探。成功=结论显示收到车机 ANNOUNCE。", 12f))
        root.addView(btn("USB有线探测: 枚举USB设备/配件 (插线前后各点一次)") { probeUsb() })
        root.addView(label("USB说明: 先点一次记录基线, 插上车机USB线再点一次; 日志记录VID/PID/接口/配件模式, 判断有线通道可行性。", 12f))

        root.addView(label("★ 阶段2 HiChain 配对", 16f, true))
        root.addView(row(
            btn("阶段2 PIN配对") { startStage2(useSts = false) },
            btn("阶段2 STS免码重连") { startStage2(useSts = true) },
        ))

        root.addView(label("二维码内容 (用任意扫码App扫车机二维码后粘贴 hicar://... 全文)"))
        qrInput = EditText(this).apply { hint = "hicar://car/connect?devicename=..&mac=..&moduleid=..&pin=..&ability=.." }
        root.addView(qrInput)
        root.addView(btn("解析二维码文本") { parseQr() })

        root.addView(label("3) RFCOMM FE35 明文握手探测 (声明 TLV5=0 不加密)"))
        root.addView(btn("开始探测连接") { startProbe() })

        root.addView(label("4) 阶段2 高级选项 (authService 身份字符串, 一般不用改)"))
        root.addView(label("authService 身份字符串 (已知变量, 车机是否校验未知, 可改后重试)"))
        pkgInput = EditText(this).apply { setText("com.example.hicarprobe"); setSingleLine(true) }
        svcInput = EditText(this).apply { setText("HICAR"); setSingleLine(true) }
        envInput = EditText(this).apply { setText("P_0@00000000000000"); setSingleLine(true) }
        root.addView(row(pkgInput, svcInput))
        root.addView(envInput)
        root.addView(btn("清除长期身份与配对记录") {
            if (::identity.isInitialized) identity.clear()
        })

        root.addView(row(
            btn("分享/导出日志") { shareLog() },
            btn("清空日志") { logBuf.clear(); logView.text = "" },
        ))

        logView = TextView(this).apply {
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
        }
        logScroll = ScrollView(this).apply {
            addView(logView)
            // 嵌套滚动: 在日志区内滑动时不让外层页面抢触摸
            setOnTouchListener { v, _ ->
                v.parent?.requestDisallowInterceptTouchEvent(true)
                false
            }
        }
        val logHeightPx = (320 * resources.displayMetrics.density).toInt()
        root.addView(logScroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, logHeightPx))
        // 整页可滚动 (控件超出一屏时阶段2等按钮够得着)
        val pageScroll = ScrollView(this).apply {
            isFillViewport = true
            addView(root, ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }
        setContentView(pageScroll)

        initLogFile()
        identity = IdentityStore(File(filesDir, "hichain-identity.properties")) { log(it) }
        log("HiCarProbe 启动. Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}), ${Build.MANUFACTURER} ${Build.MODEL}")
        log("日志文件: $logFileDisplayPath (用文件管理器到 Download/HiCarProbe 即可取, 无需 root)")
        log("摘要(TLV3)将用 ANDROID_ID 哈希前12位大写十六进制: ${summary()}")
        requestPerms()
    }

    // ---------- 日志 (内存 + 界面 + 实时落盘) ----------
    private fun log(msg: String) {
        val line = "[${timeFmt.format(Date())}] $msg\n"
        writeLogLine(line)
        ui.post {
            logBuf.append(line)
            logView.append(line)
            logScroll.post { logScroll.fullScroll(ScrollView.FOCUS_DOWN) }
        }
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
            verdictView.text = "结论: $text"
            verdictView.setTextColor(color)
        }
        log("=== 结论: $text ===")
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
        val extra = if (Build.VERSION.SDK_INT < 29)
            arrayOf(Manifest.permission.WRITE_EXTERNAL_STORAGE) else emptyArray()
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

    private fun startStage3(usePin: Boolean) {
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
        probing = true
        setVerdict("阶段3运行中: ${if (usePin) "PIN配对" else "STS免码"} → WiFi协商 → 加入车机热点 → DMSDP → 等 ANNOUNCE…", Color.DKGRAY)
        log("===== 阶段3 开始 (${if (usePin) "PIN版" else "STS版"}) 目标MAC=$mac =====")
        log("提醒: 手机无SIM靠WiFi, 加入车机热点后无外网属正常; 出现系统WiFi弹窗时请点「连接」")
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
                val (wifiMac, wifiMacSource) = wifiMacForCar()
                log("上报车机的WiFi MAC($wifiMacSource): $wifiMac")
                val desc = Stage3Session(
                    context = applicationContext,
                    adapter = ad,
                    mac = mac,
                    summary12Hex = summary(),
                    identity = identity,
                    selfAuthIdSeed = androidId(),
                    packageName = pkg,
                    serviceType = svc,
                    envelopeVersion = env,
                    deviceName = (Build.MODEL ?: "Android").take(32),
                    wifiMac = wifiMac,
                    pin = pin,
                    log = { log(it) },
                    describeFrame = { describeFrame(it) },
                    onPrompt = { msg -> setVerdict(msg, Color.rgb(0xB0, 0x6A, 0x00)) },
                ).run()
                setVerdict("阶段3成功 ✅ $desc", Color.rgb(0x1B, 0x7A, 0x2E))
            } catch (e: Stage3Session.Stage3Exception) {
                log("阶段3失败 [${e.step}]: ${e.message}")
                setVerdict("阶段3失败 ❌ 卡在「${e.step}」: ${e.message}", Color.RED)
            } catch (e: Stage2Session.Stage2Exception) {
                log("阶段3失败 [认证]: ${e.message}")
                setVerdict("阶段3失败 ❌ 卡在「认证」: ${e.message}", Color.RED)
            } catch (e: Exception) {
                log("阶段3异常: ${e.javaClass.simpleName}: ${e.message}")
                setVerdict("阶段3异常 ❌ ${e.javaClass.simpleName}: ${e.message}", Color.RED)
            } finally {
                probing = false
                log("===== 阶段3 结束, 日志文件: $logFileDisplayPath =====")
            }
        }.start()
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
