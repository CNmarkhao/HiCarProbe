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
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.provider.Settings
import android.text.method.ScrollingMovementMethod
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/**
 * HiCar 发送端阶段0+1探测: 只做 BLE 发现 + nearby 控制通道明文握手探测，
 * 不做 HiChain 认证、不做投屏、不含任何厂商密钥。
 * 判读: 车机回 TLV6=0 且帧明文 => 明文通过; TLV6!=0 或回加密帧(flag奇数) => 强制加密。
 */
class MainActivity : Activity() {

    private val ui = Handler(Looper.getMainLooper())
    private lateinit var verdictView: TextView
    private lateinit var macInput: EditText
    private lateinit var qrInput: EditText
    private lateinit var logView: TextView
    private lateinit var logScroll: ScrollView
    private val logBuf = StringBuilder()
    private val timeFmt = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)

    private var scanning = false
    private val seenBle = HashSet<String>()
    @Volatile private var probing = false

    companion object {
        val FDEE: ParcelUuid = ParcelUuid.fromString("0000FDEE-0000-1000-8000-00805F9B34FB")
        val FE35: UUID = UUID.fromString("0000FE35-0000-1000-8000-00805F9B34FB")
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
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

        root.addView(label("HiCar 明文握手探测 (阶段0+1)", 20f, true))
        verdictView = label("结论: 尚未探测", 17f, true).apply { setTextColor(Color.DKGRAY) }
        root.addView(verdictView)

        root.addView(label("1) BLE 扫描 FDEE 广播 (车机打开 HiCar 后点扫描)"))
        root.addView(row(
            btn("开始/停止 BLE 扫描") { toggleScan() },
            btn("请求权限") { requestPerms() },
        ))

        root.addView(label("2) 车机蓝牙 MAC (扫码解析或 BLE 扫描自动填入, 也可手输)"))
        macInput = EditText(this).apply { hint = "AA:BB:CC:DD:EE:FF"; setSingleLine(true) }
        root.addView(macInput)

        root.addView(label("二维码内容 (用任意扫码App扫车机二维码后粘贴 hicar://... 全文)"))
        qrInput = EditText(this).apply { hint = "hicar://car/connect?devicename=..&mac=..&moduleid=..&pin=..&ability=.." }
        root.addView(qrInput)
        root.addView(btn("解析二维码文本") { parseQr() })

        root.addView(label("3) RFCOMM FE35 明文握手探测 (声明 TLV5=0 不加密)"))
        root.addView(btn("开始探测连接") { startProbe() })

        root.addView(row(
            btn("分享/导出日志") { shareLog() },
            btn("清空日志") { logBuf.clear(); logView.text = "" },
        ))

        logView = TextView(this).apply {
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
            movementMethod = ScrollingMovementMethod()
        }
        logScroll = ScrollView(this).apply { addView(logView) }
        root.addView(logScroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        setContentView(root)

        log("HiCarProbe 启动. Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}), ${Build.MANUFACTURER} ${Build.MODEL}")
        log("摘要(TLV3)将用 ANDROID_ID 哈希前12位大写十六进制: ${summary()}")
        requestPerms()
    }

    // ---------- 日志 ----------
    private fun log(msg: String) {
        val line = "[${timeFmt.format(Date())}] $msg\n"
        ui.post {
            logBuf.append(line)
            logView.append(line)
            logScroll.post { logScroll.fullScroll(ScrollView.FOCUS_DOWN) }
        }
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
        if (Build.VERSION.SDK_INT >= 31)
            arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
        else
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)

    private fun hasPerms(): Boolean =
        neededPerms().all { checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }

    private fun requestPerms() {
        val missing = neededPerms().filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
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
            log("已填入 MAC=${it.uppercase()} (pin=${params["pin"] ?: "?"} 阶段2认证才用, 本次不用)")
        } ?: log("警告: 二维码里没有 mac 参数")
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
