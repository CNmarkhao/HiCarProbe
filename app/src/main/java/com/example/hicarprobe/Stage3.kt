package com.example.hicarprobe

import android.bluetooth.BluetoothAdapter
import android.content.Context
import android.net.ConnectivityManager
import android.net.MacAddress
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiNetworkSpecifier
import android.os.SystemClock
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * 阶段3编排（阻塞式，后台线程）：
 * STS免码认证(保留蓝牙控制通道) -> 数据通道协商(资源层命令1/2/7) -> WiFi组网层要MAC/连接串
 * -> WifiNetworkSpecifier 加入车机热点(用户点系统弹窗) -> WiFi TCP 控制通道握手(明文)
 * -> 业务20 DMSDP 建socket -> 首轮16字节协商 -> DMSDP控制连接 OPTIONS/加密选择/AES-CTR
 * -> 时间同步+设备信息101+服务请求104 -> module5宣告HiSight端口 -> 等车机反连发ANNOUNCE。
 * 成功判据: 收到车机 ANNOUNCE。先不做视频流(阶段4)。
 * 手机无SIM、靠WiFi: 加入车机热点后无外网属正常。
 */
class Stage3Session(
    private val context: Context,
    private val adapter: BluetoothAdapter,
    private val mac: String,
    private val summary12Hex: String,
    private val identity: IdentityStore,
    private val selfAuthIdSeed: String,
    private val packageName: String,
    private val serviceType: String,
    private val envelopeVersion: String,
    private val deviceName: String,
    private val wifiMac: String,
    /** 非空时用 PIN 配对代替 STS 免码认证 (STS 失败时的兜底, 连接码以车机当前显示为准)。 */
    private val pin: String? = null,
    private val log: (String) -> Unit,
    private val describeFrame: (Protocol.Frame) -> Unit,
    private val onPrompt: (String) -> Unit,
    /** 自动重连轮次 0=首次, 1..3=自动重连 (换蓝牙通道/清缓存策略随轮次变化)。 */
    private val attempt: Int = 0,
) {
    /** 会话结束类型: user_stop/car_teardown/abort, 供自动重连判定。 */
    @Volatile var lastEndKind: String = "unknown"
    @Volatile private var carNetwork: Network? = null
    @Volatile private var dmsdpRef: DmsdpControl? = null
    @Volatile private var hisightSenderRef: HiSightSender? = null
    class Stage3Exception(val step: String, message: String) : Exception("[$step] $message")

    private val random = SecureRandom()
    private var retained: Stage2Session.RetainedControl? = null
    private var sessionKey: ByteArray? = null
    private var cm: ConnectivityManager? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null
    private val sockets = ArrayList<Socket>()
    private val servers = ArrayList<ServerSocket>()
    private val udpSockets = ArrayList<java.net.DatagramSocket>()
    /** 车机 102 里 display1 服务 JSON 原文 (发 103 服务状态时回显)。 */
    @Volatile private var displayServiceJson: String? = null
    /** 车机全部 102 服务 JSON 原文 (按收到顺序; 真手机收到声明后逐个启动服务)。 */
    private val carServiceJsons = java.util.Collections.synchronizedList(ArrayList<String>())
    /** 时间同步应答策略切换时重宣告 HiSight 端口的钩子 (DMSDP 就绪后设置)。 */
    private val reannounceHook = AtomicReference<(() -> Unit)?>(null)

    private var wakeLock: android.os.PowerManager.WakeLock? = null
    private var wifiLock: android.net.wifi.WifiManager.WifiLock? = null

    fun run(): String {
        log("阶段3开始(${if (attempt == 0) "首次连接" else "自动重连第${attempt}次"}): WiFi入网 + DMSDP会话, 成功判据=车机反连HiSight端口发ANNOUNCE")
        log("阶段3提示: 手机无SIM靠WiFi, 加入车机热点后无外网属正常; 中途会弹系统WiFi连接确认框, 请点连接")
        log("阶段3提示: 测试期间请保持亮屏别锁屏 (已加保持亮屏+WakeLock+WiFiLock防锁屏断连)")
        // 防锁屏断连: 锁屏后系统可能暂停网络/进程导致保活中断、车机判死
        try {
            val pm = context.getSystemService(Context.POWER_SERVICE) as android.os.PowerManager
            wakeLock = pm.newWakeLock(
                android.os.PowerManager.PARTIAL_WAKE_LOCK, "HiCarProbe:Stage3").apply {
                setReferenceCounted(false); acquire() // 会话全程持有(旧版5分钟超时会中途失效), cleanup释放
            }
            val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE)
                as android.net.wifi.WifiManager
            @Suppress("DEPRECATION")
            wifiLock = wm.createWifiLock(
                android.net.wifi.WifiManager.WIFI_MODE_FULL_LOW_LATENCY, "HiCarProbe:Stage3").apply {
                setReferenceCounted(false); acquire()
            }
            log("防锁屏: WakeLock+WiFiLock已持有")
        } catch (e: Exception) {
            log("防锁屏: WakeLock/WiFiLock获取失败 (${e.message}), 请手动保持亮屏")
        }
        try {
            // 1) STS 免码或 PIN 配对认证, 保留蓝牙控制通道
            val auth = Stage2Session(
                adapter = adapter, mac = mac, summary12Hex = summary12Hex,
                identity = identity, selfAuthIdSeed = selfAuthIdSeed, pin = pin,
                packageName = packageName, serviceType = serviceType,
                envelopeVersion = envelopeVersion, log = log, describeFrame = describeFrame,
                retainControl = true, attempt = attempt,
            ).run()
            retained = auth.retained
                ?: throw Stage3Exception("STS认证", "认证成功但控制通道未保留")
            sessionKey = auth.sessionKey
            log("阶段3[1/8] ${if (pin == null) "STS免码" else "PIN配对"}认证成功, 会话密钥指纹=${auth.sessionKeyFingerprint}")

            // 2) 数据通道协商 + 3) WiFi组网层拿连接串
            val info = negotiateWifi()
            log("阶段3[2/8] 拿到连接串: ${info.describe()}")

            // 4) 加入车机WiFi
            val network = joinWifi(info)
            val localIp = localIpOf(network) ?: info.phoneIp
            log("阶段3[3/8] 已加入车机WiFi, 本机IP=$localIp (连接串建议IP=${info.phoneIp})")

            // 5) WiFi TCP 控制通道
            val wifiControl = connectTcp(network, info.carIp, info.port, "WiFi控制通道")
            val wifiFrames = FrameQueue(wifiControl, "WIFI-CTRL")
            wifiControlHandshake(wifiControl, wifiFrames)
            log("阶段3[4/8] WiFi控制通道明文握手完成")

            // 6) 业务20 DMSDP
            val dmsdpPort = requestDmsdpSocket(wifiControl, wifiFrames)
            log("阶段3[5/8] 车机接受业务20 DMSDP, 监听端口=$dmsdpPort")
            val sessionSock = connectTcp(network, info.carIp, dmsdpPort, "DMSDP业务20")
            val controlPort = dmsdpNegotiate(sessionSock)
            log("阶段3[6/8] DMSDP首轮协商完成, 控制端口=$controlPort")

            // HiSight 多端口监听先开好 (探针矩阵: 端口范围嫌疑, 全部同时监听逐档宣告)
            val announceRef = AtomicReference<String?>(null)
            val announceLatch = CountDownLatch(1)
            val hisightEnded = AtomicReference<String?>(null)
            val hisightClaimed = AtomicBoolean(false)
            val hisightPorts = ArrayList<Int>()
            for (candidate in Stage3Protocol.HISIGHT_PORT_CANDIDATES) {
                try {
                    val srv = ServerSocket(candidate).also { servers.add(it) }
                    hisightPorts.add(srv.localPort)
                    Thread { acceptAnnounce(srv, localIp, announceRef, announceLatch, hisightEnded, hisightClaimed) }
                        .apply { isDaemon = true }.start()
                } catch (e: Exception) {
                    log("HiSight候选端口$candidate 监听失败: ${e.message} (跳过此档)")
                }
            }
            // 随机高位端口作对照档 (此前真车用的就是随机高位)
            val randomServer = ServerSocket(0).also { servers.add(it) }
            hisightPorts.add(randomServer.localPort)
            Thread { acceptAnnounce(randomServer, localIp, announceRef, announceLatch, hisightEnded, hisightClaimed) }
                .apply { isDaemon = true }.start()
            // 文件分享端口探针监听 (cmdId7/8 宣告后车机若反连, 证明IP可达+管理通道通)
            val filePorts = listOf(18081, 18082)
            for (fp in filePorts) {
                try {
                    val srv = ServerSocket(fp).also { servers.add(it) }
                    Thread { acceptAndLog(srv, "文件分享探针端口$fp") }
                        .apply { isDaemon = true }.start()
                } catch (e: Exception) { log("文件探针端口$fp 监听失败: ${e.message}") }
            }
            // 广谱入站监听: 常见投屏/RTSP端口, 车机连任一都记录 (不宣告, 只证伪未监听端口)
            for (extra in listOf(80, 443, 554, 1935, 5000, 6000, 8080, 8554, 9000, 10000, 20000, 30000)) {
                try {
                    val srv = ServerSocket(extra).also { servers.add(it) }
                    Thread { acceptAndLog(srv, "广谱入站探针端口$extra") }.apply { isDaemon = true }.start()
                } catch (_: Exception) { log("广谱端口$extra 监听失败(跳过)") }
            }
            // UDP 同端口监听 (车机若先发UDP探活/宣告, 记录之)
            try {
                val udpProbe = java.net.DatagramSocket(hisightPorts.first()).also { udpSockets.add(it) }
                Thread { udpProbeLoop(udpProbe, "HiSight端口UDP探针") }
                    .apply { isDaemon = true }.start()
            } catch (e: Exception) { log("HiSight UDP探针监听失败: ${e.message}") }
            val timeUdp = java.net.DatagramSocket(0).also { udpSockets.add(it) }
            val kaUdp = java.net.DatagramSocket(0).also { udpSockets.add(it) }
            // 网络只绑投屏 socket: UDP 保活/时间同步绑车机网络, 不绑全进程
            for (u in udpSockets) try { network.bindSocket(u) } catch (e: Exception) {
                log("UDP socket绑车机网络失败: ${e.message} (继续, 靠路由)")
            }
            val udpCipher = Stage3Protocol.AesCtr(sessionKey!!)
            Thread { timeSyncLoop(timeUdp, udpCipher) }.apply { isDaemon = true }.start()
            Thread { udpKeepAliveLoop(kaUdp, udpCipher) }.apply { isDaemon = true }.start()
            log("HiSight多端口已监听(通配): $hisightPorts 本机IP=$localIp; " +
                "时间同步UDP端口=${timeUdp.localPort} UDP保活端口=${kaUdp.localPort} 文件探针端口=$filePorts")
            if (localIp != info.phoneIp) {
                log("⚠️ 本机实际IP=$localIp 与连接串建议IP=${info.phoneIp} 不一致: 若车机按建议IP反连HiSight将连不上 (101里报的是实际IP)")
                probeIpAlias(info, localIp)
            } else {
                log("本机实际IP与连接串建议IP一致 ($localIp), IP嫌疑本轮自动排除")
            }

            // 7) DMSDP 控制连接
            val controlSock = connectTcp(network, info.carIp, controlPort, "DMSDP控制连接")
            val dmsdp = DmsdpControl(controlSock, sessionKey!!)
            dmsdpRef = dmsdp
            dmsdp.startReader()
            dmsdpCryptoHandshake(dmsdp, kaUdp.localPort)
            log("阶段3[7/8] DMSDP控制连接已切AES-128-CTR加密")
            dmsdpExchange(dmsdp, auth.selfAuthId, localIp, info.carIp, timeUdp.localPort)

            // 8) 宣告 HiSight 端口 + 探针矩阵等 ANNOUNCE (多路并行, 一次测试区分多嫌疑)
            // 每档只变一个变量并日志标明; ANNOUNCE 在哪档后到达即定位, 全程无反连则逐档排除。
            var currentPort = hisightPorts.first()
            fun announce(port: Int, why: String) {
                currentPort = port
                dmsdp.sendRecord(Stage3Protocol.displayPortAnnounce(port),
                    "module5宣告HiSight端口=$port ($why)")
            }
            announce(currentPort, "探针档0 基线: 低位端口${currentPort}(真手机样本7000档)")
            reannounceHook.set {
                try { announce(currentPort, "时间同步策略切换重宣告") }
                catch (e: Exception) { log("重宣告失败: ${e.message}") }
            }
            // 监听自连验证: 排除防火墙导致监听不可达 (经车机网络socketFactory自连)
            try {
                val selfSock = network.socketFactory.createSocket()
                selfSock.connect(InetSocketAddress(localIp, hisightPorts.first()), 3_000)
                log("监听自连验证: 连自己 $localIp:${hisightPorts.first()} 成功 (监听可达)")
                selfSock.close()
            } catch (e: Exception) {
                log("监听自连验证失败: ${e.javaClass.simpleName}: ${e.message} (监听可能不可达!)")
            }
            log("阶段3[8/8] 探针矩阵开始, 等车机反连发ANNOUNCE (最长95秒, 超时自动清理并重连, 每约6秒一档: " +
                "端口范围/101全字段/101报建议IP/手机102声明/103启动/管理消息/文件端口反连/" +
                "蓝牙探活+能力串重协商/DMSDP文本/104掩码; 期间DMSDP保活+时间同步策略轮换)...")
            val waitStart = System.currentTimeMillis()
            val deadline = waitStart + 95_000
            var nextKeepAlive = waitStart + 1_000
            var escalation = 0
            var lastHoldAnnounce = 0L
            fun portAt(i: Int): Int = hisightPorts[minOf(i, hisightPorts.size - 1)]
            while (System.currentTimeMillis() < deadline) {
                if (SessionControl.stopRequested)
                    throw Stage3Exception("用户停止", "用户正常停止投屏")
                if (announceLatch.await(200, TimeUnit.MILLISECONDS)) break
                var incoming = dmsdp.pollFrame(0)
                while (incoming != null) {
                    handleDmsdpFrame(dmsdp, incoming)
                    incoming = dmsdp.pollFrame(0)
                }
                // 蓝牙/WiFi控制通道等待期排水: 车机在任一通道发帧都落日志 (绑定/状态嫌疑判读)
                var btFrame = retained?.pollFrame()
                while (btFrame != null) {
                    log("等待期蓝牙帧: 外层=${btFrame.outerType} 加密=${btFrame.encrypted} 载荷=${btFrame.payload.toHexSpaced()}")
                    btFrame = retained?.pollFrame()
                }
                var wifiFrame = wifiFrames.poll(0)
                while (wifiFrame != null) {
                    log("等待期WiFi控制帧: 外层=${wifiFrame.outerType} 加密=${wifiFrame.encrypted} 载荷=${wifiFrame.payload.toHexSpaced()}")
                    wifiFrame = wifiFrames.poll(0)
                }
                val now = System.currentTimeMillis()
                if (now >= nextKeepAlive) {
                    dmsdp.sendKeepAlive()
                    nextKeepAlive = now + 1_000
                }
                val waitedSec = (now - waitStart) / 1000
                // 探针档位表: (触发秒, 档位号, 动作)
                val due = when {
                    escalation == 0 && waitedSec >= 6 -> 1
                    escalation == 1 && waitedSec >= 12 -> 2
                    escalation == 2 && waitedSec >= 18 -> 3
                    escalation == 3 && waitedSec >= 24 -> 4
                    escalation == 4 && waitedSec >= 30 -> 5
                    escalation == 5 && waitedSec >= 36 -> 6
                    escalation == 6 && waitedSec >= 42 -> 7
                    escalation == 7 && waitedSec >= 48 -> 8
                    escalation == 8 && waitedSec >= 54 -> 9
                    escalation == 9 && waitedSec >= 60 -> 10
                    escalation == 10 && waitedSec >= 66 -> 11
                    escalation == 11 && waitedSec >= 72 -> 12
                    escalation == 12 && waitedSec >= 78 -> 13
                    else -> 0
                }
                if (due > 0 && !hisightClaimed.get()) {
                    escalation = due
                    try {
                        when (due) {
                            1 -> { log("探针档1 (${waitedSec}s): 换端口宣告 ${portAt(1)} (端口范围嫌疑)")
                                announce(portAt(1), "探针档1 端口范围") }
                            2 -> { log("探针档2 (${waitedSec}s): 101全字段(bluetoothMac/btName/remoteIp, localIp=实际$localIp)+换端口${portAt(2)} (101字段缺失/蓝牙MAC绑定嫌疑)")
                                dmsdp.sendRecord(Stage3Protocol.deviceInfo101Full(
                                    auth.selfAuthId, deviceName, localIp, info.carIp, phoneBluetoothMac()),
                                    "设备信息101全字段 localIp=$localIp bluetoothMac=${phoneBluetoothMac()}")
                                announce(portAt(0), "探针档2 101全字段(端口固定基线)") }
                            3 -> { log("探针档3 (${waitedSec}s): 101全字段 localIp改报建议IP=${info.phoneIp}+换端口${portAt(3)} (车机按101.localIp反连嫌疑)")
                                dmsdp.sendRecord(Stage3Protocol.deviceInfo101Full(
                                    auth.selfAuthId, deviceName, info.phoneIp, info.carIp, phoneBluetoothMac()),
                                    "设备信息101全字段 localIp=${info.phoneIp}(建议IP)")
                                announce(portAt(0), "探针档3 101报建议IP(端口固定基线)") }
                            4 -> { log("探针档4 (${waitedSec}s): 手机侧102服务声明(display)+换端口${portAt(4)} (HiSight需先声明服务嫌疑)")
                                dmsdp.sendRecord(Stage3Protocol.phoneService102(auth.selfAuthId, deviceName),
                                    "手机服务声明102 display1")
                                announce(portAt(0), "探针档4 手机102声明(端口固定基线)") }
                            5 -> { log("探针档5 (${waitedSec}s): 服务状态103动作203(RESUME)+随机高位端口${hisightPorts.last()} (display需请求启动嫌疑, 高位端口对照)")
                                displayServiceJson?.let {
                                    dmsdp.sendRecord(Stage3Protocol.serviceStatus103(203, it),
                                        "服务状态103 action=203(RESUME) display1")
                                } ?: log("探针档5: 没抓到display1声明JSON, 跳过103")
                                announce(hisightPorts.last(), "探针档5 103动作203+随机高位端口") }
                            6 -> { log("探针档6 (${waitedSec}s): display103动作202->203(暂停/恢复, updateDeviceService线上序)+管理cmdId9+端口${portAt(0)}")
                                displayServiceJson?.let { json ->
                                    dmsdp.sendRecord(Stage3Protocol.serviceStatus103(202, json),
                                        "服务状态103 action=202 display1")
                                    dmsdp.sendRecord(Stage3Protocol.serviceStatus103(203, json),
                                        "服务状态103 action=203 display1")
                                } ?: log("探针档6: 没抓到display1声明JSON, 跳过103")
                                dmsdp.sendRecord(Stage3Protocol.managementRecord(9), "管理消息cmdId=9")
                                announce(portAt(0), "探针档6 display103/202->203") }
                            7 -> { log("探针档7 (${waitedSec}s): 品牌图标502+speaker触发 (真手机会话完整标志嫌疑)")
                                dmsdp.sendRecord(Stage3Protocol.brandIconRecord(), "品牌图标请求 module1/type502")
                                val ss = dmsdp.nextCseq()
                                dmsdp.sendTextEncrypted(Stage3Protocol.speakerTriggerText(ss),
                                    "speaker触发SET_PARAMETER CSeq=$ss")
                                announce(portAt(0), "探针档7 502+speaker触发(端口固定基线)") }
                            8 -> { log("探针档8 (${waitedSec}s): 文件分享端口探针 cmdId7=18081 cmdId8=18082+端口${portAt(2)} (车机反连文件端口=IP可达+管理通道通, 不连=IP/入口问题)")
                                dmsdp.sendRecord(Stage3Protocol.deviceRecord(1, 17,
                                    "{\"cmdId\":\"7\",\"port\":18081}".toByteArray(Charsets.UTF_8)),
                                    "管理消息cmdId=7 文件控制端口18081")
                                dmsdp.sendRecord(Stage3Protocol.deviceRecord(1, 17,
                                    "{\"cmdId\":\"8\",\"port\":18082}".toByteArray(Charsets.UTF_8)),
                                    "管理消息cmdId=8 文件数据端口18082")
                                announce(portAt(0), "探针档8 文件端口反连探针(端口固定基线)") }
                            9 -> { log("探针档9 (${waitedSec}s): 关闭蓝牙控制通道后宣告 (真手机WiFi接上后主动关蓝牙, 原厂或以蓝牙断开为交接完成信号)")
                                try { retained?.close() } catch (e: Exception) { log("探针档9 关蓝牙失败: ${e.message}") }
                                log("探针档9: 蓝牙控制通道已关闭, 观察车机是否反连/拆热点")
                                announce(portAt(0), "探针档9 关蓝牙后宣告(端口固定基线)") }
                            10 -> { log("探针档10 (${waitedSec}s): 宣告40078端口 (测试向量偏40000+端口档)")
                                announce(40078, "探针档10 端口40078") }
                            11 -> { log("探针档11 (${waitedSec}s): DMSDP文本OPTIONS(手机侧发起)+SET_PARAMETER+端口${portAt(0)} (协议版本/文本协商嫌疑)")
                                val s1 = dmsdp.nextCseq()
                                dmsdp.sendTextEncrypted(Stage3Protocol.dmsdpText(
                                    "OPTIONS * DMSDP/1.0", listOf("CSeq" to s1.toString())),
                                    "手机侧OPTIONS CSeq=$s1")
                                announce(portAt(0), "探针档11 DMSDP文本OPTIONS") }
                            12 -> { log("探针档12 (${waitedSec}s): 服务请求104掩码变体(旧0x27FFFF/display位8/全1)+cmdId1/2+端口${portAt(1)} (104掩码嫌疑)")
                                dmsdp.sendRecord(Stage3Protocol.serviceRequest104(0x0027FFFF), "服务请求104 掩码=0x0027FFFF(旧基线)")
                                dmsdp.sendRecord(Stage3Protocol.serviceRequest104(8), "服务请求104 掩码=8(display)")
                                dmsdp.sendRecord(Stage3Protocol.serviceRequest104(-1), "服务请求104 掩码=全1")
                                dmsdp.sendRecord(Stage3Protocol.managementRecord(1), "管理消息cmdId=1(重发)")
                                dmsdp.sendRecord(Stage3Protocol.managementRecord(2), "管理消息cmdId=2(重发)")
                                announce(portAt(0), "探针档12 104掩码变体(端口固定基线)") }
                            13 -> { log("探针档13 (${waitedSec}s): 全端口顺序重宣告 $hisightPorts (收尾档)")
                                for (p in hisightPorts) announce(p, "探针档13 全端口重宣告") }
                        }
                    } catch (e: Exception) {
                        log("探针档$due 执行异常: ${e.javaClass.simpleName}: ${e.message} (继续等待)")
                    }
                }
                if (!hisightClaimed.get() && escalation >= 13 && waitedSec >= 84 && waitedSec % 15 == 0L && now - lastHoldAnnounce > 10_000) {
                    lastHoldAnnounce = now
                    try { announce(portAt(0), "基线保持重宣告 (${waitedSec}s)") } catch (_: Exception) {}
                }
                if (dmsdp.closed.get())
                    throw Stage3Exception("等ANNOUNCE",
                        "DMSDP控制连接已被车机关闭 (宣告后${waitedSec}秒, 探针到第${escalation}档; 看日志车机最后消息/蓝牙帧/文件探针)")
            }
            val announce = announceRef.get()
                ?: throw Stage3Exception("等ANNOUNCE",
                    "95秒内车机未连任一HiSight端口$hisightPorts (DMSDP层已通, 卡在投屏入口; 将自动清理重连)")
            if (announce.startsWith("FAIL:"))
                throw Stage3Exception("HiSight协商", announce.removePrefix("FAIL:"))
            log("阶段3成功: $announce")
            onPrompt("阶段3成功: $announce, 长时间投屏中(无时限, 别锁屏别退出)")
            // 推流保持: DMSDP保活+排水, 无时限(12小时上限防泄漏), 直到HiSight结束/车机关闭/用户退出
            val holdDeadline = System.currentTimeMillis() + 12 * 3600_000L
            var holdKeepAlive = System.currentTimeMillis() + 1_000
            while (System.currentTimeMillis() < holdDeadline && hisightEnded.get() == null && !dmsdp.closed.get() && !SessionControl.stopRequested) {
                var f = dmsdp.pollFrame(200)
                while (f != null) { handleDmsdpFrame(dmsdp, f); f = dmsdp.pollFrame(0) }
                val nowMs = System.currentTimeMillis()
                if (nowMs >= holdKeepAlive) {
                    try { dmsdp.sendKeepAlive() } catch (_: Exception) { break }
                    holdKeepAlive = nowMs + 1_000
                }
            }
            if (SessionControl.stopRequested) {
                lastEndKind = "user_stop"
                log("用户正常停止: 发HiSight TEARDOWN + DMSDP停止消息让车机清会话缓存")
                try { hisightSenderRef?.requestTeardown("用户正常停止") } catch (_: Exception) {}
                Thread.sleep(400)
            } else if (dmsdp.closed.get() && hisightEnded.get() == null) {
                lastEndKind = "abort"
            }
            return "$announce; ${hisightEnded.get() ?: if (SessionControl.stopRequested) "用户正常停止" else "保持12小时上限后主动结束"}"
        } finally {
            cleanup()
        }
    }

    // ---------- 2) 数据通道协商 + WiFi组网层 ----------
    private fun negotiateWifi(): Stage3Protocol.WifiConnInfo {
        val ctrl = retained!!
        var frequency: Int? = null
        var macReplied = false
        var attempts = 0
        val deadline = System.currentTimeMillis() + 60_000
        ctrl.send(Stage3Protocol.dataChannelRequestFrame(),
            "数据通道协商请求(资源层命令1, 通道=3 WiFi, 能力串照抄Mate70实车样本)")
        attempts++
        while (System.currentTimeMillis() < deadline) {
            val frame = try {
                ctrl.nextFrame("数据通道协商/WiFi组网", deadline - System.currentTimeMillis())
            } catch (e: Stage2Session.Stage2Exception) {
                throw Stage3Exception("数据通道协商", e.message ?: "超时")
            }
            if (frame.encrypted)
                throw Stage3Exception("数据通道协商", "车机回加密帧, 明文路线中断")
            when (frame.outerType) {
                Stage3Protocol.OUTER_RESOURCE -> {
                    for (t in parseTlvsSafe(frame)) {
                        if (t.tag == 2) {
                            val resp = try {
                                Stage3Protocol.parseDataChannelResponse(t.value)
                            } catch (e: Exception) {
                                throw Stage3Exception("数据通道协商", "命令2应答解析失败: ${e.message} 原始=${t.value.toHexSpaced()}")
                            }
                            log("数据通道协商应答: ${resp.describe()}")
                            when (resp.result) {
                                1 -> {
                                    frequency = resp.frequencyMhz
                                    val freq = frequency
                                        ?: throw Stage3Exception("数据通道协商", "车机接受但应答没带频率")
                                    ctrl.send(Stage3Protocol.dataChannelResultFrame(freq),
                                        "数据通道协商结果确认(命令7, 角色=2组成员 频率=${freq}MHz)")
                                }
                                2 -> {
                                    if (attempts >= 4)
                                        throw Stage3Exception("数据通道协商", "车机多次回忙(结果2), 可能热点还没开好或上次会话未清; 退出HiCar界面重进再试")
                                    log("车机忙, 3秒后重发协商请求 (第${attempts + 1}次)")
                                    Thread.sleep(3_000)
                                    ctrl.send(Stage3Protocol.dataChannelRequestFrame(), "数据通道协商请求(重试)")
                                    attempts++
                                }
                                else -> throw Stage3Exception("数据通道协商",
                                    "车机拒绝: 结果=${resp.result} (255=无可用通道, 可能不接受组成员-only能力或频率对不上)")
                            }
                        } else {
                            log("资源层 TLV${t.tag} (非协商应答, 忽略) 值=${t.value.toHexSpaced()}")
                        }
                    }
                }
                Stage3Protocol.OUTER_WIFI_LINK -> {
                    for (t in parseTlvsSafe(frame)) {
                        when (t.tag) {
                            1 -> {
                                log("WiFi组网层: 车机要手机WiFi MAC, 回 $wifiMac (安卓拿不到真MAC, 此为本机派生的稳定伪MAC, 车机若校验可能卡在这里)")
                                ctrl.send(Stage3Protocol.wifiMacReplyFrame(wifiMac), "WiFi组网层 tag2 MAC")
                                macReplied = true
                            }
                            3 -> {
                                val text = String(t.value, Charsets.UTF_8)
                                log("WiFi组网层: 收到连接串原文(密码已打码): ${maskPassphrase(text)}")
                                if (!macReplied) log("  (注: 未先收到要MAC的tag1就收到连接串)")
                                return try {
                                    Stage3Protocol.parseWifiConnectionInfo(text)
                                } catch (e: Exception) {
                                    throw Stage3Exception("连接串解析", e.message ?: "格式不对")
                                }
                            }
                            5 -> {
                                log("WiFi组网层: 车机请求断开(tag5), 回应答")
                                ctrl.send(Stage3Protocol.wifiDisconnectAckFrame(), "WiFi组网层 tag6 断开应答")
                                throw Stage3Exception("WiFi组网", "车机主动请求断开数据通道")
                            }
                            else -> log("WiFi组网层 TLV${t.tag} 值=${t.value.toHexSpaced()} (忽略)")
                        }
                    }
                }
                Protocol.OUTER_MESSAGE -> log("消息层帧 (探活等, 已自动应答) 载荷=${frame.payload.toHexSpaced()}")
                else -> log("蓝牙控制通道外层类型=${frame.outerType} 载荷=${frame.payload.toHexSpaced()} (忽略, 继续等)")
            }
        }
        throw Stage3Exception("数据通道协商",
            "60秒内未拿到连接串 (协商频率=${frequency ?: "未接受"}, MAC已回=$macReplied); 看日志卡在协商应答/要MAC/连接串哪一步")
    }

    private fun maskPassphrase(connInfo: String): String {
        val parts = connInfo.split("##").toMutableList()
        if (parts.size >= 2) {
            val lines = parts[1].split('\n').toMutableList()
            if (lines.size >= 3) lines[2] = "***(${lines[2].length}字符)"
            parts[1] = lines.joinToString("\n")
        }
        return parts.joinToString("##")
    }

    private fun parseTlvsSafe(frame: Protocol.Frame): List<Protocol.TlvItem> =
        try { Protocol.parseTlvs(frame.payload) } catch (e: Exception) {
            log("帧载荷非TLV结构(外层=${frame.outerType}): ${e.message} 原始=${frame.payload.toHexSpaced()}")
            emptyList()
        }

    // ---------- 4) 加入 WiFi ----------
    /** 先试静态建议IP入网: 2026-12-23真车两次DHCP实际IP(.123/.204)≠建议IP(.2),
     *  车机可能按建议IP反连HiSight而连不上; 静态IP失败再回退DHCP。 */
    private fun joinWifi(info: Stage3Protocol.WifiConnInfo): Network {
        // 2026-12-24晚: 静态IP已证伪(车机按101实际IP反连), 且静态尝试疑似污染
        // 系统网络请求导致后续DHCP也onUnavailable。直接DHCP, 失败清理残留后间隔重试一次。
        log("WiFi入网: DHCP直连(跳过静态IP尝试, 建议IP=${info.phoneIp}仅供参考)")
        try {
            return joinWifiAttempt(info, staticIp = false)
        } catch (e: Stage3Exception) {
            log("WiFi入网: DHCP首次失败 (${e.message}), 清理残留请求等3秒后重试一次")
            netCallback?.let { cb -> try { cm?.unregisterNetworkCallback(cb) } catch (_: Exception) {} }
            netCallback = null
            try { cm?.bindProcessToNetwork(null) } catch (_: Exception) {}
            Thread.sleep(3_000)
            return joinWifiAttempt(info, staticIp = false)
        }
    }

    /** 静态建议IP入网反射: Android 17 上 StaticIpConfiguration 公开字段已移除
     *  (真车报 NoSuchFieldException: ipAddress), 改用其 Builder 构造; specifier
     *  Builder 的静态IP入口不在 SDK34 公开 API 里, 依次试 setter 方法与字段注入,
     *  并把运行时可见的 ip/static 相关成员打日志供判读。全失败则按 DHCP 入网。 */
    private fun applyStaticIp(builder: WifiNetworkSpecifier.Builder, info: Stage3Protocol.WifiConnInfo) {
        try {
            val linkAddrClass = Class.forName("android.net.LinkAddress")
            val linkAddr = linkAddrClass
                .getDeclaredConstructor(InetAddress::class.java, Int::class.javaPrimitiveType)
                .apply { isAccessible = true }
                .newInstance(InetAddress.getByName(info.phoneIp), 24)
            val cfgClass = Class.forName("android.net.StaticIpConfiguration")
            val cfg: Any = try {
                val bClass = Class.forName("android.net.StaticIpConfiguration\$Builder")
                val b = bClass.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
                bClass.getMethod("setIpAddress", linkAddrClass).invoke(b, linkAddr)
                bClass.getMethod("setGateway", InetAddress::class.java)
                    .invoke(b, InetAddress.getByName(info.carIp))
                try {
                    bClass.getMethod("setDnsServers", Iterable::class.java)
                        .invoke(b, listOf(InetAddress.getByName(info.carIp)))
                } catch (e: Exception) { log("WiFi入网: 静态IP DNS设置跳过 (${e.message})") }
                bClass.getMethod("build").invoke(b)
            } catch (e: Exception) {
                log("WiFi入网: StaticIpConfiguration.Builder构造失败 (${e.javaClass.simpleName}: ${e.message}), 改试私有字段")
                val c = cfgClass.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
                fun setField(names: List<String>, value: Any) {
                    for (n in names) try {
                        cfgClass.getDeclaredField(n).apply { isAccessible = true }.set(c, value)
                        return
                    } catch (_: Exception) {}
                    throw NoSuchFieldException(names.joinToString("/"))
                }
                setField(listOf("mIpAddress", "ipAddress"), linkAddr)
                setField(listOf("mGateway", "gateway"), InetAddress.getByName(info.carIp))
                c
            }
            log("WiFi入网: 静态IP配置已构造 $cfg")
            val related = builder.javaClass.declaredMethods
                .filter { it.name.contains("ip", true) || it.name.contains("static", true) }
                .map { it.name } + builder.javaClass.declaredFields
                .filter { it.name.contains("ip", true) || it.name.contains("static", true) }
                .map { "field:${it.name}" }
            log("WiFi入网: specifier Builder ip/static相关成员=$related")
            var applied: String? = null
            for (m in listOf("setIpv4Address", "setStaticIpConfiguration", "setIpConfiguration")) {
                try {
                    builder.javaClass.getMethod(m, cfgClass).invoke(builder, cfg)
                    applied = "方法$m"; break
                } catch (_: Exception) {}
            }
            if (applied == null) {
                try {
                    builder.javaClass.getMethod("setIpv4Address", linkAddrClass).invoke(builder, linkAddr)
                    applied = "方法setIpv4Address(LinkAddress)"
                } catch (_: Exception) {}
            }
            if (applied == null) {
                for (f in listOf("mStaticIpConfiguration", "staticIpConfiguration", "mIpConfiguration")) {
                    try {
                        builder.javaClass.getDeclaredField(f).apply { isAccessible = true }
                            .set(builder, cfg)
                        applied = "字段$f"; break
                    } catch (_: Exception) {}
                }
            }
            if (applied != null)
                log("WiFi入网: 已请求静态IP=${info.phoneIp}/24 网关=${info.carIp} (经$applied, 连接串建议IP)")
            else
                log("WiFi入网: 静态IP无可用入口(setter/字段均失败), 按DHCP入网; 实际IP可能≠建议IP=${info.phoneIp}")
        } catch (e: Exception) {
            log("WiFi入网: 静态IP设置失败 (${e.javaClass.simpleName}: ${e.message}), 按DHCP入网")
        }
    }

    /** 静态IP隐藏入口: specifier build() 后反射取 @hide wifiConfiguration 可变对象,
     *  用公开 API (API33+) setIpConfiguration 设静态建议IP, 并关MAC随机化。
     *  系统校验未查IP配置, 静态配置可穿过进入IpClient; hidden API拦截则日志判读。 */
    private fun applyStaticIpViaWifiConfiguration(
        specifier: WifiNetworkSpecifier, info: Stage3Protocol.WifiConnInfo,
    ) {
        try {
            val field = specifier.javaClass.getDeclaredField("wifiConfiguration")
                .apply { isAccessible = true }
            val wifiConfig = field.get(specifier)
                ?: run { log("WiFi入网: wifiConfiguration字段为空, 隐藏静态IP入口不可用"); return }
            val linkAddrClass = Class.forName("android.net.LinkAddress")
            val linkAddr = linkAddrClass
                .getDeclaredConstructor(InetAddress::class.java, Int::class.javaPrimitiveType)
                .apply { isAccessible = true }
                .newInstance(InetAddress.getByName(info.phoneIp), 24)
            val staticBuilderClass = Class.forName("android.net.StaticIpConfiguration\$Builder")
            val sb = staticBuilderClass.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
            staticBuilderClass.getMethod("setIpAddress", linkAddrClass).invoke(sb, linkAddr)
            staticBuilderClass.getMethod("setGateway", InetAddress::class.java)
                .invoke(sb, InetAddress.getByName(info.carIp))
            try {
                staticBuilderClass.getMethod("setDnsServers", Iterable::class.java)
                    .invoke(sb, listOf(InetAddress.getByName(info.carIp)))
            } catch (e: Exception) { log("WiFi入网: 隐藏入口DNS设置跳过 (${e.message})") }
            val staticCfg = staticBuilderClass.getMethod("build").invoke(sb)
            val ipBuilderClass = Class.forName("android.net.IpConfiguration\$Builder")
            val ib = ipBuilderClass.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
            ipBuilderClass.getMethod("setStaticIpConfiguration",
                Class.forName("android.net.StaticIpConfiguration")).invoke(ib, staticCfg)
            val ipCfg = ipBuilderClass.getMethod("build").invoke(ib)
            wifiConfig.javaClass.getMethod("setIpConfiguration",
                Class.forName("android.net.IpConfiguration")).invoke(wifiConfig, ipCfg)
            // 顺带关MAC随机化 (RANDOMIZATION_NONE=0), 入网MAC可能变出厂MAC
            try {
                wifiConfig.javaClass.getField("macRandomizationSetting").setInt(wifiConfig, 0)
                log("WiFi入网: 已设macRandomizationSetting=0(关随机化)")
            } catch (e: Exception) {
                log("WiFi入网: 关MAC随机化失败 ${e.javaClass.simpleName}: ${e.message}")
            }
            val readBack = try {
                wifiConfig.javaClass.getMethod("getIpConfiguration").invoke(wifiConfig)?.toString()
            } catch (_: Exception) { "回读失败" }
            log("WiFi入网: 隐藏入口静态IP已设置 ${info.phoneIp}/24 网关=${info.carIp}, 回读=$readBack")
        } catch (e: Exception) {
            log("WiFi入网: 隐藏入口静态IP失败 ${e.javaClass.simpleName}: ${e.message} " +
                "(hidden API拦截可 adb shell settings put global hidden_api_policy 1 放行)")
        }
    }

    private fun joinWifiAttempt(info: Stage3Protocol.WifiConnInfo, staticIp: Boolean): Network {
        val connectivity = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        cm = connectivity
        val specifier = WifiNetworkSpecifier.Builder()
            .setSsid(info.ssid)
            .setWpa2Passphrase(info.passphrase)
            .apply {
                try { setBssid(MacAddress.fromString(info.bssid)) }
                catch (e: Exception) { log("BSSID格式异常不指定: ${info.bssid} (${e.message})") }
                if (staticIp) applyStaticIp(this, info)
            }
            .build()
        if (staticIp) applyStaticIpViaWifiConfiguration(specifier, info)
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .setNetworkSpecifier(specifier)
            .build()
        val latch = CountDownLatch(1)
        val result = AtomicReference<Network?>(null)
        val failure = AtomicReference<String?>(null)
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                log("WiFi入网: 系统回调 onAvailable network=$network")
                result.set(network); latch.countDown()
            }
            override fun onUnavailable() {
                log("WiFi入网: 系统回调 onUnavailable (用户取消弹窗/找不到热点/密码不对)")
                failure.set("系统回报网络不可用"); latch.countDown()
            }
            override fun onLost(network: Network) {
                log("WiFi入网: 系统回调 onLost network=$network (车机热点消失或被系统断开)")
            }
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                log("WiFi入网: 能力变化 linkUp=${caps.linkUpstreamBandwidthKbps}kbps linkDown=${caps.linkDownstreamBandwidthKbps}kbps")
            }
        }
        netCallback = callback
        onPrompt("★★ 请立即点系统弹窗「连接」: 加入车机WiFi「${info.ssid}」(DHCP直连) ★★")
        log("WiFi入网: 请求加入 SSID=\"${info.ssid}\" BSSID=${info.bssid} 频率=${info.frequencyMhz}MHz, " +
            "系统会弹确认框请点连接 (90秒超时); 加入后无外网属正常")
        val timeoutMs = if (staticIp) 40_000 else 90_000
        connectivity.requestNetwork(request, callback, timeoutMs)
        if (!latch.await(timeoutMs / 1000L + 5, TimeUnit.SECONDS)) {
            try { connectivity.unregisterNetworkCallback(callback) } catch (_: Exception) {}
            if (netCallback === callback) netCallback = null
            throw Stage3Exception("WiFi入网", "等系统入网回调超时 (弹窗没点/热点搜不到; 确认车机热点已开、手机WiFi已开)")
        }
        failure.get()?.let {
            try { connectivity.unregisterNetworkCallback(callback) } catch (_: Exception) {}
            if (netCallback === callback) netCallback = null
            throw Stage3Exception("WiFi入网", "$it (检查: 弹窗是否点了连接、SSID/BSSID是否对、车机热点是否还开着)")
        }
        val network = result.get() ?: throw Stage3Exception("WiFi入网", "回调完成但没拿到Network")
        carNetwork = network
        // 自动兜底版: 不再 bindProcessToNetwork 全进程绑热点 (那会抢走全机默认路由致无网);
        // 投屏 TCP/UDP socket 逐个绑车机网络, 其他应用保留蓝牙共享/双WiFi走外网的可能。
        log("WiFi入网: 只绑投屏socket到车机网络, 不绑全进程 (保留蓝牙共享/双WiFi外网可能; 无HiCar接口可借车机网络)")
        return network
    }

    private fun localIpOf(network: Network): String? {
        val props = cm?.getLinkProperties(network) ?: return null
        log("WiFi入网: LinkProperties 接口=${props.interfaceName} 地址=${props.linkAddresses} 路由=${props.routes}")
        return props.linkAddresses
            .map { it.address }
            .firstOrNull { it is java.net.Inet4Address && !it.isLoopbackAddress }
            ?.hostAddress
    }

    // ---------- TCP 工具 ----------
    private fun connectTcp(network: Network, host: String, port: Int, what: String): Socket {
        log("TCP连接 $what -> $host:$port ...")
        val socket = network.socketFactory.createSocket()
        try {
            socket.connect(InetSocketAddress(host, port), 10_000)
        } catch (e: Exception) {
            try { socket.close() } catch (_: Exception) {}
            throw Stage3Exception(what, "TCP连 $host:$port 失败: ${e.javaClass.simpleName}: ${e.message} " +
                "(手机IP与车机是否同网段、车机端口是否在监听)")
        }
        socket.tcpNoDelay = true
        sockets.add(socket)
        log("TCP已连接 $what 本地=${socket.localAddress.hostAddress}:${socket.localPort}")
        return socket
    }

    /** nearby 帧队列（WiFi 控制通道）。 */
    private inner class FrameQueue(socket: Socket, private val name: String) {
        val frames = LinkedBlockingQueue<Protocol.Frame>()
        val closed = AtomicBoolean(false)
        init {
            val reader = Thread {
                val decoder = Protocol.FrameDecoder()
                val chunk = ByteArray(4096)
                try {
                    val input: InputStream = socket.inputStream
                    while (true) {
                        val n = input.read(chunk)
                        if (n < 0) { log("$name: 对端关闭 (EOF)"); break }
                        if (n == 0) continue
                        val data = chunk.copyOf(n)
                        log("$name RX ${n}B: ${data.toHexSpaced()}")
                        for (f in decoder.feed(data)) {
                            describeFrame(f)
                            frames.offer(f)
                        }
                    }
                } catch (e: Exception) {
                    log("$name 读线程结束: ${e.javaClass.simpleName}: ${e.message}")
                } finally { closed.set(true) }
            }
            reader.isDaemon = true
            reader.start()
        }
        fun next(step: String, timeoutMs: Long): Protocol.Frame {
            val deadline = System.currentTimeMillis() + timeoutMs
            while (true) {
                val remain = deadline - System.currentTimeMillis()
                if (remain <= 0) throw Stage3Exception(step, "等$name 帧超时 (${timeoutMs}ms)")
                val f = frames.poll(minOf(remain, 200), TimeUnit.MILLISECONDS)
                if (f != null) return f
                if (closed.get() && frames.isEmpty())
                    throw Stage3Exception(step, "$name 已被车机关闭")
            }
        }
        fun poll(timeoutMs: Long): Protocol.Frame? =
            frames.poll(timeoutMs, TimeUnit.MILLISECONDS)
    }

    // ---------- 5) WiFi 控制通道握手 ----------
    private fun wifiControlHandshake(socket: Socket, queue: FrameQueue) {
        // 车机发起方先发 connectId + TLV1/TLV3/TLV5(开加密); 等最多5秒收集
        var sawCarRequest = false
        val waitDeadline = System.currentTimeMillis() + 5_000
        while (System.currentTimeMillis() < waitDeadline) {
            val f = queue.poll(waitDeadline - System.currentTimeMillis()) ?: break
            if (f.encrypted)
                throw Stage3Exception("WiFi控制握手", "车机首帧就是加密帧, 明文路线在WiFi通道不通")
            if (f.outerType == Protocol.OUTER_CHANNEL_MGMT) {
                for (t in parseTlvsSafe(f)) {
                    when (t.tag) {
                        15 -> log("WiFi控制: 收到connectId=${t.text()}")
                        1 -> { sawCarRequest = true; log("WiFi控制: 车机版本请求 TLV1=${t.value.toHexSpaced()}") }
                        3 -> log("WiFi控制: 车机deviceId TLV3=${t.text()}")
                        5 -> log("WiFi控制: 车机加密请求 TLV5=${if (t.value.isNotEmpty()) t.value[0].toInt() and 0xFF else "?"} (1=想开加密, 我们回0明文)")
                        else -> log("WiFi控制: 通道管理 TLV${t.tag}=${t.value.toHexSpaced()}")
                    }
                }
                if (sawCarRequest) break
            } else {
                log("WiFi控制: 握手前收到外层类型=${f.outerType} 载荷=${f.payload.toHexSpaced()}")
            }
        }
        if (!sawCarRequest) log("WiFi控制: 5秒内没等到车机发起帧, 仍发送手机首包试探")
        val request = Stage3Protocol.wifiHandshakeRequestFrame(summary12Hex)
        log("WIFI-CTRL TX 手机首包 ${request.size}B: ${request.toHexSpaced()}")
        log("  载荷: TLV1{05} TLV3{摘要+NUL} TLV5{00=明文}")
        socket.outputStream.write(request); socket.outputStream.flush()
        // 等车机应答 TLV2/TLV4/TLV6 最多5秒; 收到TLV6=0后回第二帧回应车机发起帧
        var plaintextConfirmed = false
        val deadline = System.currentTimeMillis() + 5_000
        while (System.currentTimeMillis() < deadline) {
            val f = queue.poll(deadline - System.currentTimeMillis()) ?: break
            if (f.encrypted)
                throw Stage3Exception("WiFi控制握手", "车机在WiFi通道回加密帧, 拒绝明文 (蓝牙通道明文通但WiFi通道不通)")
            if (f.outerType == Protocol.OUTER_CHANNEL_MGMT) {
                for (t in parseTlvsSafe(f)) {
                    when (t.tag) {
                        6 -> {
                            val v = if (t.value.isNotEmpty()) t.value[0].toInt() and 0xFF else -1
                            if (v != 0) throw Stage3Exception("WiFi控制握手", "车机回TLV6=${v}强制加密, WiFi通道明文不通")
                            log("WiFi控制: 车机回TLV6=0, 明文确认 ✅")
                            plaintextConfirmed = true
                        }
                        2, 4, 8 -> log("WiFi控制: 车机应答 TLV${t.tag}=${t.text()}")
                        else -> log("WiFi控制: 通道管理 TLV${t.tag}=${t.value.toHexSpaced()}")
                    }
                }
                if (plaintextConfirmed) break
            } else {
                log("WiFi控制: 握手观察期收到外层类型=${f.outerType} 载荷=${f.payload.toHexSpaced()} (已记录)")
            }
        }
        if (!sawCarRequest && !plaintextConfirmed)
            throw Stage3Exception("WiFi发起帧超时",
                "入网成功但车机不发WiFi控制发起帧且无TLV6应答 (疑车机旧会话缓存), 将注销网络请求等5秒重走PIN")
        if (!plaintextConfirmed) log("WiFi控制: 未收到明确TLV6应答, 仍回第二帧并继续尝试业务20")
        val reply = Stage3Protocol.wifiHandshakeReplyFrame(summary12Hex)
        log("WIFI-CTRL TX 回应车机发起帧 ${reply.size}B: ${reply.toHexSpaced()}")
        log("  载荷: TLV2{05} TLV4{摘要+NUL} TLV6{00=明文}")
        socket.outputStream.write(reply); socket.outputStream.flush()
    }

    // ---------- 6) 业务20 ----------
    private fun requestDmsdpSocket(socket: Socket, queue: FrameQueue): Int {
        val req = Stage3Protocol.dmsdpSocketRequestFrame()
        log("WIFI-CTRL TX 建socket请求 ${req.size}B: ${req.toHexSpaced()}")
        log("  资源层外层4, 命令3: 通道=3(WiFi) 业务=20(DMSDP) 标签=\"DMSDP\" 协议=1(TCP)")
        socket.outputStream.write(req); socket.outputStream.flush()
        val deadline = System.currentTimeMillis() + 15_000
        while (System.currentTimeMillis() < deadline) {
            val f = queue.next("等业务20应答", deadline - System.currentTimeMillis())
            if (f.encrypted)
                throw Stage3Exception("业务20", "车机回加密帧, 明文路线中断")
            if (f.outerType != Stage3Protocol.OUTER_RESOURCE) {
                log("  (忽略非资源层帧 外层=${f.outerType} 载荷=${f.payload.toHexSpaced()})")
                continue
            }
            for (t in parseTlvsSafe(f)) {
                if (t.tag == 4) {
                    val resp = try { Protocol.parseSocketResponse(t.value) } catch (e: Exception) {
                        throw Stage3Exception("业务20", "命令4应答解析失败: ${e.message} 原始=${t.value.toHexSpaced()}")
                    }
                    log("业务20建socket应答: ${resp.describe()}")
                    if (resp.status != 0)
                        throw Stage3Exception("业务20", "车机拒绝DMSDP建socket status=${resp.status}")
                    if (resp.portOrChannel !in 1..65535)
                        throw Stage3Exception("业务20", "应答端口非法: ${resp.portOrChannel}")
                    return resp.portOrChannel
                }
                log("  资源层 TLV${t.tag} (非建socket应答) 值=${t.value.toHexSpaced()}")
            }
        }
        throw Stage3Exception("业务20", "15秒内未收到命令4应答")
    }

    private fun dmsdpNegotiate(socket: Socket): Int {
        val req = Stage3Protocol.dmsdpNegotiationRequest()
        log("DMSDP-SESSION TX 首轮协商 ${req.size}B: ${req.toHexSpaced()} (module=1, 16字节全0)")
        socket.outputStream.write(req); socket.outputStream.flush()
        socket.soTimeout = 15_000
        val decoder = Stage3Protocol.SessionFrameDecoder()
        val chunk = ByteArray(4096)
        try {
            while (true) {
                val n = socket.inputStream.read(chunk)
                if (n < 0) throw Stage3Exception("DMSDP协商", "车机关闭业务20连接 (EOF), 未回协商应答")
                if (n == 0) continue
                val data = chunk.copyOf(n)
                log("DMSDP-SESSION RX ${n}B: ${data.toHexSpaced()}")
                for (frame in decoder.feed(data)) {
                    log("  会话帧 module=${frame.module} 载荷=${frame.payload.toHexSpaced()}")
                    return try {
                        Stage3Protocol.parseNegotiationReply(frame.payload)
                    } catch (e: Exception) {
                        throw Stage3Exception("DMSDP协商", e.message ?: "应答格式不对")
                    }
                }
            }
        } catch (e: Stage3Exception) { throw e }
        catch (e: Exception) {
            throw Stage3Exception("DMSDP协商", "读协商应答失败/超时: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    // ---------- 7) DMSDP 控制连接 ----------
    private inner class DmsdpControl(private val socket: Socket, key: ByteArray) {
        private val cipher = Stage3Protocol.AesCtr(key)
        val frames = LinkedBlockingQueue<Stage3Protocol.ControlFrame>()
        val closed = AtomicBoolean(false)
        @Volatile var encrypted = false
        private var cseq = 1
        private val sendLock = Any()

        fun startReader() {
            val reader = Thread {
                val decoder = Stage3Protocol.ControlFrameDecoder()
                val chunk = ByteArray(8192)
                try {
                    val input: InputStream = socket.inputStream
                    while (true) {
                        val n = input.read(chunk)
                        if (n < 0) { log("DMSDP-CTRL: 对端关闭 (EOF)"); break }
                        if (n == 0) continue
                        val data = chunk.copyOf(n)
                        log("DMSDP-CTRL RX ${n}B: ${data.toHexSpaced()}")
                        for (f in decoder.feed(data)) frames.offer(f)
                    }
                } catch (e: Exception) {
                    log("DMSDP-CTRL 读线程结束: ${e.javaClass.simpleName}: ${e.message}")
                } finally { closed.set(true) }
            }
            reader.isDaemon = true
            reader.start()
        }

        fun nextFrame(step: String, timeoutMs: Long): Stage3Protocol.ControlFrame {
            val deadline = System.currentTimeMillis() + timeoutMs
            while (true) {
                val remain = deadline - System.currentTimeMillis()
                if (remain <= 0) throw Stage3Exception(step, "等DMSDP控制帧超时 (${timeoutMs}ms)")
                val f = frames.poll(minOf(remain, 200), TimeUnit.MILLISECONDS)
                if (f != null) return f
                if (closed.get() && frames.isEmpty())
                    throw Stage3Exception(step, "DMSDP控制连接已被车机关闭")
            }
        }

        fun pollFrame(timeoutMs: Long): Stage3Protocol.ControlFrame? =
            frames.poll(timeoutMs, TimeUnit.MILLISECONDS)

        fun sendPlain(text: ByteArray, desc: String) {
            synchronized(sendLock) {
                val frame = Stage3Protocol.controlFrame(Stage3Protocol.FLAG_PLAIN, text)
                log("DMSDP-CTRL TX 明文 $desc ${frame.size}B: ${String(text, Charsets.UTF_8).replace("\r\n", "\\r\\n")}")
                socket.outputStream.write(frame); socket.outputStream.flush()
            }
        }

        fun sendEncrypted(payload: ByteArray, desc: String) {
            synchronized(sendLock) {
                val sealed = cipher.seal(random, payload)
                val frame = Stage3Protocol.controlFrame(Stage3Protocol.FLAG_ENCRYPTED, sealed)
                log("DMSDP-CTRL TX 加密 $desc 明文${payload.size}B 帧${frame.size}B")
                socket.outputStream.write(frame); socket.outputStream.flush()
            }
        }

        fun sendTextEncrypted(text: ByteArray, desc: String) {
            log("DMSDP-CTRL TX 文本 $desc: ${String(text, Charsets.UTF_8).replace("\r\n", "\\r\\n")}")
            sendEncrypted(text, desc)
        }

        fun sendRecord(record: ByteArray, desc: String) {
            log("DMSDP-CTRL TX 记录 $desc: ${record.toHexSpaced()}")
            sendEncrypted(record, desc)
        }

        fun nextCseq(): Int = cseq++

        fun sendKeepAlive() {
            val seq = nextCseq()
            sendTextEncrypted(Stage3Protocol.keepAliveText(seq), "保活GET_PARAMETER CSeq=$seq")
        }

        fun decrypt(frame: Stage3Protocol.ControlFrame): ByteArray =
            if (frame.encrypted) cipher.open(frame.payload) else frame.payload
    }

    private fun dmsdpCryptoHandshake(dmsdp: DmsdpControl, udpKaPort: Int) {
        // 车机先发明文 OPTIONS; 等10秒, 没等到也主动发加密选择试探
        var optionsCseq: String? = null
        try {
            val first = dmsdp.nextFrame("等DMSDP OPTIONS", 10_000)
            if (first.encrypted)
                throw Stage3Exception("DMSDP加密协商", "车机首帧就是加密帧, 与已知流程(明文OPTIONS起步)不符")
            val text = String(first.payload, Charsets.UTF_8)
            log("DMSDP-CTRL RX 明文: ${text.replace("\r\n", "\\r\\n")}")
            val msg = try { Stage3Protocol.parseDmsdpText(first.payload) } catch (e: Exception) {
                throw Stage3Exception("DMSDP加密协商", "车机首条明文解析失败: ${e.message}")
            }
            if (msg.method == "OPTIONS") {
                optionsCseq = msg.header("CSeq")
                log("DMSDP: 收到车机OPTIONS CryptoAbility=${msg.header("CryptoAbility")} " +
                    "CryptoAlg=${msg.header("CryptoAlg")} UdpKA=${msg.header("UdpKA")} KaRetry=${msg.header("KaRetry")}")
            } else {
                log("DMSDP: 车机首条明文不是OPTIONS (首行=${msg.startLine}), 继续发加密选择")
            }
        } catch (e: Stage3Exception) {
            if (e.step == "DMSDP加密协商") throw e
            log("DMSDP: 10秒内未收到车机OPTIONS (${e.message}), 主动发加密选择试探")
        }
        optionsCseq?.let { dmsdp.sendPlain(Stage3Protocol.okText(it), "OPTIONS应答200 CSeq=$it") }
        val seq = dmsdp.nextCseq()
        dmsdp.sendPlain(Stage3Protocol.cryptoSelectText(seq, udpKaPort),
            "加密选择SET_PARAMETER CryptoSwitch:222 CryptoAlg:aes128-ctr UdpKA:1 UdpKAport=$udpKaPort CSeq=$seq")
        // 等车机明文200
        val deadline = System.currentTimeMillis() + 15_000
        while (System.currentTimeMillis() < deadline) {
            val f = dmsdp.nextFrame("等加密选择200", deadline - System.currentTimeMillis())
            if (f.encrypted) {
                log("DMSDP: 车机直接回加密帧 (跳过明文200), 视为加密已启用, 此帧留待后续处理")
                dmsdp.frames.offer(f)
                dmsdp.encrypted = true
                return
            }
            val text = String(f.payload, Charsets.UTF_8)
            log("DMSDP-CTRL RX 明文: ${text.replace("\r\n", "\\r\\n")}")
            val msg = try { Stage3Protocol.parseDmsdpText(f.payload) } catch (_: Exception) { null }
            if (msg != null && msg.isResponse && msg.startLine.contains("200")) {
                log("DMSDP: 车机确认加密选择 (Platform=${msg.header("Platform")}), 切换AES-128-CTR")
                dmsdp.encrypted = true
                return
            }
            log("DMSDP: 加密协商期收到非200明文 (首行=${msg?.startLine}), 继续等")
        }
        throw Stage3Exception("DMSDP加密协商", "15秒内未收到车机明文200确认")
    }

    private fun dmsdpExchange(dmsdp: DmsdpControl, selfAuthId: String, localIp: String, carIp: String, timePort: Int) {
        val seq = dmsdp.nextCseq()
        val monotonicUs = SystemClock.elapsedRealtimeNanos() / 1_000
        dmsdp.sendTextEncrypted(
            Stage3Protocol.timeSyncText(seq, timePort, monotonicUs),
            "时间同步SET_PARAMETER CSeq=$seq TimeServerPort=$timePort")
        // 101 全字段基线 (dmsdp 14.2.1.300 PackageTool 字段集 + support_version)
        dmsdp.sendRecord(
            Stage3Protocol.deviceInfo101Full(selfAuthId, deviceName, localIp, carIp, phoneBluetoothMac()),
            "设备信息101全字段 deviceType=1 localIp=$localIp remoteIp=$carIp bluetoothMac=${phoneBluetoothMac()}")
        dmsdp.sendRecord(
            Stage3Protocol.serviceRequest104(),
            "服务请求104 掩码=831(真手机requestDeviceService值)")
        // 管理消息: 真手机会发 cmdId1(请通告文件能力)/2(请网络信息); 此前没发,
        // 车机宣告后不反连的候选缺失项之一, 本次补上 (车机应答会在收集期日志里体现)
        dmsdp.sendRecord(Stage3Protocol.managementRecord(1), "管理消息cmdId=1(请通告文件能力)")
        dmsdp.sendRecord(Stage3Protocol.managementRecord(2), "管理消息cmdId=2(请网络信息)")
        // 收集车机应答: 101设备信息 / 102服务声明。真车日志(2026-12-23)显示车机在
        // DMSDP控制连接建立后约10.4秒拆热点, 此前收集固定等8秒(保活帧不断刷新静默期)
        // 导致宣告只剩约2秒窗口且车机未反连。改为: 收到首条102后只多等0.4秒收尾,
        // 总上限3秒, 尽快宣告HiSight端口; 保活帧不延长等待。
        var saw102 = false
        var saw102At = 0L
        val start = System.currentTimeMillis()
        val deadline = start + 3_000
        var nextKeepAlive = start + 1_000
        while (System.currentTimeMillis() < deadline) {
            if (saw102 && System.currentTimeMillis() - saw102At >= 400) break
            if (System.currentTimeMillis() >= nextKeepAlive) {
                dmsdp.sendKeepAlive() // 车机保活判定: 加密后连续10轮(约10秒)无GET判失活
                nextKeepAlive = System.currentTimeMillis() + 1_000
            }
            val f = dmsdp.pollFrame(100) ?: continue
            handleDmsdpFrame(dmsdp, f) { cmd ->
                if (cmd == 102 && !saw102) { saw102 = true; saw102At = System.currentTimeMillis() }
            }
            if (dmsdp.closed.get() && dmsdp.frames.isEmpty())
                throw Stage3Exception("DMSDP交换", "车机在设备信息/服务请求后关闭控制连接 (看日志最后消息)")
        }
        log("DMSDP交换收集结束(耗时${System.currentTimeMillis() - start}ms): 车机服务声明102=${if (saw102) "已收到" else "未收到(继续宣告端口试探)"}")
        // 真手机时序 (dmsdp 14.2.1.300 证实): startDeviceService 是本地启动,
        // 不发线上 103 (201/204 只是本地事件码); 线上 103 只在 updateDeviceService
        // 时对 display 发 202/203。display 本地启动 -> HiSight 服务器就绪(3103)
        // -> module5 宣告端口。故基线不发 103, 收集完 102 直接宣告。
        val services = synchronized(carServiceJsons) { ArrayList(carServiceJsons) }
        log("服务启动(本地): 已收集${services.size}个车机服务声明, 按真手机时序不发103, 直接宣告HiSight端口")
    }

    /** 处理一帧DMSDP控制数据; onDeviceCommand 回报 module3 命令号。宣告后阶段也要持续处理保活等。 */
    private fun handleDmsdpFrame(
        dmsdp: DmsdpControl,
        frame: Stage3Protocol.ControlFrame,
        onDeviceCommand: (Int) -> Unit = {},
    ) {
        val plain = try { dmsdp.decrypt(frame) } catch (e: Exception) {
            log("DMSDP-CTRL 解密失败: ${e.message} 原始=${frame.payload.toHexSpaced()}")
            return
        }
        if (plain.isNotEmpty() && plain[0].toInt() == 0x24) {
            try {
                for (record in Stage3Protocol.parseDeviceRecords(plain)) {
                    log("DMSDP-CTRL RX ${record.describe()}")
                    if (record.module == 3L) {
                        Protocol.decodeEa(record.data, 0, record.data.size)?.let { (cmd, n) ->
                            onDeviceCommand(cmd)
                            if (cmd == 102) {
                                val body = String(record.data.copyOfRange(n, record.data.size), Charsets.UTF_8)
                                if (body.contains("\"display1\"")) displayServiceJson = body
                                synchronized(carServiceJsons) {
                                    if (body !in carServiceJsons) carServiceJsons.add(body)
                                }
                            }
                        }
                    }
                    if (record.module == 5L) {
                        Stage3Protocol.parseDisplayPort(record.data)?.let {
                            log("DMSDP-CTRL RX 车机宣告显示端口=$it (module5)")
                        }
                    }
                }
            } catch (e: Exception) {
                log("DMSDP-CTRL 设备记录解析失败: ${e.message} 明文=${plain.toHexSpaced()}")
            }
            return
        }
        val text = String(plain, Charsets.UTF_8)
        log("DMSDP-CTRL RX ${if (frame.encrypted) "加密" else "明文"}文本: ${text.replace("\r\n", "\\r\\n")}")
        val msg = try { Stage3Protocol.parseDmsdpText(plain) } catch (_: Exception) { null } ?: return
        when (msg.method) {
            "GET_PARAMETER" -> log("DMSDP-CTRL RX 车机保活GET CSeq=${msg.header("CSeq")} (镜像真手机: 不回200)")
            "SET_PARAMETER" -> {
                val cseq = msg.header("CSeq") ?: "0"
                if (dmsdp.encrypted) dmsdp.sendTextEncrypted(Stage3Protocol.okText(cseq), "SET_PARAMETER应答200 CSeq=$cseq")
            }
            "OPTIONS" -> {
                val cseq = msg.header("CSeq") ?: "0"
                if (dmsdp.encrypted) dmsdp.sendTextEncrypted(Stage3Protocol.okText(cseq), "OPTIONS应答200 CSeq=$cseq")
                else dmsdp.sendPlain(Stage3Protocol.okText(cseq), "OPTIONS应答200 CSeq=$cseq")
            }
            null -> log("DMSDP-CTRL RX 应答: ${msg.startLine} CSeq=${msg.header("CSeq")}")
            else -> log("DMSDP-CTRL RX 未处理方法: ${msg.method}")
        }
    }

    // ---------- HiSight ANNOUNCE ----------
    private fun acceptAnnounce(
        server: ServerSocket,
        localIp: String,
        ref: AtomicReference<String?>,
        latch: CountDownLatch,
        endedRef: AtomicReference<String?>,
        claimed: AtomicBoolean,
    ) {
        // 循环accept: 自连验证单独识别不占位; 首个车机连接接管HiSight协商+推流。
        // 2026-12-24晚实测: 车机宣告后28ms反连7000, 首帧为BE32长度前缀+ANNOUNCE,
        // 此前误判为"首条不是ANNOUNCE"并立即清理, 协商根本没机会进行。
        try {
            server.soTimeout = 1_000
            while (!server.isClosed) {
                val socket = try { server.accept() } catch (_: java.net.SocketTimeoutException) { continue }
                sockets.add(socket)
                val from = socket.inetAddress.hostAddress
                log("★ HiSight入站连接 $from:${socket.port} -> 本地${socket.localPort}")
                if (from == localIp) {
                    log("HiSight入站为本机自连验证, 关闭不占位")
                    try { socket.close() } catch (_: Exception) {}
                    continue
                }
                if (!claimed.compareAndSet(false, true)) {
                    log("HiSight已有控制连接在协商/推流, 额外连接只记录后关闭")
                    Thread {
                        try {
                            socket.soTimeout = 3_000
                            val buf = ByteArray(4096)
                            val n = socket.inputStream.read(buf)
                            if (n > 0) log("HiSight额外连接 RX ${n}B: ${buf.copyOf(n).toHexSpaced()}")
                        } catch (_: Exception) {}
                        try { socket.close() } catch (_: Exception) {}
                    }.apply { isDaemon = true }.start()
                    continue
                }
                log("★ 车机已反连HiSight控制端口, 开始协商(加密/能力/SETUP/PLAY/测试图推流)")
                try { carNetwork?.bindSocket(socket) } catch (e: Exception) {
                    log("HiSight控制socket绑车机网络失败: ${e.message} (继续, 靠路由)")
                }
                Thread {
                    val sender = HiSightSender(
                        control = socket,
                        sessionKey = sessionKey!!,
                        log = log,
                        registerServer = { servers.add(it) },
                        registerSocket = { sockets.add(it) },
                        onStreaming = { msg ->
                            if (ref.compareAndSet(null, msg)) latch.countDown()
                        },
                        onEnded = { msg, kind ->
                            endedRef.set(msg)
                            lastEndKind = kind
                            if (ref.compareAndSet(null, "FAIL:$msg")) latch.countDown()
                        },
                        bindSocket = { s ->
                            try { carNetwork?.bindSocket(s) } catch (_: Exception) {}
                        },
                    )
                    hisightSenderRef = sender
                    sender.run()
                }.apply { isDaemon = true }.start()
            }
        } catch (e: Exception) {
            log("HiSight监听结束 (端口${server.localPort}): ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    /** 手机蓝牙MAC: 系统多半回02:00:00:00:00:00, 此时回退上报WiFi MAC并在日志注明。 */
    private fun phoneBluetoothMac(): String {
        val addr = try { adapter.address } catch (_: Exception) { null }
        return if (!addr.isNullOrEmpty() && addr != "02:00:00:00:00:00") addr.lowercase()
        else wifiMac
    }

    /** IP别名探针: 实际IP≠建议IP时, 无root尝试让网卡应答建议IP的连接。
     *  每条手段结果落日志; 全失败则明确记录, 靠101报建议IP/文件端口探针区分。 */
    private fun probeIpAlias(info: Stage3Protocol.WifiConnInfo, localIp: String) {
        log("IP别名探针: 目标建议IP=${info.phoneIp} 实际IP=$localIp 车机IP=${info.carIp}")
        // 1) 尝试直接绑定建议IP监听 (若系统已分配/别名生效则成功)
        try {
            val srv = ServerSocket()
            srv.bind(InetSocketAddress(InetAddress.getByName(info.phoneIp), 0))
            servers.add(srv)
            log("IP别名探针1: 绑定建议IP成功 ${info.phoneIp}:${srv.localPort} (别名已生效!)")
        } catch (e: Exception) {
            log("IP别名探针1: 绑定建议IP失败 ${e.javaClass.simpleName}: ${e.message} (建议IP未分配给本机)")
        }
        // 2) shell ip addr add (无root预期失败, 结果落日志证伪)
        for (cmd in listOf(
            arrayOf("ip", "addr", "add", "${info.phoneIp}/24", "dev", "wlan0"),
            arrayOf("ip", "addr", "show", "wlan0"),
        )) {
            try {
                val proc = Runtime.getRuntime().exec(cmd)
                val out = proc.inputStream.bufferedReader().readText().trim()
                val err = proc.errorStream.bufferedReader().readText().trim()
                proc.waitFor(3, TimeUnit.SECONDS)
                log("IP别名探针2: ${cmd.joinToString(" ")} exit=${proc.exitValue()} out=${out.take(300)} err=${err.take(200)}")
            } catch (e: Exception) {
                log("IP别名探针2: ${cmd.joinToString(" ")} 执行失败 ${e.message}")
            }
        }
        // 3) ARP表快照 (看车机IP/MAC绑定状态)
        try {
            val arp = java.io.File("/proc/net/arp").readText().trim()
            log("IP别名探针3: /proc/net/arp:\n${arp.take(600)}")
        } catch (e: Exception) {
            log("IP别名探针3: 读/proc/net/arp失败 ${e.message}")
        }
        // 4) 本机所有网卡地址枚举 (确认建议IP是否在任一接口上)
        try {
            val ifaces = java.net.NetworkInterface.getNetworkInterfaces()
            while (ifaces.hasMoreElements()) {
                val ni = ifaces.nextElement()
                val addrs = ni.inetAddresses.toList().map { it.hostAddress }
                if (addrs.isNotEmpty())
                    log("IP别名探针4: 接口${ni.name} 地址=$addrs MAC=${ni.hardwareAddress?.joinToString(":") { "%02x".format(it) } ?: "无"}")
            }
        } catch (e: Exception) {
            log("IP别名探针4: 网卡枚举失败 ${e.message}")
        }
    }

    /** UDP探针监听: 记录车机往HiSight端口发的任何UDP包。 */
    private fun udpProbeLoop(sock: java.net.DatagramSocket, what: String) {
        try {
            val buf = ByteArray(4096)
            while (!sock.isClosed) {
                val packet = java.net.DatagramPacket(buf, buf.size)
                sock.receive(packet)
                val data = packet.data.copyOf(packet.length)
                log("$what RX ${packet.length}B from ${packet.address.hostAddress}:${packet.port}: ${data.toHexSpaced()}")
            }
        } catch (e: Exception) {
            log("$what 监听结束: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    /** 时间同步 UDP: 车机往 TimeServerPort 每0.5秒发加密数据报(真车51B=AB头+IV+32B明文,
     *  明文全随机无时间戳字段)。原样回送时车机持续发#120+不停且不反连HiSight, 疑应答格式
     *  不对、同步不完成不启动投屏。开源接收端(OpenHC/HiPlay/HelloCar)均无发送端应答样本,
     *  故每4秒轮换一档候选应答策略并重宣告端口, ANNOUNCE在哪档后到达即定位。 */
    private fun timeSyncLoop(sock: java.net.DatagramSocket, cipher: Stage3Protocol.AesCtr) {
        var count = 0
        var firstRxAt = 0L
        var currentStrategy = -1
        try {
            val buf = ByteArray(4096)
            while (!sock.isClosed) {
                val packet = java.net.DatagramPacket(buf, buf.size)
                sock.receive(packet)
                val data = packet.data.copyOf(packet.length)
                count++
                val now = System.currentTimeMillis()
                if (firstRxAt == 0L) firstRxAt = now
                val strategy = (((now - firstRxAt) / 4_000) %
                    Stage3Protocol.TIME_SYNC_STRATEGIES.size).toInt()
                if (strategy != currentStrategy) {
                    val first = currentStrategy < 0
                    currentStrategy = strategy
                    log("时间同步UDP 应答策略切换到第${strategy}档: " +
                        Stage3Protocol.TIME_SYNC_STRATEGIES[strategy] +
                        " (RX#${count}, 距首包${(now - firstRxAt) / 1000}秒)")
                    if (!first) reannounceHook.get()?.invoke()
                }
                val plain = Stage3Protocol.openUdpDatagram(cipher, data)
                if (count <= 3 || count % 20 == 0) {
                    log("时间同步UDP RX#${count} ${packet.length}B from ${packet.address.hostAddress}:${packet.port} " +
                        "策略=$strategy 明文=${plain?.toHexSpaced() ?: "解密失败/非加密帧 原始=${data.toHexSpaced()}"}")
                }
                if (plain != null) {
                    when (strategy) {
                        Stage3Protocol.TIME_SYNC_SILENCE -> Unit // 静默档: 不应答
                        Stage3Protocol.TIME_SYNC_RAW_ECHO ->
                            sock.send(java.net.DatagramPacket(data, data.size, packet.address, packet.port))
                        else -> {
                            val replyPlain = Stage3Protocol.timeSyncReplyPlain(
                                strategy, plain,
                                SystemClock.elapsedRealtimeNanos() / 1_000,
                                System.currentTimeMillis() * 1_000)
                            if (replyPlain != null) {
                                val reply = Stage3Protocol.sealUdpDatagram(cipher, random, replyPlain)
                                sock.send(java.net.DatagramPacket(
                                    reply, reply.size, packet.address, packet.port))
                            }
                        }
                    }
                }
            }
        } catch (e: Exception) {
            log("时间同步UDP 监听结束: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    /** UDP 保活: 车机往 UdpKAport 发加密保活(35B), 我们解密记录并每秒回发兼容格式保活到车机源地址。 */
    private fun udpKeepAliveLoop(sock: java.net.DatagramSocket, cipher: Stage3Protocol.AesCtr) {
        var count = 0
        var carAddr: InetAddress? = null
        var carPort = -1
        var extended = false
        try {
            sock.soTimeout = 1_000
            val buf = ByteArray(4096)
            while (!sock.isClosed) {
                try {
                    val packet = java.net.DatagramPacket(buf, buf.size)
                    sock.receive(packet)
                    val data = packet.data.copyOf(packet.length)
                    count++
                    carAddr = packet.address; carPort = packet.port
                    val plain = Stage3Protocol.openUdpDatagram(cipher, data)
                    if (plain != null && Stage3Protocol.isUdpKeepAlivePlain(plain)) {
                        extended = Stage3Protocol.isExtendedKeepAlive(plain)
                        if (count <= 3 || count % 20 == 0)
                            log("UDP保活 RX#${count} from ${packet.address.hostAddress}:${packet.port} " +
                                "格式=${if (extended) "扩展" else "兼容"} 明文=${plain.toHexSpaced()}")
                    } else if (count <= 3) {
                        log("UDP保活 RX#${count} ${packet.length}B from ${packet.address.hostAddress}:${packet.port} " +
                            "明文=${plain?.toHexSpaced() ?: "解密失败 原始=${data.toHexSpaced()}"}")
                    }
                } catch (_: java.net.SocketTimeoutException) { /* 每秒一轮发送 */ }
                val addr = carAddr
                if (addr != null && carPort > 0) {
                    val dg = Stage3Protocol.sealUdpDatagram(
                        cipher, random, Stage3Protocol.udpKeepAlivePlain(extended))
                    sock.send(java.net.DatagramPacket(dg, dg.size, addr, carPort))
                }
            }
        } catch (e: Exception) {
            log("UDP保活 监听结束: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun acceptAndLog(server: ServerSocket, what: String) {
        try {
            server.soTimeout = 1_000
            while (!server.isClosed) {
                val socket = try { server.accept() } catch (_: java.net.SocketTimeoutException) { continue }
                sockets.add(socket)
                log("★ $what: 入站连接 ${socket.inetAddress.hostAddress}:${socket.port} -> 本地${socket.localPort}")
                Thread {
                    try {
                        socket.soTimeout = 10_000
                        val buf = ByteArray(4096)
                        while (true) {
                            val n = socket.inputStream.read(buf)
                            if (n < 0) break
                            log("$what RX ${n}B: ${buf.copyOf(n).toHexSpaced()}")
                        }
                    } catch (_: Exception) {}
                }.apply { isDaemon = true }.start()
            }
        } catch (e: Exception) {
            log("$what 监听结束: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun cleanup() {
        // 正常退出/失败清理都主动通知车机结束会话, 让车机清旧会话缓存, 减少下轮握手被忽略。
        try { hisightSenderRef?.requestTeardown("会话清理") } catch (_: Exception) {}
        val dmsdp = dmsdpRef
        if (dmsdp != null && !dmsdp.closed.get()) {
            try {
                displayServiceJson?.let { json ->
                    dmsdp.sendRecord(Stage3Protocol.serviceStatus103(205, json),
                        "DMSDP停止: 服务状态103 action=205(停止) display1")
                }
                val seq = dmsdp.nextCseq()
                dmsdp.sendTextEncrypted(
                    "TEARDOWN * DMSDP/1.0\r\nCSeq: $seq\r\n\r\n".toByteArray(Charsets.UTF_8),
                    "DMSDP停止: TEARDOWN CSeq=$seq (让车机清会话缓存)")
                log("已发DMSDP停止消息 (103/205 + TEARDOWN), 等300ms让车机处理")
                Thread.sleep(300)
            } catch (e: Exception) {
                log("发DMSDP停止消息失败: ${e.javaClass.simpleName}: ${e.message} (继续清理)")
            }
        }
        dmsdpRef = null
        hisightSenderRef = null
        try { if (wakeLock?.isHeld == true) wakeLock?.release() } catch (_: Exception) {}
        try { if (wifiLock?.isHeld == true) wifiLock?.release() } catch (_: Exception) {}
        for (s in servers) try { s.close() } catch (_: Exception) {}
        for (u in udpSockets) try { u.close() } catch (_: Exception) {}
        for (s in sockets) try { s.close() } catch (_: Exception) {}
        retained?.close()
        sessionKey?.fill(0)
        try { cm?.bindProcessToNetwork(null) } catch (_: Exception) {}
        netCallback?.let { cb -> try { cm?.unregisterNetworkCallback(cb) } catch (_: Exception) {} }
        log("阶段3结束, 连接已清理 (WiFi入网请求已注销, 手机将断开车机热点)")
    }
}
