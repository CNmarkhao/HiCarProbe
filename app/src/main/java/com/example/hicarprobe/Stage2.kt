package com.example.hicarprobe

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothSocket
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.security.SecureRandom
import java.util.Properties
import java.util.UUID
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 长期身份持久化（应用私有存储 filesDir/hichain-identity.properties）：
 * Ed25519 种子、自机 authId、已配对车机 authId 与长期公钥。
 * 种子明文存私有目录（其他应用不可读）；产品化应迁 Android Keystore。
 */
class IdentityStore(private val file: File, private val log: (String) -> Unit) {
    var seed: ByteArray? = null
        private set
    var selfAuthId: String? = null
        private set
    var peerAuthId: String? = null
        private set
    var peerPublicKey: ByteArray? = null
        private set

    init { load() }

    private fun load() {
        if (!file.exists()) return
        try {
            val props = Properties()
            file.inputStream().use { props.load(it) }
            seed = props.getProperty("seed")?.let { JsonFields.decodeHex(it, 32) }
            selfAuthId = props.getProperty("selfAuthId")
            peerAuthId = props.getProperty("peerAuthId")
            peerPublicKey = props.getProperty("peerPublicKey")?.let { JsonFields.decodeHex(it, 32) }
            log("身份存储: 已加载 (selfAuthId=${selfAuthId ?: "无"}, 已配对车机=${peerAuthId ?: "无"}, " +
                "车机公钥=${peerPublicKey?.let { HiChainClient.fingerprint(it) } ?: "无"})")
        } catch (e: Exception) {
            log("身份存储: 加载失败 ${e.javaClass.simpleName}: ${e.message} (将重新生成)")
        }
    }

    /** 确保本机种子与 authId 存在（首次生成并保存）。selfAuthIdSeed 用于派生稳定 authId。 */
    fun ensureSelf(selfAuthIdSeed: String): Pair<ByteArray, String> {
        if (seed == null) {
            seed = ByteArray(32).also { SecureRandom().nextBytes(it) }
            log("身份存储: 已生成新的长期 Ed25519 身份种子")
        }
        if (selfAuthId == null) {
            selfAuthId = Sha256.digest("HiCarProbe:$selfAuthIdSeed".toByteArray(Charsets.UTF_8))
                .toHexUpper()
            log("身份存储: 已生成本机 authId=$selfAuthId")
        }
        save()
        return seed!! to selfAuthId!!
    }

    fun savePairing(peerAuthId: String, peerPublicKey: ByteArray) {
        this.peerAuthId = peerAuthId
        this.peerPublicKey = peerPublicKey
        save()
        log("身份存储: 已保存配对 (车机 authId=$peerAuthId, 公钥指纹=${HiChainClient.fingerprint(peerPublicKey)})")
    }

    fun clear() {
        seed = null; selfAuthId = null; peerAuthId = null; peerPublicKey = null
        try { file.delete() } catch (_: Exception) {}
        log("身份存储: 已清除全部长期身份与配对记录")
    }

    private fun save() {
        try {
            val props = Properties()
            seed?.let { props.setProperty("seed", it.toHexUpper()) }
            selfAuthId?.let { props.setProperty("selfAuthId", it) }
            peerAuthId?.let { props.setProperty("peerAuthId", it) }
            peerPublicKey?.let { props.setProperty("peerPublicKey", it.toHexUpper()) }
            file.outputStream().use { props.store(it, "HiCarProbe HiChain identity") }
        } catch (e: Exception) {
            log("身份存储: 保存失败 ${e.javaClass.simpleName}: ${e.message}")
        }
    }
}

/**
 * 阶段2会话编排（阻塞式，在后台线程跑）：
 * RFCOMM FE35 控制通道明文握手 -> 消息层建 socket 请求 (业务19 hicarAuth, 协议0)
 * -> 按应答通道号/UUID 连 RFCOMM 子通道 -> oper_type=1 设备握手
 * -> oper_type=3 HiChain PAKE 配对或 STS 免码认证。
 * 每一步失败抛 Stage2Exception 并注明步骤；全程日志经 log 回调落盘。
 */
class Stage2Session(
    private val adapter: BluetoothAdapter,
    private val mac: String,
    private val summary12Hex: String,
    private val identity: IdentityStore,
    private val selfAuthIdSeed: String,
    private val pin: String?,
    private val packageName: String,
    private val serviceType: String,
    private val envelopeVersion: String,
    private val log: (String) -> Unit,
    private val describeFrame: (Protocol.Frame) -> Unit,
    /** 阶段3: 认证成功后不关蓝牙控制通道, 经 Result.retained 交给后续流程续用。 */
    private val retainControl: Boolean = false,
    /** 自动重连轮次 0=首次(基线安全通道优先), 1..3 换 RFCOMM 通道/刷新 SDP 缓存。 */
    private val attempt: Int = 0,
) {
    class Stage2Exception(val step: String, message: String) : Exception("[$step] $message")

    class Result(
        val mode: String,
        val sessionKeyFingerprint: String,
        val peerAuthId: String,
        val peerPublicKeyFingerprint: String?,
        /** 会话密钥副本 (16B); 调用方用完负责清零。 */
        val sessionKey: ByteArray,
        val selfAuthId: String,
        /** retainControl=true 且成功时非空: 仍打开的蓝牙控制通道。 */
        val retained: RetainedControl?,
    )

    /** 阶段3续用的蓝牙控制通道: 读线程已在跑, 帧进队列; 发送/取帧/关闭走这里。 */
    class RetainedControl internal constructor(
        private val socket: BluetoothSocket,
        private val frames: LinkedBlockingQueue<Protocol.Frame>,
        private val closed: AtomicBoolean,
        private val log: (String) -> Unit,
    ) {
        fun send(frame: ByteArray, desc: String) {
            log("CTRL TX $desc ${frame.size}B: ${frame.toHexSpaced()}")
            socket.outputStream.write(frame); socket.outputStream.flush()
        }
        fun nextFrame(step: String, timeoutMs: Long): Protocol.Frame {
            val deadline = System.currentTimeMillis() + timeoutMs
            while (true) {
                val remain = deadline - System.currentTimeMillis()
                if (remain <= 0) throw Stage2Exception(step, "等蓝牙控制通道帧超时 (${timeoutMs}ms)")
                val f = frames.poll(minOf(remain, 200), TimeUnit.MILLISECONDS)
                if (f != null) return f
                if (closed.get() && frames.isEmpty())
                    throw Stage2Exception(step, "蓝牙控制通道已被车机关闭")
            }
        }
        /** 非阻塞取一帧（阶段3等待期排水用，车机蓝牙侧任何帧都要落日志判读）。 */
        fun pollFrame(): Protocol.Frame? = frames.poll()
        fun isClosed(): Boolean = closed.get()
        fun close() { try { socket.close() } catch (_: Exception) {} }
    }

    private val controlFrames = LinkedBlockingQueue<Protocol.Frame>()
    private val controlClosed = AtomicBoolean(false)
    @Volatile private var controlOutput: OutputStream? = null

    fun run(): Result {
        val useSts = pin == null
        val (seed, selfAuthId) = identity.ensureSelf(selfAuthIdSeed)
        log("阶段2开始: 模式=${if (useSts) "STS免码重连" else "PIN首次配对"} MAC=$mac")
        log("阶段2参数: selfAuthId=$selfAuthId envelopeVersion=$envelopeVersion " +
            "pkgName=$packageName serviceType=$serviceType (后三者为已知变量, 车机是否校验未知)")
        if (useSts && identity.peerPublicKey == null)
            throw Stage2Exception("前置检查", "本机没有已保存的车机公钥, STS 无从校验; 先用连接码跑一次 PIN 配对")

        var control: BluetoothSocket? = null
        var auth: BluetoothSocket? = null
        var retained: RetainedControl? = null
        try {
            // 1) 控制通道 + 明文握手
            control = connectControl()
            val peerDeviceId = controlHandshake(control)
            log("阶段2[1/5] 控制通道明文握手通过, 车机 deviceId(TLV4)=$peerDeviceId")
            if (identity.peerAuthId != null && identity.peerAuthId != peerDeviceId)
                log("⚠️ 已保存配对的车机 authId=${identity.peerAuthId} 与本次 TLV4 不一致")

            // 2) 申请 hicarAuth 子通道
            val response = requestAuthChannel(control)
            log("阶段2[2/5] 建 socket 应答: ${response.describe()}")
            if (response.status != 0)
                throw Stage2Exception("申请子通道", "车机拒绝建 socket 请求 status=${response.status}")

            // 3) 连子通道
            auth = connectSubchannel(response)
            log("阶段2[3/5] 认证子通道已连接")

            // 4) oper_type=1 设备握手
            val authIn = auth.inputStream
            val authOut = auth.outputStream
            val framer = AuthJsonFramer()
            val pending = ArrayDeque<String>()
            fun nextAuthMessage(step: String, timeoutMs: Long): String {
                // BluetoothSocket 无读超时 API: 用看门狗线程到点关 socket 打断阻塞读
                val done = AtomicBoolean(false)
                val watchdog = Thread {
                    try { Thread.sleep(timeoutMs) } catch (_: InterruptedException) {}
                    if (!done.get()) {
                        log("AUTH 等待超时看门狗触发 [$step], 关闭子通道打断阻塞读")
                        try { auth.close() } catch (_: Exception) {}
                    }
                }
                watchdog.isDaemon = true
                watchdog.start()
                try {
                while (true) {
                    if (pending.isNotEmpty()) return pending.removeFirst()
                    val chunk = ByteArray(4096)
                    val n = try {
                        authIn.read(chunk)
                    } catch (e: Exception) {
                        throw Stage2Exception(step, "读认证子通道失败/超时: ${e.javaClass.simpleName}: ${e.message}")
                    }
                    if (n < 0) throw Stage2Exception(step, "车机关闭了认证子通道 (EOF)")
                    if (n == 0) continue
                    val data = chunk.copyOf(n)
                    log("AUTH RX ${n}B: ${data.toHexSpaced()}")
                    try {
                        pending.addAll(framer.feed(data))
                    } catch (e: Exception) {
                        throw Stage2Exception(step, "认证消息分帧失败: ${e.message}")
                    }
                }
                } finally {
                    done.set(true)
                    watchdog.interrupt()
                }
            }
            fun sendAuth(step: String, text: String) {
                val bytes = text.toByteArray(Charsets.UTF_8)
                log("AUTH TX ${bytes.size}B [$step]: $text")
                try {
                    authOut.write(bytes); authOut.flush()
                } catch (e: Exception) {
                    throw Stage2Exception(step, "写认证子通道失败: ${e.javaClass.simpleName}: ${e.message}")
                }
            }
            fun envelope(operType: Int, data: String): String =
                "{\"version\":${MiniJson.quote(envelopeVersion)},\"discover_type\":1," +
                    "\"oper_type\":$operType,\"data\":${MiniJson.quote(data)}}"

            val handshakeData = "{\"deviceId\":${MiniJson.quote(selfAuthId)}," +
                "\"has_pin\":${!useSts},\"usb_connection\":false,\"next\":\"1\"}"
            sendAuth("设备握手 oper_type=1", envelope(1, handshakeData))
            val hsReply = nextAuthMessage("设备握手应答", 15_000)
            log("阶段2[4/5] 设备握手应答原文: $hsReply")
            val hsRoot = try { MiniJson.parseObject(hsReply) } catch (e: Exception) {
                throw Stage2Exception("设备握手应答", "应答不是 JSON 对象: ${e.message}")
            }
            val hsOper = JsonFields.int(hsRoot, "oper_type")
            if (hsOper != 1)
                throw Stage2Exception("设备握手应答", "oper_type=$hsOper, 期望 1")
            log("  车机信息 data=${JsonFields.string(hsRoot, "data") ?: "(无)"}")
            log("  应答 version=${JsonFields.string(hsRoot, "version") ?: "(无)"} " +
                "usb_connection=${JsonFields.field(hsRoot, "usb_connection")}")

            // 5) HiChain
            val client = HiChainClient(
                selfId = selfAuthId.toByteArray(Charsets.US_ASCII),
                peerId = peerDeviceId.toByteArray(Charsets.US_ASCII),
                pin = (pin ?: "").toByteArray(Charsets.US_ASCII),
                seed = seed,
                knownPeerPublicKey = identity.peerPublicKey,
                packageName = packageName,
                serviceType = serviceType,
                log = log,
            )
            try {
                var outgoing: String? = if (useSts) client.startSts() else client.startPake()
                var rounds = 0
                while (true) {
                    if (outgoing != null) sendAuth("HiChain", envelope(3, outgoing))
                    if (client.succeeded) break
                    if (++rounds > 8)
                        throw Stage2Exception("HiChain", "往返超过 8 轮仍未完成")
                    val reply = nextAuthMessage("HiChain", 20_000)
                    val replyRoot = try { MiniJson.parseObject(reply) } catch (e: Exception) {
                        throw Stage2Exception("HiChain", "车机消息不是 JSON 对象: ${e.message}")
                    }
                    val oper = JsonFields.int(replyRoot, "oper_type")
                    if (oper != 3)
                        throw Stage2Exception("HiChain", "车机消息 oper_type=$oper, 期望 3; 原文=$reply")
                    val data = JsonFields.string(replyRoot, "data")
                        ?: throw Stage2Exception("HiChain", "车机消息缺 data 字符串; 原文=$reply")
                    outgoing = try {
                        client.onMessage(data)
                    } catch (e: Exception) {
                        throw Stage2Exception("HiChain", e.message ?: e.javaClass.simpleName)
                    }
                    if (client.failure != null)
                        throw Stage2Exception("HiChain", client.failure!!)
                }
                val sessionKey = client.sessionKey
                    ?: throw Stage2Exception("HiChain", "流程结束但没有会话密钥")
                val fingerprint = HiChainClient.fingerprint(sessionKey)
                val peerPk = client.peerPublicKey
                if (!useSts && peerPk != null) identity.savePairing(peerDeviceId, peerPk)
                log("阶段2[5/5] HiChain ${if (useSts) "STS" else "PAKE+身份交换"} 成功, " +
                    "会话密钥 16B 指纹(SHA256前8B)=$fingerprint (密钥本体不落日志)")
                if (retainControl) {
                    retained = RetainedControl(control!!, controlFrames, controlClosed, log)
                    log("阶段2: 蓝牙控制通道保留给阶段3续用 (不关闭)")
                }
                return Result(
                    mode = if (useSts) "STS免码" else "PIN配对",
                    sessionKeyFingerprint = fingerprint,
                    peerAuthId = peerDeviceId,
                    peerPublicKeyFingerprint = peerPk?.let { HiChainClient.fingerprint(it) },
                    sessionKey = sessionKey.copyOf(),
                    selfAuthId = selfAuthId,
                    retained = retained,
                )
            } finally {
                client.wipe()
            }
        } finally {
            try { auth?.close() } catch (_: Exception) {}
            if (retained == null) {
                try { control?.close() } catch (_: Exception) {}
                log("阶段2结束, socket 已关闭")
            } else {
                log("阶段2结束, 认证子通道已关闭, 控制通道保留")
            }
        }
    }

    /** BluetoothSocket.connect() 无超时参数: 看门狗到点关 socket 打断, 防车机缓存卡死时无限等。 */
    private fun connectWithTimeout(socket: BluetoothSocket, timeoutMs: Long, what: String) {
        val done = AtomicBoolean(false)
        val watchdog = Thread {
            try { Thread.sleep(timeoutMs) } catch (_: InterruptedException) {}
            if (!done.get() && !socket.isConnected) {
                log("$what 连接超时看门狗触发 (${timeoutMs}ms), 关闭 socket 打断阻塞 connect")
                try { socket.close() } catch (_: Exception) {}
            }
        }
        watchdog.isDaemon = true
        watchdog.start()
        try { socket.connect() } finally { done.set(true); watchdog.interrupt() }
    }

    private fun connectControl(): BluetoothSocket {
        val device: BluetoothDevice = adapter.getRemoteDevice(mac)
        val insecureFirst = AutoFallback.rfcommInsecureFirst(attempt)
        if (AutoFallback.rfcommRefreshSdpCache(attempt)) {
            // 清蓝牙缓存记录: 刷新 SDP 服务记录 + 取消发现, 逼系统重查车机服务
            try { adapter.cancelDiscovery() } catch (_: Exception) {}
            try {
                val ok = device.fetchUuidsWithSdp()
                log("自动重连第${attempt}次: 已刷新蓝牙SDP缓存记录 fetchUuidsWithSdp=$ok")
                Thread.sleep(1_500)
            } catch (e: Exception) { log("刷新SDP缓存失败: ${e.message} (继续连接)") }
        }
        log("连接控制通道 RFCOMM FE35 -> $mac (${if (insecureFirst) "非安全通道优先(自动重连换通道)" else "安全通道优先"})")
        fun tryOne(insecure: Boolean): BluetoothSocket {
            val s = if (insecure) device.createInsecureRfcommSocketToServiceRecord(FE35_UUID)
                else device.createRfcommSocketToServiceRecord(FE35_UUID)
            try { connectWithTimeout(s, 15_000, "控制通道RFCOMM") }
            catch (e: Exception) { try { s.close() } catch (_: Exception) {}; throw e }
            return s
        }
        val socket = try {
            tryOne(insecureFirst)
        } catch (e: Exception) {
            log("${if (insecureFirst) "非安全" else "安全"} RFCOMM 失败(${e.message}), 改试${if (insecureFirst) "安全" else "非安全"}通道")
            try {
                tryOne(!insecureFirst)
            } catch (e2: Exception) {
                throw Stage2Exception("连接控制通道",
                    "安全/非安全 RFCOMM 均失败: ${e2.javaClass.simpleName}: ${e2.message}")
            }
        }
        controlOutput = socket.outputStream
        val reader = Thread {
            val decoder = Protocol.FrameDecoder()
            val chunk = ByteArray(1024)
            try {
                val input: InputStream = socket.inputStream
                while (true) {
                    val n = input.read(chunk)
                    if (n < 0) { log("控制通道: 对端关闭 (EOF)"); break }
                    if (n == 0) continue
                    val data = chunk.copyOf(n)
                    log("CTRL RX ${n}B: ${data.toHexSpaced()}")
                    for (f in decoder.feed(data)) {
                        describeFrame(f)
                        controlFrames.offer(f)
                        maybeAckProbe(f)
                    }
                }
            } catch (e: Exception) {
                log("控制通道读线程结束: ${e.javaClass.simpleName}: ${e.message}")
            } finally {
                controlClosed.set(true)
            }
        }
        reader.isDaemon = true
        reader.start()
        log("控制通道已连接")
        return socket
    }

    /** 消息层探活命令1 -> 回空命令2 (OpenHC 车机侧行为的镜像; 手机是否需要回未知, 回了无害)。 */
    private fun maybeAckProbe(f: Protocol.Frame) {
        if (f.encrypted || f.outerType != Protocol.OUTER_MESSAGE) return
        try {
            for (t in Protocol.parseTlvs(f.payload)) {
                if (t.tag == 1) {
                    val ack = Protocol.plainFrame(Protocol.OUTER_MESSAGE, Protocol.tlv(2))
                    log("控制通道: 收到探活命令1, 回命令2 ${ack.size}B: ${ack.toHexSpaced()}")
                    controlOutput?.let { it.write(ack); it.flush() }
                }
            }
        } catch (_: Exception) { /* 非 TLV 载荷忽略 */ }
    }

    private fun nextControlFrame(step: String, timeoutMs: Long): Protocol.Frame {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (true) {
            val remain = deadline - System.currentTimeMillis()
            if (remain <= 0) throw Stage2Exception(step, "等控制通道帧超时 (${timeoutMs}ms)")
            val frame = controlFrames.poll(minOf(remain, 200), TimeUnit.MILLISECONDS)
            if (frame != null) return frame
            if (controlClosed.get() && controlFrames.isEmpty())
                throw Stage2Exception(step, "控制通道已被车机关闭")
        }
    }

    private fun controlHandshake(socket: BluetoothSocket): String {
        // 等 connectId 首帧最多 2.5s (没有也照发, 与阶段1一致)
        try {
            val first = nextControlFrame("等 connectId", 2500)
            log("已收到车机首帧 (外层类型=${first.outerType})")
            // 首帧若已是握手应答则直接判读; 一般是 TLV15 connectId, 继续发握手
            judgeHandshakeFrame(first)?.let { return it }
        } catch (e: Stage2Exception) {
            log("2.5s 内未收到车机首帧, 仍发送握手帧")
        }
        val hs = Protocol.handshakeFrame(summary12Hex)
        log("CTRL TX 握手帧 ${hs.size}B: ${hs.toHexSpaced()}")
        log("  载荷: TLV1{05} TLV3{\"$summary12Hex\\0\"} TLV5{00=声明不加密} (TLV3 摘要算法未知, 沿用阶段1已通过的 ANDROID_ID 哈希)")
        socket.outputStream.write(hs); socket.outputStream.flush()
        val deadline = System.currentTimeMillis() + 10_000
        while (System.currentTimeMillis() < deadline) {
            val frame = nextControlFrame("等握手应答 TLV6", deadline - System.currentTimeMillis())
            judgeHandshakeFrame(frame)?.let { return it }
        }
        throw Stage2Exception("等握手应答 TLV6", "10s 内未收到 TLV6=0 应答")
    }

    /** 返回 deviceId 表示明文握手通过; 返回 null 表示这帧不是应答; 强制加密抛异常。 */
    private fun judgeHandshakeFrame(f: Protocol.Frame): String? {
        if (f.encrypted)
            throw Stage2Exception("控制通道握手", "车机回加密帧 (标志=${f.flag}), 明文路线不通")
        if (f.outerType != 0 || !f.crcOk) return null
        var deviceId: String? = null
        var tlv6: Int? = null
        try {
            for (t in Protocol.parseTlvs(f.payload)) {
                when (t.tag) {
                    4 -> deviceId = t.text()
                    6 -> if (t.value.isNotEmpty()) tlv6 = t.value[0].toInt() and 0xFF
                }
            }
        } catch (_: Exception) {
            return null
        }
        if (tlv6 == null) return null
        if (tlv6 != 0)
            throw Stage2Exception("控制通道握手", "车机回 TLV6=$tlv6 强制加密, 明文路线不通")
        return deviceId ?: throw Stage2Exception("控制通道握手", "TLV6=0 但应答缺 TLV4 deviceId")
    }

    private fun requestAuthChannel(socket: BluetoothSocket): Protocol.SocketResponse {
        val frame = Protocol.socketCreateRequestFrame(
            Protocol.CHANNEL_BLUETOOTH, Protocol.BUSINESS_AUTH, Protocol.TAG_AUTH, 0)
        log("CTRL TX 建socket请求 ${frame.size}B: ${frame.toHexSpaced()}")
        log("  消息层外层类型=2, 命令3: 通道=2(蓝牙) 业务=19(hicarAuth) 标签=\"hicarAuth\" 协议=0(RFCOMM子通道)")
        socket.outputStream.write(frame); socket.outputStream.flush()
        val deadline = System.currentTimeMillis() + 15_000
        while (System.currentTimeMillis() < deadline) {
            val f = nextControlFrame("等建socket应答", deadline - System.currentTimeMillis())
            if (f.encrypted)
                throw Stage2Exception("等建socket应答", "车机回加密帧, 明文路线中断")
            if (f.outerType != Protocol.OUTER_MESSAGE) {
                log("  (忽略非消息层帧 外层类型=${f.outerType})")
                continue
            }
            try {
                for (t in Protocol.parseTlvs(f.payload)) {
                    if (t.tag == 4) return Protocol.parseSocketResponse(t.value)
                    log("  消息层 TLV${t.tag} (非建socket应答, 继续等)")
                }
            } catch (e: Exception) {
                throw Stage2Exception("等建socket应答", "应答解析失败: ${e.message}")
            }
        }
        throw Stage2Exception("等建socket应答", "15s 内未收到命令4应答")
    }

    private fun connectSubchannel(response: Protocol.SocketResponse): BluetoothSocket {
        val device: BluetoothDevice = adapter.getRemoteDevice(mac)
        val uuid = response.uuid?.takeIf { it.size == 16 }?.let { uuidFromBytes(it) }
            ?: FE36_UUID
        log("连接认证子通道: 通道号=${response.portOrChannel} uuid=$uuid")
        // 优先公开 API: 按 UUID 查 SDP 连接 (车机监听注册了该 UUID 时可用)
        val attempts: List<Pair<String, () -> BluetoothSocket>> = listOf(
            "非安全 RFCOMM (UUID/SDP)" to { device.createInsecureRfcommSocketToServiceRecord(uuid) },
            "安全 RFCOMM (UUID/SDP)" to { device.createRfcommSocketToServiceRecord(uuid) },
            "反射 createInsecureRfcommSocket(通道号)" to { reflectSocket(device, response.portOrChannel, true) },
            "反射 createRfcommSocket(通道号)" to { reflectSocket(device, response.portOrChannel, false) },
        )
        var lastError: Exception? = null
        for ((name, make) in attempts) {
            try {
                log("  尝试 $name ...")
                val socket = make()
                connectWithTimeout(socket, 10_000, "认证子通道RFCOMM")
                log("  $name 连接成功")
                return socket
            } catch (e: Exception) {
                lastError = e
                log("  $name 失败: ${e.javaClass.simpleName}: ${e.message}")
            }
        }
        throw Stage2Exception("连接认证子通道",
            "四种连接方式均失败, 最后错误: ${lastError?.javaClass?.simpleName}: ${lastError?.message}")
    }

    private fun reflectSocket(device: BluetoothDevice, channel: Int, insecure: Boolean): BluetoothSocket {
        val methodName = if (insecure) "createInsecureRfcommSocket" else "createRfcommSocket"
        val method = device.javaClass.getMethod(methodName, Integer.TYPE)
        return method.invoke(device, channel) as BluetoothSocket
    }

    private fun uuidFromBytes(raw: ByteArray): UUID {
        var high = 0L
        var low = 0L
        for (i in 0 until 8) {
            high = (high shl 8) or (raw[i].toLong() and 0xFF)
            low = (low shl 8) or (raw[8 + i].toLong() and 0xFF)
        }
        return UUID(high, low)
    }

    companion object {
        val FE35_UUID: UUID = UUID.fromString("0000FE35-0000-1000-8000-00805F9B34FB")
        val FE36_UUID: UUID = UUID.fromString("0000FE36-0000-1000-8000-00805F9B34FB")
    }
}
