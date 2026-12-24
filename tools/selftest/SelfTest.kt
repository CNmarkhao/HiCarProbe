package com.example.hicarprobe

import java.security.MessageDigest
import java.security.SecureRandom

/**
 * JVM 自检 (不进 APK): 密码原语 RFC 向量 + HiChain 客户端与服务端镜像回环。
 * 服务端镜像依据 OpenHC KeyAgreement.kt (PakeServer/ExchangeServer/StsServer) 流程编写。
 * 运行: kotlinc Crypto.kt MiniJson.kt HiChainClient.kt Protocol.kt Stage3Protocol.kt SelfTest.kt -include-runtime -d selftest.jar && java -jar selftest.jar
 */

private var failures = 0
private var suppressChecks = false
private fun check(name: String, cond: Boolean) {
    if (suppressChecks) return
    println((if (cond) "PASS " else "FAIL ") + name)
    if (!cond) failures++
}
private fun hex(s: String): ByteArray = JsonFields.decodeHex(s, 100000)!!

fun main() {
    // HMAC-SHA256 RFC 4231 用例 1
    check("HMAC RFC4231 case1", HmacSha256.mac(ByteArray(20) { 0x0b },
        "Hi There".toByteArray()).toHexUpper() ==
        "B0344C61D8DB38535CA8AFCEAF0BF12B881DC200C9833DA726E9376C2E32CFF7")
    // AES-128-GCM NIST 向量 (McGrew-Viega test case 2): key=0 nonce=0 plain=0*16
    // C=0388dace60b6a392f328c2b971b2fe78, T=ab6e47d42cec13bdf53a67b21257bddf
    check("AES-GCM NIST", AesGcm.encrypt(ByteArray(16), ByteArray(12), ByteArray(0),
        ByteArray(16)).toHexUpper() ==
        "0388DACE60B6A392F328C2B971B2FE78AB6E47D42CEC13BDF53A67B21257BDDF")
    // HKDF 结构自检: 同输入同输出, 不同 info 不同输出, 长度正确
    val hk1 = Hkdf.sha256(byteArrayOf(1,2,3), byteArrayOf(4,5), "info".toByteArray(), 42)
    val hk2 = Hkdf.sha256(byteArrayOf(1,2,3), byteArrayOf(4,5), "info".toByteArray(), 42)
    val hk3 = Hkdf.sha256(byteArrayOf(1,2,3), byteArrayOf(4,5), "other".toByteArray(), 42)
    check("HKDF 确定性/长度/info敏感", hk1.size == 42 && hk1.contentEquals(hk2) && !hk1.contentEquals(hk3))

    // X25519 RFC 7748
    val alicePriv = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    val alicePub = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    check("X25519 RFC7748 alice pub", X25519Keys.publicKey(alicePriv).contentEquals(alicePub))
    val bobPriv = hex("5dab087ebb8a309a624da28a4d8b2c1e6b3b0f8d3c2a1f0e9d8c7b6a5f4e3d2c")
    val shared1 = X25519Keys.agree(alicePriv, X25519Keys.publicKey(bobPriv))
    val shared2 = X25519Keys.agree(bobPriv, alicePub)
    check("X25519 协商一致", shared1 != null && shared1.contentEquals(shared2!!))
    check("X25519 小阶点拒绝", X25519Keys.agree(alicePriv, ByteArray(32)) == null)

    // Ed25519 RFC 8032 测试向量 1 (空消息)
    val seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    val pub = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    check("Ed25519 RFC8032 pub", Ed25519Keys.publicKey(seed).contentEquals(pub))
    val sig = Ed25519Keys.sign(seed, ByteArray(0))
    check("Ed25519 RFC8032 sig", sig.toHexUpper() ==
        "E5564300C360AC729086E2CC806E828A84877F1EB8E5D974D873E06522490155" +
        "5FB8821590A33BACC61E39701CF9B46BD25BF5F0595BBE24655141438E7A100B")
    check("Ed25519 verify", Ed25519Keys.verify(pub, ByteArray(0), sig))
    check("Ed25519 verify 篡改拒绝", !Ed25519Keys.verify(pub, byteArrayOf(1), sig))

    // MiniJson + 信封
    val env = MiniJson.parseObject(
        "{\"version\":\"P_0@1\",\"discover_type\":1,\"oper_type\":3,\"data\":\"{\\\"message\\\":1}\"}")
    check("MiniJson 信封", JsonFields.int(env, "oper_type") == 3 &&
        JsonFields.string(env, "data") == "{\"message\":1}")
    val framer = AuthJsonFramer()
    val stream = "{\"a\":\"车机{\\\"x\\\"}\"} {\"b\":2}".toByteArray(Charsets.UTF_8)
    var msgs: List<String> = emptyList()
    for (i in stream.indices step 3) {
        msgs = msgs + framer.feed(stream.copyOfRange(i, minOf(i + 3, stream.size)))
    }
    check("AuthJsonFramer 粘包/半包/UTF8", msgs.size == 2 && msgs[1] == "{\"b\":2}")

    // Protocol 建 socket 请求/应答回环
    val reqFrame = Protocol.socketCreateRequestFrame(2, 19, "hicarAuth", 0)
    val decoded = Protocol.FrameDecoder().feed(reqFrame)
    check("建socket请求帧", decoded.size == 1 && decoded[0].outerType == 2 && decoded[0].crcOk)
    val reqTlv = Protocol.parseTlvs(decoded[0].payload).single()
    check("建socket请求 TLV3", reqTlv.tag == 3 &&
        reqTlv.value.contentEquals(byteArrayOf(0x82.toByte(), 0x93.toByte(), 0x89.toByte()) +
            "hicarAuth".toByteArray() + byteArrayOf(0x80.toByte())))
    val respValue = Protocol.ea(0) + Protocol.ea(7) + Protocol.ea(2) + Protocol.ea(19) +
        Protocol.ea(9) + "hicarAuth".toByteArray() + Protocol.ea(0) +
        Protocol.ea(16) + hex("0000FE3600001000800000805F9B34FB")
    val resp = Protocol.parseSocketResponse(respValue)
    check("建socket应答解析", resp.status == 0 && resp.portOrChannel == 7 &&
        resp.businessId == 19 && resp.tag == "hicarAuth" && resp.uuid!!.size == 16)

    stage3Checks()
    hisightChecks()
    fallbackChecks()

    // HiChain 回环: 客户端 (被测) <-> 服务端镜像
    loopback()

    println(if (failures == 0) "ALL PASS" else "$failures FAILURES")
    if (failures > 0) kotlin.system.exitProcess(1)
}


/** 阶段3 编解码自检: OpenHC 实车/交叉向量 + 回环。 */
private fun stage3Checks() {
    val S = Stage3Protocol
    // 命令1 载荷 = OpenHC 记录的 Mate70 实车样本 (33B)
    val cmd1 = Protocol.FrameDecoder().feed(S.dataChannelRequestFrame()).single()
    check("阶段3 命令1实车样本", cmd1.outerType == 4 && cmd1.crcOk &&
        cmd1.payload.toHexUpper() ==
        "819F83839C818182818381848186818C7FBF857F83878089808B808A8091819280")
    // 命令2 接受 5745MHz / 拒绝忙 / 无通道
    val acc = S.parseDataChannelResponse(hex("838183830171AC"))
    check("阶段3 命令2接受", acc.channel == 3 && acc.result == 1 && acc.carRole == 1 && acc.frequencyMhz == 5745)
    check("阶段3 命令2忙", S.parseDataChannelResponse(hex("8382")).result == 2)
    check("阶段3 命令2无通道", S.parseDataChannelResponse(hex("837F81")).result == 255)
    // 命令7 结果帧载荷 5745
    val cmd7 = Protocol.FrameDecoder().feed(S.dataChannelResultFrame(5745)).single()
    check("阶段3 命令7", cmd7.payload.toHexUpper() == "8787838183830271AC")
    // MAC 回复 / 连接串解析 (热点+直连, 密码不进 describe)
    val macF = Protocol.FrameDecoder().feed(S.wifiMacReplyFrame("aa:bb:cc:dd:ee:ff")).single()
    check("阶段3 MAC回复", macF.outerType == 33 &&
        macF.payload.toHexUpper() == "8291" + "aa:bb:cc:dd:ee:ff".toByteArray().toHexUpper())
    val hot = S.parseWifiConnectionInfo(
        "192.168.88.2##OpenHC-1234\n0a:1b:2c:3d:4e:5f\n12345678\n5745\n1##version:3##41000##149##hicarApIp:192.168.88.1")
    check("阶段3 连接串热点", hot.hotspot && hot.ssid == "OpenHC-1234" && hot.port == 41000 &&
        hot.carIp == "192.168.88.1" && hot.channel == 149 && !hot.describe().contains("12345678"))
    val dir = S.parseWifiConnectionInfo(
        "192.168.49.2##DIRECT-HC-ABCD\n02:11:22:33:44:55\nabcdefgh2345\n5745##version:3##41000##hicarApIp:192.168.49.1")
    check("阶段3 连接串直连", !dir.hotspot && dir.ssid == "DIRECT-HC-ABCD" && dir.port == 41000)
    val esc = S.parseWifiConnectionInfo(
        "192.168.88.2##A\\\\B\n0a:1b:2c:3d:4e:5f\n12345678\n2437\n1##version:3##41000##6##hicarApIp:192.168.88.1")
    check("阶段3 连接串SSID反斜杠转义", esc.ssid == "A\\B")
    // WiFi 控制握手两帧
    val hs1 = Protocol.FrameDecoder().feed(S.wifiHandshakeRequestFrame("0123456789AB")).single()
    check("阶段3 WiFi首包TLV5=0", Protocol.parseTlvs(hs1.payload)
        .any { it.tag == 5 && it.value.contentEquals(byteArrayOf(0)) })
    val hs2 = Protocol.FrameDecoder().feed(S.wifiHandshakeReplyFrame("0123456789AB")).single()
    val hs2Tlvs = Protocol.parseTlvs(hs2.payload)
    check("阶段3 WiFi回应TLV2/4/6", hs2Tlvs.map { it.tag } == listOf(2, 4, 6) &&
        hs2Tlvs[2].value.contentEquals(byteArrayOf(0)))
    // 业务20 建socket 请求载荷固定值
    val biz = Protocol.FrameDecoder().feed(S.dmsdpSocketRequestFrame()).single()
    check("阶段3 业务20请求", biz.outerType == 4 &&
        biz.payload.toHexUpper() == "8389839485444D53445081")
    // DMSDP 首轮协商交叉向量
    check("阶段3 DMSDP协商请求向量", S.dmsdpNegotiationRequest().toHexUpper() ==
        "7F8190" + "00".repeat(16) + "19E7")
    val replyFrames = Stage3Protocol.SessionFrameDecoder().feed(
        hex("7F8190009C41" + "00".repeat(13) + "C4CF"))
    check("阶段3 DMSDP协商应答端口", replyFrames.size == 1 &&
        S.parseNegotiationReply(replyFrames[0].payload) == 40001)
    // 控制帧粘包/半包
    val cf = S.controlFrame(S.FLAG_PLAIN, "OPTIONS * DMSDP/1.0\r\n\r\n".toByteArray()) +
        S.controlFrame(S.FLAG_ENCRYPTED, byteArrayOf(1, 2, 3))
    val dec = Stage3Protocol.ControlFrameDecoder()
    var got: List<Stage3Protocol.ControlFrame> = emptyList()
    for (i in cf.indices step 5) got = got + dec.feed(cf.copyOfRange(i, minOf(i + 5, cf.size)))
    check("阶段3 DMSDP控制帧粘包/半包", got.size == 2 && !got[0].encrypted && got[1].encrypted)
    // AES-CTR: NIST SP800-38A F.5.1 向量 (key/IV/首块) + seal/open 回环
    val ctr = Stage3Protocol.AesCtr(hex("2B7E151628AED2A6ABF7158809CF4F3C"))
    val nist = ctr.transform(hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF"),
        hex("6BC1BEE22E409F96E93D7E117393172A"))
    check("阶段3 AES-CTR NIST向量", nist.toHexUpper() == "874D6191B620E3261BEF6864990DB6CE")
    val sealed = ctr.seal(SecureRandom(), "hello dmsdp".toByteArray())
    check("阶段3 AES-CTR seal/open回环", String(ctr.open(sealed)) == "hello dmsdp")
    // DMSDP 文本
    val cs = S.parseDmsdpText(S.cryptoSelectText(1))
    check("阶段3 加密选择文本", cs.method == "SET_PARAMETER" &&
        cs.header("CryptoSwitch") == "222" && cs.header("CryptoAlg") == "aes128-ctr")
    val ts = S.parseDmsdpText(S.timeSyncText(2, 40000, 0x1_0000_0005L))
    check("阶段3 时间同步高低32位", ts.header("TimeUsHigh") == "1" && ts.header("TimeUsLow") == "5")
    check("阶段3 保活文本", S.parseDmsdpText(S.keepAliveText(3)).method == "GET_PARAMETER")
    // 设备记录: 104 掩码 / 101 / module5 端口宣告回环
    val rec104 = S.parseDeviceRecords(S.serviceRequest104()).single()
    check("阶段3 服务请求104", rec104.module == 3L && rec104.type == -1 &&
        rec104.data.toHexUpper() == "E80000033F")
    val rec101 = S.parseDeviceRecords(S.deviceInfo101("abc123", "Xiaomi", "192.168.88.2")).single()
    check("阶段3 设备信息101", rec101.module == 3L &&
        String(rec101.data, Charsets.UTF_8).contains("\"deviceType\": 1"))
    val rec5 = S.parseDeviceRecords(S.displayPortAnnounce(41001)).single()
    check("阶段3 HiSight端口宣告", rec5.module == 5L && S.parseDisplayPort(rec5.data) == 41001)
    // UDP保活选择 / 管理消息 / 服务状态103 / UDP数据报回环
    val csUdp = S.parseDmsdpText(S.cryptoSelectText(1, 52000))
    check("阶段3 加密选择UDP保活", csUdp.header("UdpKA") == "1" && csUdp.header("UdpKAport") == "52000")
    val recMgmt = S.parseDeviceRecords(S.managementRecord(2)).single()
    check("阶段3 管理消息cmdId2", recMgmt.module == 1L && recMgmt.type == 17 &&
        String(recMgmt.data, Charsets.UTF_8) == "{\"cmdId\":\"2\"}")
    val rec103 = S.parseDeviceRecords(
        S.serviceStatus103(201, "{\"serviceType\":8,\"serviceId\":\"display1\",\"deviceName\":\"\"}")).single()
    check("阶段3 服务状态103", rec103.module == 3L &&
        rec103.data.copyOfRange(0, 5).toHexUpper() == "E7000000C9" &&
        String(rec103.data, Charsets.UTF_8).contains("display1"))
    val kaPlain = S.udpKeepAlivePlain(false)
    check("阶段3 UDP保活兼容格式", kaPlain.toHexUpper() == "00000000000A00000000000000000000" &&
        S.isUdpKeepAlivePlain(kaPlain) && !S.isExtendedKeepAlive(kaPlain))
    val kaExt = S.udpKeepAlivePlain(true)
    check("阶段3 UDP保活扩展格式", S.isExtendedKeepAlive(kaExt))
    val dg = S.sealUdpDatagram(ctr, SecureRandom(), kaPlain)
    check("阶段3 UDP数据报seal/open回环", dg.size == 35 &&
        S.openUdpDatagram(ctr, dg)?.contentEquals(kaPlain) == true)

    // 时间同步应答策略构造
    val tsPlain = ByteArray(32) { it.toByte() }
    check("阶段3 时间同步策略0回显",
        S.timeSyncReplyPlain(0, tsPlain, 0x0102030405060708, 0)?.contentEquals(tsPlain) == true)
    check("阶段3 时间同步策略2首8B单调微秒",
        S.timeSyncReplyPlain(2, tsPlain, 0x0102030405060708, 0)?.toHexUpper() ==
            "0102030405060708" + tsPlain.copyOfRange(8, 32).toHexUpper())
    check("阶段3 时间同步策略3微秒x4",
        S.timeSyncReplyPlain(3, tsPlain, 1, 0)?.toHexUpper() ==
            "0000000000000001".repeat(4))
    check("阶段3 时间同步策略4 halves互换",
        S.timeSyncReplyPlain(4, tsPlain, 0, 0)?.contentEquals(
            tsPlain.copyOfRange(16, 32) + tsPlain.copyOfRange(0, 16)) == true)
    check("阶段3 时间同步策略5全零",
        S.timeSyncReplyPlain(5, tsPlain, 0, 0)?.contentEquals(ByteArray(32)) == true)
    check("阶段3 时间同步策略6静默",
        S.timeSyncReplyPlain(S.TIME_SYNC_SILENCE, tsPlain, 0, 0) == null)
    check("阶段3 时间同步策略8逆序",
        S.timeSyncReplyPlain(8, tsPlain, 0, 0)?.contentEquals(tsPlain.reversedArray()) == true)
    check("阶段3 时间同步策略表9档", S.TIME_SYNC_STRATEGIES.size == 9)

    // 多路探针矩阵新增编解码
    val rec101Full = S.parseDeviceRecords(
        S.deviceInfo101Full("ABC123", "Xiaomi", "192.168.43.2", "192.168.43.1", "6a:21:74:b7:55:7d")).single()
    val body101Full = String(rec101Full.data.copyOfRange(1, rec101Full.data.size), Charsets.UTF_8)
    check("探针 101全字段", rec101Full.module == 3L &&
        body101Full.contains("\"bluetoothMac\": \"6a:21:74:b7:55:7d\"") &&
        body101Full.contains("\"localIp\": \"192.168.43.2\"") &&
        body101Full.contains("\"remoteIp\": \"192.168.43.1\"") &&
        body101Full.contains("\"deviceType\": 1"))
    val rec102 = S.parseDeviceRecords(S.phoneService102("ABC123", "Xiaomi")).single()
    val body102 = String(rec102.data.copyOfRange(1, rec102.data.size), Charsets.UTF_8)
    check("探针 手机102声明", rec102.module == 3L &&
        body102.contains("\"serviceType\": 8") && body102.contains("\"serviceId\": \"display1\""))
    check("探针 HiSight候选端口", S.HISIGHT_PORT_CANDIDATES.first() == 7000 &&
        S.HISIGHT_PORT_CANDIDATES.all { it in 1024..65535 })
    check("探针 宣告7000解析", S.parseDisplayPort(
        S.parseDeviceRecords(S.displayPortAnnounce(7000)).single().data) == 7000)
    // 能力串变体: EA(tag)EA(值) 成对可解析且与基线不同
    fun capPairs(bytes: ByteArray): List<Pair<Int, Int>> {
        val out = ArrayList<Pair<Int, Int>>(); var off = 0
        while (off < bytes.size) {
            val t = Protocol.decodeEa(bytes, off, bytes.size)!!; off += t.second
            val v = Protocol.decodeEa(bytes, off, bytes.size)!!; off += v.second
            out.add(t.first to v.first)
        }
        return out
    }
    check("探针 能力串基线", capPairs(S.wifiCapability()).contains(12 to 8191))
    check("探针 能力串变体1只组成员", capPairs(S.wifiCapabilityVariant(1)).contains(1 to 0) &&
        capPairs(S.wifiCapabilityVariant(1)).contains(2 to 1))
    check("探针 能力串变体2极简", capPairs(S.wifiCapabilityVariant(2)).none { it.first >= 9 })
    check("探针 能力串变体3 tag12=0", capPairs(S.wifiCapabilityVariant(3)).contains(12 to 0))
    val capFrame = Protocol.FrameDecoder().feed(S.dataChannelRequestFrameVariant(1)).single()
    check("探针 重协商帧", capFrame.outerType == 4 && capFrame.crcOk)
    val rec104mask = S.parseDeviceRecords(S.serviceRequest104(8)).single()
    check("探针 104掩码8", rec104mask.data.toHexUpper() == "E800000008")
    val rec502 = S.parseDeviceRecords(S.brandIconRecord()).single()
    check("探针 品牌图标502", rec502.module == 1L && rec502.type == 502 &&
        String(rec502.data, Charsets.UTF_8).contains("brandIconData"))
    check("探针 speaker触发", S.parseDmsdpText(S.speakerTriggerText(7)).header("ServiceID") == "speaker1")
    check("探针 时间同步有符号Low", S.parseDmsdpText(
        S.timeSyncText(1, 40002, 0x1_FFFF_FFFFL)).header("TimeUsLow") == "-1")
}

/** 服务端镜像 (车机角色), 流程同 OpenHC KeyAgreement。 */
private class FakeCar(
    val carId: ByteArray, val phoneId: ByteArray, val pin: ByteArray,
    val seed: ByteArray, val random: SecureRandom,
) {
    var phonePk: ByteArray? = null
    var sessionKey: ByteArray? = null
    private var salt = ByteArray(0)
    private var selfChallenge = ByteArray(0)
    private var peerChallenge = ByteArray(0)
    private var esk = ByteArray(0)
    private var pakeKey = ByteArray(0)
    private var hmacKey = ByteArray(0)
    private var serviceKey = ByteArray(0)
    private var stsPriv = ByteArray(0)
    private var stsPub = ByteArray(0)
    private var peerStsPub = ByteArray(0)
    private var stsKey = ByteArray(0)

    private fun draw(n: Int) = ByteArray(n).also { random.nextBytes(it) }
    private fun ByteArray.p16() = copyOf(16)
    private fun enc(key: ByteArray, plain: ByteArray, aad: ByteArray): ByteArray {
        val nonce = draw(12); return nonce + AesGcm.encrypt(key, nonce, aad, plain)
    }
    private fun dec(key: ByteArray, cipher: ByteArray, aad: ByteArray): ByteArray? =
        AesGcm.decrypt(key, cipher.copyOfRange(0, 12), aad, cipher.copyOfRange(12, cipher.size))

    fun onMessage(text: String): String? {
        val root = MiniJson.parseObject(text)
        val payload = JsonFields.obj(root, "payload")!!
        return when (JsonFields.int(root, "message")) {
            1 -> { // PAKE 请求 -> 0x8001
                salt = draw(16); selfChallenge = draw(16); esk = draw(32)
                val secret = Hkdf.sha256(pin, salt, "hichain_speke_base_info".toByteArray(), 32)
                val gen = Modp.modPow(secret, byteArrayOf(2))
                val epk = Modp.modPow(gen, esk)
                "{\"message\":32769,\"payload\":{\"version\":{\"currentVersion\":\"1.0.0\",\"minVersion\":\"1.0.0\"}," +
                    "\"challenge\":\"${selfChallenge.toHexUpper()}\",\"salt\":\"${salt.toHexUpper()}\"," +
                    "\"epk\":\"${epk.toHexUpper()}\"}}"
            }
            2 -> { // 客户端确认 -> 0x8002
                peerChallenge = JsonFields.hex(payload, "challenge", 16)!!
                val peerEpk = JsonFields.hex(payload, "epk", 384)!!
                val kcf = JsonFields.hex(payload, "kcfData", 32)!!
                val shared = Modp.modPow(peerEpk, esk)
                val okm = Hkdf.sha256(shared, salt, "hichain_speke_sessionkey_info".toByteArray(), 32)
                pakeKey = okm.copyOfRange(0, 16)
                hmacKey = okm.copyOfRange(16, 32).copyOf(32)
                val expected = HmacSha256.mac(hmacKey, peerChallenge.p16() + selfChallenge.p16())
                check("回环 PAKE 客户端 kcf", MessageDigest.isEqual(expected, kcf))
                serviceKey = Hkdf.sha256(pakeKey, salt, "hichain_return_key".toByteArray(), 16)
                val proof = HmacSha256.mac(hmacKey, selfChallenge.p16() + peerChallenge.p16())
                "{\"message\":32770,\"payload\":{\"kcfData\":\"${proof.toHexUpper()}\"}}"
            }
            3 -> { // 身份交换 -> 0x8003
                val cipher = JsonFields.hex(payload, "exAuthInfo", 350)!!
                val plain = dec(pakeKey, cipher, "hichain_exchange_request".toByteArray())!!
                val info = plain.copyOfRange(0, plain.size - 64)
                val sign = plain.copyOfRange(plain.size - 64, plain.size)
                val obj = MiniJson.parseObject(String(info, Charsets.US_ASCII))
                phonePk = JsonFields.hex(obj, "authPk", 64)!!
                check("回环 交换签名", Ed25519Keys.verify(phonePk!!,
                    Sha256.digest(peerChallenge.p16(), selfChallenge.p16(), info), sign))
                val selfInfo = ("{\"authId\":\"${carId.toHexUpper()}\", " +
                    "\"authPk\":\"${Ed25519Keys.publicKey(seed).toHexUpper()}\"}").toByteArray(Charsets.US_ASCII)
                val selfSign = Ed25519Keys.sign(seed,
                    Sha256.digest(selfChallenge.p16(), peerChallenge.p16(), selfInfo))
                val out = enc(pakeKey, selfInfo + selfSign, "hichain_exchange_response".toByteArray())
                sessionKey = serviceKey
                "{\"message\":32771,\"payload\":{\"exAuthInfo\":\"${out.toHexUpper()}\"}}"
            }
            17 -> { // STS 开始 -> 0x8011
                peerChallenge = JsonFields.hex(payload, "challenge", 16)!!
                peerStsPub = JsonFields.hex(payload, "epk", 32)!!
                stsPriv = draw(32); stsPub = X25519Keys.publicKey(stsPriv); salt = draw(16)
                val shared = X25519Keys.agree(stsPriv, peerStsPub)!!
                stsKey = Hkdf.sha256(shared, salt, "hichain_auth_info".toByteArray(), 16)
                val sign = Ed25519Keys.sign(seed,
                    Sha256.digest(stsPub, carId, peerStsPub, phoneId))
                val authData = enc(stsKey, sign, peerChallenge)
                selfChallenge = draw(16)
                "{\"authForm\":0,\"message\":32785,\"payload\":{\"authData\":\"${authData.toHexUpper()}\"," +
                    "\"challenge\":\"${selfChallenge.toHexUpper()}\",\"epk\":\"${stsPub.toHexUpper()}\"," +
                    "\"salt\":\"${salt.toHexUpper()}\",\"version\":{\"currentVersion\":\"1.0.0\",\"minVersion\":\"1.0.0\"}," +
                    "\"peerAuthId\":\"${carId.toHexUpper()}\",\"peerUserType\":\"0\"}}"
            }
            18 -> { // STS 确认 -> 0x8012
                val authData = JsonFields.hex(payload, "authData", 256)!!
                val sign = dec(stsKey, authData, selfChallenge)!!
                check("回环 STS 手机签名", Ed25519Keys.verify(phonePk!!,
                    Sha256.digest(peerStsPub, phoneId, stsPub, carId), sign))
                val ret = enc(stsKey, byteArrayOf(0), peerChallenge)
                sessionKey = Hkdf.sha256(stsKey, salt, "hichain_return_key".toByteArray(), 16)
                "{\"authForm\":0,\"message\":32786,\"payload\":{\"authReturn\":\"${ret.toHexUpper()}\"}}"
            }
            else -> error("FakeCar 未知消息")
        }
    }
}

private fun loopback() {
    val random = SecureRandom()
    val phoneId = "FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100".toByteArray()
    val carId = "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF".toByteArray()
    val pin = "024680".toByteArray()
    val phoneSeed = ByteArray(32).also { random.nextBytes(it) }
    val carSeed = ByteArray(32).also { random.nextBytes(it) }
    val car = FakeCar(carId, phoneId, pin, carSeed, random)

    // PAKE 配对
    val client = HiChainClient(phoneId, carId, pin, phoneSeed, null,
        "com.example.hicarprobe", "HICAR", random) { println("  $it") }
    var msg: String? = client.startPake()
    var guard = 0
    while (!client.succeeded && guard++ < 8) {
        val carReply = car.onMessage(msg!!) ?: break
        msg = client.onMessage(carReply)
    }
    check("回环 PAKE+交换 成功", client.succeeded)
    check("回环 PAKE 会话密钥一致",
        client.sessionKey != null && client.sessionKey!!.contentEquals(car.sessionKey!!))
    check("回环 车机公钥一致",
        client.peerPublicKey!!.contentEquals(Ed25519Keys.publicKey(carSeed)))

    // STS 免码重连 (新会话, 用保存的车机公钥)
    val client2 = HiChainClient(phoneId, carId, ByteArray(0), phoneSeed,
        client.peerPublicKey, "com.example.hicarprobe", "HICAR", random) { println("  $it") }
    var msg2: String? = client2.startSts()
    guard = 0
    while (!client2.succeeded && guard++ < 8) {
        val carReply = car.onMessage(msg2!!) ?: break
        msg2 = client2.onMessage(carReply)
    }
    check("回环 STS 成功", client2.succeeded)
    check("回环 STS 会话密钥一致",
        client2.sessionKey != null && client2.sessionKey!!.contentEquals(car.sessionKey!!))

    // 错误 PIN 应在服务端确认校验处失败
    val badClient = HiChainClient(phoneId, carId, "999999".toByteArray(), phoneSeed, null,
        "com.example.hicarprobe", "HICAR", random) {}
    suppressChecks = true // 错误PIN场景下服务端 kcf 校验失败是预期行为
    var badMsg: String? = badClient.startPake()
    var badFailed = false
    try {
        var g = 0
        while (!badClient.succeeded && g++ < 8) {
            val carReply = car.onMessage(badMsg!!) ?: break
            badMsg = badClient.onMessage(carReply)
        }
    } catch (e: Exception) {
        badFailed = true
        println("  错误PIN预期失败: ${e.message}")
    }
    suppressChecks = false
    check("回环 错误PIN 被拒", badFailed && !badClient.succeeded)
}

/** HiSight 自检: 2026-12-24晚实车 ANNOUNCE 原文 + 协商消息 + 视频封包回环。 */
private fun hisightChecks() {
    val H = HiSightProtocol
    // 实车首帧: BE32(0x8A=138) || ANNOUNCE...(142B 总长)
    val carAnnounce = "ANNOUNCE * RTSP/1.0\r\nCSeq: 1\r\nContent-Type: text/parameters\r\n" +
        "Content-Length: 55\r\n\r\nencrypt_description: encrypt_list=aes128ctr;version=1\r\n"
    val framed = H.frame(carAnnounce.toByteArray())
    check("HiSight实车ANNOUNCE帧长142/前缀8A", framed.size == 142 && framed[3] == 0x8A.toByte())
    val dec = HiSightProtocol.FrameDecoder()
    dec.append(framed.copyOfRange(0, 50))
    check("HiSight半包不交帧", dec.next() == null)
    dec.append(framed.copyOfRange(50, framed.size))
    val payload = dec.next()
    val msg = H.parseRtsp(payload!!)
    check("HiSight ANNOUNCE解析", msg.method == "ANNOUNCE" && msg.cseq == 1 &&
        msg.body.contains("aes128ctr"))
    check("HiSight手机ANNOUNCE CSeq8", H.parseRtsp(H.phoneAnnounce().toByteArray()).cseq == 8)
    check("HiSight ok含Date/Cseq", H.ok(1).contains("Date: ") && H.ok(1).contains("Cseq: 1"))
    // 能力解析+选择: 领克06 display 1920x720
    val capBody = "his_version: 1.1\r\n" +
        "his_video_formats: codecs 1;fps 60;dpi 160;scr-w 1920;scr-h 720;width 1920;height 720\r\n" +
        "his_uibc_capability: input_category_list=GENERIC;generic_cap_list=left_point_down, left_point_up, left_move;\r\n" +
        "his_device_type: device_type 4;subtype 0;\r\n"
    val cap = H.parseCapability(capBody)
    check("HiSight能力解析1920x720@30封顶", cap.width == 1920 && cap.height == 720 && cap.fps == 30 && cap.uibcAdvertised)
    val sel = H.selectionBody(cap)
    check("HiSight选择正文", sel.contains("width 1920") && sel.contains("left_point_down") &&
        sel.contains("source_device_type 7"))
    check("HiSight Transport", H.transport(5000, 5001).contains("server_port=5000") &&
        H.transport(5000, 5001).contains("remotectl_port=5001"))
    // 视频封包回环: 拆BE32/RTP/PES, 解密ES应还原AU
    val key = ByteArray(16) { it.toByte() }
    val cipher = Stage3Protocol.AesCtr(key)
    val au = ByteArray(5000) { (it * 7 % 251).toByte() }
    val (bytes, nextSeq) = H.packetizeVideo(cipher, SecureRandom(), au, 90000, 64998, 0x11223344)
    val pes = java.io.ByteArrayOutputStream()
    var pos = 0; var seqs = ArrayList<Int>(); var markerSeen = false
    while (pos < bytes.size) {
        val len = ((bytes[pos].toInt() and 0xFF) shl 24) or ((bytes[pos + 1].toInt() and 0xFF) shl 16) or
            ((bytes[pos + 2].toInt() and 0xFF) shl 8) or (bytes[pos + 3].toInt() and 0xFF)
        val rtp = bytes.copyOfRange(pos + 4, pos + 4 + len)
        check("HiSight RTP头", rtp[0] == 0x80.toByte() && (rtp[1].toInt() and 0x7F) == 96)
        seqs.add(((rtp[2].toInt() and 0xFF) shl 8) or (rtp[3].toInt() and 0xFF))
        if (rtp[1].toInt() and 0x80 != 0) markerSeen = true
        pes.write(rtp, 12, rtp.size - 12)
        pos += 4 + len
    }
    val pesBytes = pes.toByteArray()
    check("HiSight序号64999回绕", seqs == listOf(64998, 64999, 0, 1, 2) && nextSeq == 3)
    check("HiSight marker在末包", markerSeen)
    check("HiSight PES头", pesBytes[0].toInt() == 0 && pesBytes[2].toInt() == 1 &&
        pesBytes[6] == 0x84.toByte() && pesBytes[7] == 0x80.toByte())
    val es = cipher.open(pesBytes.copyOfRange(14, pesBytes.size))
    check("HiSight ES解密还原AU", es.contentEquals(au))
}

/** 自动兜底版纯逻辑自检: 重试阶梯/固定画布/防抖/自适应码率/静态保活。 */
private fun fallbackChecks() {
    val A = AutoFallback
    check("兜底 蓝牙失败分类", A.classify("连接控制通道", "RFCOMM均失败") == AutoFallback.FailKind.BLUETOOTH)
    check("兜底 WiFi发起帧分类+等5秒", A.classify("WiFi发起帧超时", "车机不发发起帧") == AutoFallback.FailKind.WIFI_INITIATOR &&
        A.retryDelayMs(AutoFallback.FailKind.WIFI_INITIATOR) == 5_000L)
    check("兜底 ANNOUNCE分类", A.classify("等ANNOUNCE", "95秒未连") == AutoFallback.FailKind.ANNOUNCE)
    check("兜底 会话abort分类", A.classify("HiSight异常", "推流异常") == AutoFallback.FailKind.SESSION_ABORT)
    check("兜底 最多自动重连3次", A.shouldRetry(0, false) && A.shouldRetry(2, false) &&
        !A.shouldRetry(3, false) && !A.shouldRetry(0, true))
    check("兜底 RFCOMM通道轮换", !A.rfcommInsecureFirst(0) && A.rfcommInsecureFirst(1) &&
        !A.rfcommInsecureFirst(2) && A.rfcommRefreshSdpCache(2) && !A.rfcommRefreshSdpCache(1))
    check("兜底 固定画布1750x720", A.canvasSize(1920, 720) == (1750 to 720) &&
        A.canvasSize(1750, 720) == (1750 to 720) && A.canvasSize(1280, 720) == (1280 to 720))
    val portrait = A.fitRect(648, 1440, 1750, 720)
    check("兜底 竖屏合成居中", portrait[3] == 720 && portrait[2] in 320..328 && portrait[0] > 700)
    val landscape = A.fitRect(1440, 648, 1750, 720)
    check("兜底 横屏合成铺满高", landscape[3] == 720 && landscape[2] in 1590..1610)
    check("兜底 采集长边1440", A.captureSize(1080, 2400, 1750, 720).let { it.second == 1440 && it.first in 644..652 })
    val deb = AutoFallback.ResizeDebouncer()
    deb.init(648, 1440)
    check("兜底 resize同尺寸忽略", !deb.shouldAdjust(648, 1440, 10_000))
    check("兜底 resize同向抖动忽略", !deb.shouldAdjust(600, 1300, 10_000))
    check("兜底 横竖翻转允许", deb.shouldAdjust(1440, 648, 10_000))
    check("兜底 翻转防抖1秒", !deb.shouldAdjust(648, 1440, 10_500) && deb.shouldAdjust(648, 1440, 11_001))
    val adapter = AutoFallback.BitrateAdapter()
    check("兜底 码率起步6Mbps", adapter.bitrate == 6_000_000)
    check("兜底 卡顿降码率", adapter.evaluate(15.0, 30, 30.0) && adapter.bitrate == 4_000_000)
    adapter.evaluate(29.0, 30, 3.0); adapter.evaluate(29.0, 30, 3.0)
    check("兜底 健康3窗口升码率", adapter.evaluate(29.0, 30, 3.0) && adapter.bitrate == 6_000_000)
    check("兜底 I帧间隔2秒", A.I_FRAME_INTERVAL_SEC == 2)
    check("后台修复 看门狗正常不触发", A.encoderWatchdog(10, 10_000, 30, 0) == 0 &&
        A.encoderWatchdog(100, 2_000, 30, 0) == 0)
    check("后台修复 看门狗先请求I帧", A.encoderWatchdog(100, 5_000, 30, 0) == 1)
    check("后台修复 看门狗再重建编码器", A.encoderWatchdog(100, 5_000, 30, 1) == 2)
    check("兜底 静态保活判定", !A.isStatic(10_000, 9_000) && A.isStatic(10_000, 7_000) &&
        A.effectiveFps(30, true) == 5 && A.effectiveFps(30, false) == 30)
}
