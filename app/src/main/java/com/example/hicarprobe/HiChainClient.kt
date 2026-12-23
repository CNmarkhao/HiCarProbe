package com.example.hicarprobe

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Arrays

/**
 * HiChain 认证客户端（手机/controller 角色）。
 *
 * 流程镜像 OpenHarmony deviceauth_lite 客户端（Apache-2.0），对照 OpenHC 的
 * 车机角色实现（KotlinAccessoryAuthenticator / KeyAgreement.kt）与测试用手机角色
 * （TestSupport.kt TestPhone）独立编写：
 *
 * 首次配对 (PIN):  0x0001 PAKE请求 -> 0x8001 应答(salt/challenge/epk)
 *                 -> 0x0002 客户端确认(epk/challenge/kcf) -> 0x8002 服务端确认(kcf)
 *                 -> 0x0003 身份交换(AES-GCM 加密 authId/authPk + Ed25519 签名)
 *                 -> 0x8003 交换应答，产出 16 字节会话密钥 (return key)。
 * 免码重连 (STS):  0x0011 认证开始(X25519 epk/challenge) -> 0x8011 应答
 *                 -> 0x0012 认证确认(加密签名) -> 0x8012 应答，产出新会话密钥。
 * 错误通知:        0x8080 {errorCode}，收到即失败，不回包。
 *
 * 本类不做 I/O：start*() 返回首条消息文本，onMessage() 吃车机消息、返回要回发的
 * 消息（null = 无需回发）。成功后 sessionKey / peerPublicKey 可读。
 * 日志经 log 回调输出，但绝不输出 PIN、种子、会话密钥本体（只输出指纹）。
 */
class HiChainClient(
    /** 本机 authId 原文（ASCII，<=64 字节；交换时以其十六进制编码传输）。 */
    private val selfId: ByteArray,
    /** 车机 authId 原文（nearby 握手 TLV4 的 deviceId 文本）。 */
    private val peerId: ByteArray,
    /** 6 位连接码（PAKE 口令）；STS 模式可传空。 */
    private val pin: ByteArray,
    /** 本机长期 Ed25519 种子（32 字节，自生成并持久化）。 */
    private val seed: ByteArray,
    /** 已保存的车机长期公钥（32 字节）；STS 必需，PAKE 首次为 null。 */
    private val knownPeerPublicKey: ByteArray?,
    /** authService 身份字符串（STS 开始消息里发送；车机是否校验未知，做成可调）。 */
    private val packageName: String,
    private val serviceType: String,
    private val random: SecureRandom = SecureRandom(),
    private val log: (String) -> Unit = {},
) {
    var sessionKey: ByteArray? = null
        private set
    var peerPublicKey: ByteArray? = null
        private set
    var succeeded: Boolean = false
        private set
    var failure: String? = null
        private set

    // PAKE 状态
    private var salt = ByteArray(0)
    private var peerChallenge = ByteArray(0)
    private var selfChallenge = ByteArray(0)
    private var pakeSessionKey = ByteArray(0)
    private var hmacKey = ByteArray(0)
    private var serviceKey = ByteArray(0)

    // STS 状态
    private var stsPrivate = ByteArray(0)
    private var stsPublic = ByteArray(0)
    private var peerStsPublic = ByteArray(0)
    private var stsSessionKey = ByteArray(0)

    private val publicKey: ByteArray get() = Ed25519Keys.publicKey(seed)

    private fun draw(n: Int): ByteArray = ByteArray(n).also { random.nextBytes(it) }
    private fun ByteArray.padded16(): ByteArray = copyOf(16)

    fun startPake(): String {
        log("HiChain: 发送 PAKE 请求 0x0001 (operationCode=1 BIND, version 1.0.0, support256mod=true)")
        return "{\"message\":1,\"payload\":{\"version\":{\"currentVersion\":\"1.0.0\"," +
            "\"minVersion\":\"1.0.0\"},\"support256mod\":true,\"operationCode\":1}}"
    }

    fun startSts(): String {
        stsPrivate = draw(32)
        stsPublic = X25519Keys.publicKey(stsPrivate)
        selfChallenge = draw(16)
        log("HiChain: 发送 STS 认证开始 0x0011 (operationCode=2 AUTHENTICATE)")
        log("HiChain: authService 身份字符串 pkgName=$packageName serviceType=$serviceType " +
            "(serviceType 以十六进制 ${serviceType.toByteArray(Charsets.UTF_8).toHexUpper()} 发送; 车机是否校验未知)")
        return "{\"authForm\":0,\"message\":17,\"payload\":{\"challenge\":\"${selfChallenge.toHexUpper()}\"," +
            "\"epk\":\"${stsPublic.toHexUpper()}\",\"operationCode\":2," +
            "\"version\":{\"currentVersion\":\"1.0.0\",\"minVersion\":\"1.0.0\"}," +
            "\"pkgName\":${MiniJson.quote(packageName)}," +
            "\"serviceType\":\"${serviceType.toByteArray(Charsets.UTF_8).toHexUpper()}\"," +
            "\"peerAuthId\":\"${selfId.toHexUpper()}\",\"peerUserType\":\"1\",\"keyLength\":\"16\"}}"
    }

    /** 处理车机一条 HiChain 消息，返回要回发的消息文本；无回发返回 null。 */
    fun onMessage(text: String): String? {
        val root = MiniJson.parseObject(text)
        val code = JsonFields.int(root, "message")
            ?: throw IllegalStateException("HiChain 消息缺 message 字段")
        val payload = JsonFields.obj(root, "payload")
            ?: throw IllegalStateException("HiChain 消息 0x${code.toString(16)} 缺 payload")
        log("HiChain: 收到 0x${code.toString(16).uppercase().padStart(4, '0')}")
        return when (code) {
            0x8001 -> onPakeResponse(payload)
            0x8002 -> onPakeConfirm(payload)
            0x8003 -> onExchangeResponse(payload)
            0x8011 -> onStsStartResponse(payload)
            0x8012 -> onStsAckResponse(payload)
            0x8080 -> {
                val err = JsonFields.int(payload, "errorCode") ?: -1
                failure = "车机回错误通知 0x8080 errorCode=$err (0x${err.toString(16).uppercase()})"
                log("HiChain: $failure")
                null
            }
            else -> throw IllegalStateException(
                "HiChain 收到未知消息码 0x${code.toString(16).uppercase()}")
        }
    }

    private fun requireHex(payload: Map<String, Any?>, name: String, maxBytes: Int): ByteArray =
        JsonFields.hex(payload, name, maxBytes)
            ?: throw IllegalStateException("HiChain 消息字段 $name 缺失或十六进制格式不对 (上限 $maxBytes 字节)")

    private fun onPakeResponse(payload: Map<String, Any?>): String {
        salt = requireHex(payload, "salt", 16)
        peerChallenge = requireHex(payload, "challenge", 16)
        val peerEpk = requireHex(payload, "epk", 384)
        if (!Modp.isValidPublicValue(peerEpk))
            throw IllegalStateException("PAKE 应答 epk 不在合法范围 (1 < epk < p-1)")
        log("HiChain: PAKE 应答 salt=${salt.toHexUpper()} peerChallenge=${peerChallenge.toHexUpper()} epk=${peerEpk.size}B")
        val secret = Hkdf.sha256(pin, salt, SPEKE_BASE_INFO, 32)
        val esk = draw(32)
        val generator = Modp.modPow(secret, byteArrayOf(2))
        Arrays.fill(secret, 0)
        val selfEpk = Modp.modPow(generator, esk)
        val shared = Modp.modPow(peerEpk, esk)
        Arrays.fill(esk, 0)
        val okm = Hkdf.sha256(shared, salt, SPEKE_SESSION_KEY_INFO, 32)
        Arrays.fill(shared, 0)
        pakeSessionKey = okm.copyOfRange(0, 16)
        hmacKey = okm.copyOfRange(16, 32).copyOf(32)
        Arrays.fill(okm, 0)
        selfChallenge = draw(16)
        val kcf = HmacSha256.mac(hmacKey, selfChallenge.padded16() + peerChallenge.padded16())
        log("HiChain: 已算出 PAKE 会话密钥, 发送客户端确认 0x0002 (selfChallenge=${selfChallenge.toHexUpper()})")
        return "{\"message\":2,\"payload\":{\"kcfData\":\"${kcf.toHexUpper()}\", " +
            "\"challenge\":\"${selfChallenge.toHexUpper()}\", \"epk\":\"${selfEpk.toHexUpper()}\"}}"
    }

    private fun onPakeConfirm(payload: Map<String, Any?>): String {
        val kcf = requireHex(payload, "kcfData", 32)
        val expected = HmacSha256.mac(hmacKey, peerChallenge.padded16() + selfChallenge.padded16())
        if (!MessageDigest.isEqual(expected, kcf)) {
            failure = "PAKE 服务端确认值校验失败 (连接码可能不对, 或车机 PAKE 实现与预期不一致)"
            throw IllegalStateException(failure)
        }
        log("HiChain: PAKE 双向确认通过 (连接码正确), 发送身份交换 0x0003")
        serviceKey = Hkdf.sha256(pakeSessionKey, salt, RETURN_KEY_INFO, 16)
        val authInfo = "{\"authId\":\"${selfId.toHexUpper()}\", \"authPk\":\"${publicKey.toHexUpper()}\"}"
            .toByteArray(Charsets.US_ASCII)
        val sign = Ed25519Keys.sign(seed,
            Sha256.digest(selfChallenge.padded16(), peerChallenge.padded16(), authInfo))
        val cipher = encryptPayload(pakeSessionKey, authInfo + sign, EXCHANGE_REQUEST_AAD)
        return "{\"message\":3,\"payload\":{\"exAuthInfo\":\"${cipher.toHexUpper()}\"}}"
    }

    private fun onExchangeResponse(payload: Map<String, Any?>): String? {
        val cipher = requireHex(payload, "exAuthInfo", 350)
        val plain = decryptPayload(pakeSessionKey, cipher, EXCHANGE_RESPONSE_AAD, 300)
            ?: throw IllegalStateException("身份交换应答 AES-GCM 解密失败")
        if (plain.size <= 64) throw IllegalStateException("身份交换应答明文太短 (${plain.size}B)")
        val info = plain.copyOfRange(0, plain.size - 64)
        val sign = plain.copyOfRange(plain.size - 64, plain.size)
        val obj = MiniJson.parseObject(String(info, Charsets.US_ASCII))
        val peerAuthId = JsonFields.hex(obj, "authId", 64)
            ?: throw IllegalStateException("交换应答缺 authId")
        val peerPk = JsonFields.hex(obj, "authPk", 64)
            ?: throw IllegalStateException("交换应答缺 authPk")
        if (peerPk.size != 32)
            throw IllegalStateException("车机长期公钥长度 ${peerPk.size}B, 期望 32B")
        if (!Ed25519Keys.verify(peerPk,
                Sha256.digest(peerChallenge.padded16(), selfChallenge.padded16(), info), sign))
            throw IllegalStateException("车机身份交换签名校验失败")
        if (!peerAuthId.contentEquals(peerId))
            log("HiChain: ⚠️ 交换得到的车机 authId 与 TLV4 deviceId 不一致: " +
                "交换=${String(peerAuthId, Charsets.US_ASCII)} TLV4=${String(peerId, Charsets.US_ASCII)} (以交换值为准保存)")
        peerPublicKey = peerPk
        sessionKey = serviceKey
        succeeded = true
        log("HiChain: 身份交换完成, 车机长期公钥指纹=${fingerprint(peerPk)}")
        return null
    }

    private fun onStsStartResponse(payload: Map<String, Any?>): String {
        salt = requireHex(payload, "salt", 16)
        peerStsPublic = requireHex(payload, "epk", 32)
        peerChallenge = requireHex(payload, "challenge", 16)
        val authData = requireHex(payload, "authData", 256)
        val peerPk = knownPeerPublicKey
            ?: throw IllegalStateException("STS 需要已保存的车机长期公钥, 本机没有 (先跑一次 PIN 配对)")
        val shared = X25519Keys.agree(stsPrivate, peerStsPublic)
            ?: throw IllegalStateException("STS X25519 协商失败 (对端 epk 可能是小阶点)")
        stsSessionKey = Hkdf.sha256(shared, salt, STS_AUTH_INFO, 16)
        Arrays.fill(shared, 0)
        log("HiChain: STS 应答 salt=${salt.size}B epk=${peerStsPublic.size}B " +
            "peerChallenge=${peerChallenge.size}B authData=${authData.size}B (AAD 按16字节补零)")
        val peerSign = decryptPayload(stsSessionKey, authData, selfChallenge.padded16(), 256)
            ?: throw IllegalStateException("STS 车机签名 AES-GCM 解密失败")
        val message = peerStsPublic + peerId + stsPublic + selfId
        if (!Ed25519Keys.verify(peerPk, Sha256.digest(message), peerSign))
            throw IllegalStateException("STS 车机签名校验失败 (保存的公钥或 authId 与车机不一致)")
        log("HiChain: STS 车机签名校验通过, 发送认证确认 0x0012")
        val sign = Ed25519Keys.sign(seed,
            Sha256.digest(stsPublic, selfId, peerStsPublic, peerId))
        // AAD 必须是车机 challenge 的 16 字节补零形式: 车机内部 challenge 是定长16字节缓冲区,
        // 若线上 hex 短于16字节, 用短 AAD 加密车机将解密失败 (errorCode=26 DECRYPT_FAILED, 真车实测)
        val cipher = encryptPayload(stsSessionKey, sign, peerChallenge.padded16())
        return "{\"authForm\":0,\"message\":18,\"payload\":{\"authData\":\"${cipher.toHexUpper()}\"}}"
    }

    private fun onStsAckResponse(payload: Map<String, Any?>): String? {
        val authReturn = requireHex(payload, "authReturn", 256)
        val ret = decryptPayload(stsSessionKey, authReturn, selfChallenge.padded16(), 256)
            ?: throw IllegalStateException("STS 应答 authReturn 解密失败")
        if (!ret.contentEquals(byteArrayOf(0)))
            log("HiChain: ⚠️ STS authReturn 不是单字节 0: ${ret.toHexUpper()} (仍按成功处理)")
        sessionKey = Hkdf.sha256(stsSessionKey, salt, RETURN_KEY_INFO, 16)
        peerPublicKey = knownPeerPublicKey
        succeeded = true
        log("HiChain: STS 免码认证完成")
        return null
    }

    private fun encryptPayload(key: ByteArray, plain: ByteArray, aad: ByteArray): ByteArray {
        val nonce = draw(12)
        return nonce + AesGcm.encrypt(key, nonce, aad, plain)
    }

    private fun decryptPayload(key: ByteArray, cipher: ByteArray, aad: ByteArray, maxPlain: Int): ByteArray? {
        if (cipher.size < 12 || cipher.size - 12 <= AesGcm.TAG_LENGTH) return null
        val plain = AesGcm.decrypt(key, cipher.copyOfRange(0, 12), aad,
            cipher.copyOfRange(12, cipher.size)) ?: return null
        return if (plain.size > maxPlain) null else plain
    }

    fun wipe() {
        Arrays.fill(pakeSessionKey, 0)
        Arrays.fill(hmacKey, 0)
        Arrays.fill(stsPrivate, 0)
        Arrays.fill(stsSessionKey, 0)
        sessionKey?.let { Arrays.fill(it, 0) }
    }

    companion object {
        private val SPEKE_BASE_INFO = "hichain_speke_base_info".toByteArray(Charsets.US_ASCII)
        private val SPEKE_SESSION_KEY_INFO = "hichain_speke_sessionkey_info".toByteArray(Charsets.US_ASCII)
        private val RETURN_KEY_INFO = "hichain_return_key".toByteArray(Charsets.US_ASCII)
        private val STS_AUTH_INFO = "hichain_auth_info".toByteArray(Charsets.US_ASCII)
        private val EXCHANGE_REQUEST_AAD = "hichain_exchange_request".toByteArray(Charsets.US_ASCII)
        private val EXCHANGE_RESPONSE_AAD = "hichain_exchange_response".toByteArray(Charsets.US_ASCII)

        /** 密钥指纹: SHA-256 前 8 字节十六进制, 可安全打日志/显示。 */
        fun fingerprint(key: ByteArray): String =
            Sha256.digest(key).copyOfRange(0, 8).toHexUpper()
    }
}

/**
 * 认证子通道分帧: 裸 JSON 对象流, 无长度头。按字节跟踪括号深度与字符串状态,
 * 深度回 0 即一条完整消息; 单条上限 10240 字节 (与 OpenHC AuthJsonFramer 一致)。
 */
class AuthJsonFramer(private val maxMessageBytes: Int = 10240) {
    // 按字节跟踪: UTF-8 多字节字符的后续字节不会与 ASCII 结构字符冲突, 跨包切分安全。
    private val current = java.io.ByteArrayOutputStream()
    private var started = false
    private var depth = 0
    private var inString = false
    private var escaped = false
    val hasPendingData: Boolean get() = started

    fun feed(bytes: ByteArray): List<String> {
        val out = ArrayList<String>()
        for (raw in bytes) {
            val b = raw.toInt() and 0xFF
            if (!started) {
                when (b) {
                    0x20, 0x09, 0x0A, 0x0D -> continue
                    0x7B -> { started = true; depth = 0; inString = false; escaped = false }
                    else -> throw IllegalStateException(
                        "认证消息不是以 { 开头的 JSON 对象: 0x${b.toString(16)}")
                }
            }
            current.write(b)
            if (current.size() > maxMessageBytes)
                throw IllegalStateException("认证消息超过 $maxMessageBytes 字节")
            if (inString) {
                when {
                    escaped -> escaped = false
                    b == 0x5C -> escaped = true
                    b == 0x22 -> inString = false
                }
                continue
            }
            when (b) {
                0x22 -> inString = true
                0x7B, 0x5B -> depth++
                0x7D, 0x5D -> {
                    depth--
                    if (depth == 0) {
                        out.add(String(current.toByteArray(), Charsets.UTF_8))
                        current.reset()
                        started = false
                    }
                }
            }
        }
        return out
    }
}
