package com.example.hicarprobe

import java.math.BigInteger
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * HiChain 认证用密码原语。SHA-256/HMAC/HKDF/AES-GCM/模幂走 JDK；
 * X25519 (RFC 7748) 与 Ed25519 (RFC 8032) 用 BigInteger 纯 Kotlin 实现，
 * 避免引入 BouncyCastle 依赖（手动构建流水线无依赖拉取）。
 * 注意：纯实现非常量时间，仅适合探测工具；产品化应换平台/成熟库实现。
 * 算法参数与流程依据 OpenHarmony deviceauth_lite (Apache-2.0) 及 OpenHC 公开实现对照。
 */

object Sha256 {
    fun digest(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        for (p in parts) md.update(p)
        return md.digest()
    }
}

object HmacSha256 {
    const val LENGTH = 32
    fun mac(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(if (key.isEmpty()) ByteArray(1) else key, "HmacSHA256"))
        return mac.doFinal(data)
    }
}

object Hkdf {
    fun sha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..255 * 32)
        val prk = HmacSha256.mac(salt, ikm)
        val out = ByteArray(length)
        var prev = ByteArray(0)
        var off = 0
        var counter = 1
        while (off < length) {
            prev = HmacSha256.mac(prk, prev + info + byteArrayOf(counter.toByte()))
            val n = minOf(prev.size, length - off)
            System.arraycopy(prev, 0, out, off, n)
            off += n
            counter++
        }
        return out
    }
}

object AesGcm {
    const val TAG_LENGTH = 16
    fun encrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_LENGTH * 8, nonce))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(plain)
    }

    fun decrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, cipherAndTag: ByteArray): ByteArray? {
        if (key.size != 16 && key.size != 24 && key.size != 32) return null
        if (nonce.isEmpty() || cipherAndTag.size < TAG_LENGTH) return null
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_LENGTH * 8, nonce))
            if (aad.isNotEmpty()) cipher.updateAAD(aad)
            cipher.doFinal(cipherAndTag)
        } catch (e: Exception) {
            null
        }
    }
}

/** RFC 3526 MODP 3072 位组（第 15 组），SPEKE PAKE 用。结果定长大端。 */
object Modp {
    const val LENGTH_3072 = 384
    private val P: BigInteger = BigInteger(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
            "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
            "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
            "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" +
            "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718" +
            "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33" +
            "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7" +
            "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864" +
            "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2" +
            "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF", 16)

    fun modPow(base: ByteArray, exponent: ByteArray, length: Int = LENGTH_3072): ByteArray {
        require(length == LENGTH_3072)
        val r = BigInteger(1, base).modPow(BigInteger(1, exponent), P)
        val raw = r.toByteArray()
        val start = if (raw.size > 1 && raw[0].toInt() == 0) 1 else 0
        val sig = raw.size - start
        val out = ByteArray(length)
        System.arraycopy(raw, start, out, length - sig, sig)
        return out
    }

    fun isValidPublicValue(value: ByteArray, length: Int = LENGTH_3072): Boolean {
        if (value.size > length) return false
        val v = BigInteger(1, value)
        return v > BigInteger.ONE && v < P.subtract(BigInteger.ONE)
    }
}

private object Curve25519Field {
    val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    fun mod(x: BigInteger): BigInteger = x.mod(P)
    fun inv(x: BigInteger): BigInteger = x.modInverse(P)
    fun decodeLE(b: ByteArray): BigInteger {
        val rev = ByteArray(b.size)
        for (i in b.indices) rev[i] = b[b.size - 1 - i]
        return BigInteger(1, rev)
    }
    fun encodeLE(x: BigInteger, length: Int = 32): ByteArray {
        val raw = mod(x).toByteArray()
        val start = if (raw.size > 1 && raw[0].toInt() == 0) 1 else 0
        val out = ByteArray(length)
        var i = 0
        while (i < length && start + i < raw.size) {
            out[i] = raw[raw.size - 1 - i]
            i++
        }
        return out
    }
}

/** X25519 (RFC 7748)，Montgomery 梯子。私钥 32 字节原始值，内部钳位。 */
object X25519Keys {
    const val KEY_LENGTH = 32
    private val A24 = BigInteger.valueOf(121665)

    fun publicKey(privateKey: ByteArray): ByteArray {
        val base = ByteArray(32); base[0] = 9
        return scalarMult(privateKey, base)
    }

    fun agree(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray? {
        if (privateKey.size != 32 || peerPublicKey.size != 32) return null
        val out = scalarMult(privateKey, peerPublicKey)
        return if (out.all { it.toInt() == 0 }) null else out
    }

    private fun scalarMult(scalar: ByteArray, uBytes: ByteArray): ByteArray {
        require(scalar.size == 32 && uBytes.size == 32)
        val p = Curve25519Field.P
        val k = scalar.copyOf()
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = ((k[31].toInt() and 127) or 64).toByte()
        val uMasked = uBytes.copyOf()
        uMasked[31] = (uMasked[31].toInt() and 127).toByte()
        val x1 = Curve25519Field.decodeLE(uMasked).mod(p)
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0
        for (t in 254 downTo 0) {
            val bit = (k[t / 8].toInt() ushr (t % 8)) and 1
            swap = swap xor bit
            if (swap == 1) {
                var tmp = x2; x2 = x3; x3 = tmp
                tmp = z2; z2 = z3; z3 = tmp
            }
            swap = bit
            val a = Curve25519Field.mod(x2.add(z2))
            val aa = Curve25519Field.mod(a.multiply(a))
            val b = Curve25519Field.mod(x2.subtract(z2))
            val bb = Curve25519Field.mod(b.multiply(b))
            val e = Curve25519Field.mod(aa.subtract(bb))
            val c = Curve25519Field.mod(x3.add(z3))
            val d = Curve25519Field.mod(x3.subtract(z3))
            val da = Curve25519Field.mod(d.multiply(a))
            val cb = Curve25519Field.mod(c.multiply(b))
            x3 = Curve25519Field.mod(da.add(cb).let { it.multiply(it) })
            z3 = Curve25519Field.mod(x1.multiply(da.subtract(cb).let { it.multiply(it) }))
            x2 = Curve25519Field.mod(aa.multiply(bb))
            z2 = Curve25519Field.mod(e.multiply(aa.add(A24.multiply(e))))
        }
        if (swap == 1) {
            var tmp = x2; x2 = x3; x3 = tmp
            tmp = z2; z2 = z3; z3 = tmp
        }
        // 小阶点会使 z2=0（不可逆），此时结果为全零，agree() 据此拒绝
        if (z2.signum() == 0) return ByteArray(32)
        val result = Curve25519Field.mod(x2.multiply(Curve25519Field.inv(z2)))
        return Curve25519Field.encodeLE(result)
    }
}

/** Ed25519 (RFC 8032 纯签名)，私钥用 32 字节种子表示。 */
object Ed25519Keys {
    const val KEY_LENGTH = 32
    const val SIGNATURE_LENGTH = 64
    private val P get() = Curve25519Field.P
    private val L: BigInteger = BigInteger.ONE.shiftLeft(252)
        .add(BigInteger("27742317777372353535851937790883648493"))
    private val D: BigInteger by lazy {
        Curve25519Field.mod(
            BigInteger.valueOf(-121665).multiply(
                Curve25519Field.inv(BigInteger.valueOf(121666))))
    }
    private val I: BigInteger by lazy {
        BigInteger.TWO.modPow(P.subtract(BigInteger.ONE).divide(BigInteger.valueOf(4)), P)
    }

    private class Point(val x: BigInteger, val y: BigInteger)

    private fun add(p1: Point, p2: Point): Point {
        val x1x2 = Curve25519Field.mod(p1.x.multiply(p2.x))
        val y1y2 = Curve25519Field.mod(p1.y.multiply(p2.y))
        val dxxyy = Curve25519Field.mod(D.multiply(x1x2).multiply(y1y2))
        val x = Curve25519Field.mod(
            p1.x.multiply(p2.y).add(p2.x.multiply(p1.y))
                .multiply(Curve25519Field.inv(BigInteger.ONE.add(dxxyy))))
        val y = Curve25519Field.mod(
            y1y2.add(x1x2)
                .multiply(Curve25519Field.inv(BigInteger.ONE.subtract(dxxyy))))
        return Point(x, y)
    }

    private fun scalarmult(point: Point, scalar: BigInteger): Point {
        var result = Point(BigInteger.ZERO, BigInteger.ONE)
        var addend = point
        var s = scalar
        while (s.signum() > 0) {
            if (s.testBit(0)) result = add(result, addend)
            addend = add(addend, addend)
            s = s.shiftRight(1)
        }
        return result
    }

    private fun basePoint(): Point {
        val by = Curve25519Field.mod(
            BigInteger.valueOf(4).multiply(Curve25519Field.inv(BigInteger.valueOf(5))))
        val bx = recoverX(by, false) ?: throw IllegalStateException("Ed25519 基点恢复失败")
        return Point(bx, by)
    }

    private fun recoverX(y: BigInteger, sign: Boolean): BigInteger? {
        val yy = Curve25519Field.mod(y.multiply(y))
        val xx = Curve25519Field.mod(
            yy.subtract(BigInteger.ONE)
                .multiply(Curve25519Field.inv(D.multiply(yy).add(BigInteger.ONE))))
        var x = xx.modPow(P.add(BigInteger.valueOf(3)).divide(BigInteger.valueOf(8)), P)
        if (Curve25519Field.mod(x.multiply(x)).subtract(xx).mod(P).signum() != 0) {
            x = Curve25519Field.mod(x.multiply(I))
        }
        if (Curve25519Field.mod(x.multiply(x)).subtract(xx).mod(P).signum() != 0) return null
        if (x.testBit(0) != sign) x = P.subtract(x)
        return x
    }

    private fun encodePoint(point: Point): ByteArray {
        val out = Curve25519Field.encodeLE(point.y)
        if (point.x.testBit(0)) out[31] = (out[31].toInt() or 0x80).toByte()
        return out
    }

    private fun decodePoint(bytes: ByteArray): Point? {
        if (bytes.size != 32) return null
        val sign = (bytes[31].toInt() and 0x80) != 0
        val masked = bytes.copyOf()
        masked[31] = (masked[31].toInt() and 0x7F).toByte()
        val y = Curve25519Field.decodeLE(masked)
        if (y >= P) return null
        val x = recoverX(y, sign) ?: return null
        return Point(x, y)
    }

    private fun hashToScalar(vararg parts: ByteArray): BigInteger {
        val md = MessageDigest.getInstance("SHA-512")
        for (p in parts) md.update(p)
        return Curve25519Field.decodeLE(md.digest()).mod(L)
    }

    private fun expandSeed(seed: ByteArray): Pair<BigInteger, ByteArray> {
        require(seed.size == KEY_LENGTH)
        val h = MessageDigest.getInstance("SHA-512").digest(seed)
        val aBytes = h.copyOfRange(0, 32)
        aBytes[0] = (aBytes[0].toInt() and 248).toByte()
        aBytes[31] = ((aBytes[31].toInt() and 63) or 64).toByte()
        return Curve25519Field.decodeLE(aBytes) to h.copyOfRange(32, 64)
    }

    fun publicKey(seed: ByteArray): ByteArray {
        val (a, _) = expandSeed(seed)
        return encodePoint(scalarmult(basePoint(), a))
    }

    fun sign(seed: ByteArray, message: ByteArray): ByteArray {
        val (a, prefix) = expandSeed(seed)
        val publicKey = encodePoint(scalarmult(basePoint(), a))
        val r = hashToScalar(prefix, message)
        val rEncoded = encodePoint(scalarmult(basePoint(), r))
        val k = hashToScalar(rEncoded, publicKey, message)
        val s = r.add(k.multiply(a)).mod(L)
        return rEncoded + Curve25519Field.encodeLE(s)
    }

    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != SIGNATURE_LENGTH) return false
        val aPoint = decodePoint(publicKey) ?: return false
        val rEncoded = signature.copyOfRange(0, 32)
        val rPoint = decodePoint(rEncoded) ?: return false
        val s = Curve25519Field.decodeLE(signature.copyOfRange(32, 64))
        if (s >= L) return false
        val k = hashToScalar(rEncoded, publicKey, message)
        val left = scalarmult(basePoint(), s)
        val right = add(rPoint, scalarmult(aPoint, k))
        return left.x == right.x && left.y == right.y
    }
}
