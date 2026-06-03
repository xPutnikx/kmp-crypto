package com.bearminds.crypto.handshake

import kotlin.test.Test
import kotlin.test.assertContentEquals

/**
 * BLAKE2b hashing, validated against reference vectors produced by Python's
 * hashlib.blake2b (the reference BLAKE2 implementation). The handshake transcript
 * uses the 32-byte (BLAKE2b-256) digest, which is the primary case here.
 */
class Blake2bTest {

    @Test
    fun blake2b256_abc() {
        assertContentEquals(
            hex("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"),
            Blake2b.hash("abc".encodeToByteArray(), 32)
        )
    }

    @Test
    fun blake2b256_empty() {
        assertContentEquals(
            hex("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"),
            Blake2b.hash(ByteArray(0), 32)
        )
    }

    @Test
    fun blake2b512_abc() {
        assertContentEquals(
            hex("ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1" +
                "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"),
            Blake2b.hash("abc".encodeToByteArray(), 64)
        )
    }

    @Test
    fun defaultsTo32ByteDigest() {
        val data = "abc".encodeToByteArray()
        assertContentEquals(Blake2b.hash(data, 32), Blake2b.hash(data))
    }

    private fun hex(s: String): ByteArray =
        s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
