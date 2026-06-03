package com.bearminds.crypto.handshake

import org.kotlincrypto.hash.blake2.BLAKE2b

/**
 * BLAKE2b hashing, wrapping KotlinCrypto's pure-Kotlin implementation
 * (cryptography-kotlin has no BLAKE2b). The device handshake hashes the
 * transcript with a 32-byte (BLAKE2b-256) digest, which is the default here.
 */
object Blake2b {

    const val DEFAULT_SIZE = 32

    fun hash(data: ByteArray, size: Int = DEFAULT_SIZE): ByteArray {
        require(size in 1..64) { "BLAKE2b digest size must be 1..64 bytes, got $size" }
        return BLAKE2b(size * 8).digest(data)
    }
}
