package com.bearminds.crypto.handshake

import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.EdDSA

/**
 * Ed25519 detached signing, wrapping cryptography-kotlin's EdDSA.
 *
 * The RAW private key is the 32-byte seed; the output is the standard
 * 64-byte RFC 8032 signature, so it interoperates with the device's
 * Monocypher / libsodium verification.
 */
object Ed25519 {

    const val SEED_SIZE = 32
    const val SIGNATURE_SIZE = 64

    private val provider = CryptographyProvider.Default

    fun sign(seed: ByteArray, message: ByteArray): ByteArray {
        require(seed.size == SEED_SIZE) { "Ed25519 seed must be $SEED_SIZE bytes, got ${seed.size}" }
        val privateKey = provider.get(EdDSA)
            .privateKeyDecoder(EdDSA.Curve.Ed25519)
            .decodeFromByteArrayBlocking(EdDSA.PrivateKey.Format.RAW, seed)
        return privateKey.signatureGenerator().generateSignatureBlocking(message).also {
            check(it.size == SIGNATURE_SIZE) {
                "Expected $SIGNATURE_SIZE-byte Ed25519 signature, got ${it.size}"
            }
        }
    }
}
