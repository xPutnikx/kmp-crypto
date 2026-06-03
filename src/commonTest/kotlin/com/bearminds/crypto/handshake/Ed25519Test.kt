package com.bearminds.crypto.handshake

import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.EdDSA
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * Ed25519 signing. The signature is checked by *verifying* it against the
 * matching RFC 8032 public key, not by comparing exact bytes: Apple CryptoKit
 * (the iOS provider) produces valid but randomized signatures, so a byte-exact
 * RFC comparison only holds on deterministic providers. The device likewise
 * verifies the signature rather than comparing it, so this matches real usage.
 */
class Ed25519Test {

    @Test
    fun signatureVerifies_rfc8032Test1_emptyMessage() {
        val seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        val publicKey = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val signature = Ed25519.sign(seed, ByteArray(0))
        assertTrue(verifies(publicKey, ByteArray(0), signature))
    }

    @Test
    fun signatureVerifies_rfc8032Test2_oneByteMessage() {
        val seed = hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        val publicKey = hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        val message = hex("72")
        val signature = Ed25519.sign(seed, message)
        assertTrue(verifies(publicKey, message, signature))
    }

    private fun verifies(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean =
        CryptographyProvider.Default.get(EdDSA)
            .publicKeyDecoder(EdDSA.Curve.Ed25519)
            .decodeFromByteArrayBlocking(EdDSA.PublicKey.Format.RAW, publicKey)
            .signatureVerifier()
            .tryVerifySignatureBlocking(message, signature)

    private fun hex(s: String): ByteArray =
        s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
