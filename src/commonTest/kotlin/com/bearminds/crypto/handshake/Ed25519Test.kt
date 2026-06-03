package com.bearminds.crypto.handshake

import kotlin.test.Test
import kotlin.test.assertContentEquals

/**
 * Ed25519 signing, validated against RFC 8032 §7.1 test vectors,
 * so signatures interoperate with the device's Monocypher / libsodium.
 */
class Ed25519Test {

    @Test
    fun signsRfc8032Test1_emptyMessage() {
        val seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        val expected = hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e0652249015" +
            "55fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        assertContentEquals(expected, Ed25519.sign(seed, ByteArray(0)))
    }

    @Test
    fun signsRfc8032Test2_oneByteMessage() {
        val seed = hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        val message = hex("72")
        val expected = hex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69d" +
            "a085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )
        assertContentEquals(expected, Ed25519.sign(seed, message))
    }

    private fun hex(s: String): ByteArray =
        s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
