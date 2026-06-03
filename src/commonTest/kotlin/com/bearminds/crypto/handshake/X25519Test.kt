package com.bearminds.crypto.handshake

import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.XDH
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse

/**
 * X25519 key generation tests.
 *
 * Correctness is established via X25519 Diffie-Hellman (a supported operation on
 * all providers), validated against the RFC 7748 §6.1 shared-secret vector, plus
 * a consistency check that a generated key pair's public key matches its private
 * key under DH. (Deriving public-from-private directly is not supported by the
 * JDK provider, so we never rely on it.)
 */
class X25519Test {

    @Test
    fun rfc7748SharedSecretVector() {
        val alicePrivate = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val bobPublic = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        val expectedK = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        assertContentEquals(expectedK, dh(alicePrivate, bobPublic))
    }

    @Test
    fun generatedKeyPairIs32Bytes() {
        val keyPair = X25519.generateKeyPair()
        assertEquals(32, keyPair.publicKey.size)
        assertEquals(32, keyPair.privateKey.size)
    }

    @Test
    fun generatedKeyPairPublicMatchesPrivateUnderDh() {
        // A fixed counterparty (RFC 7748 Bob). If the generated public key truly
        // corresponds to the generated private key, both DH directions agree.
        val bobPrivate = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        val bobPublic = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        val alice = X25519.generateKeyPair()
        assertContentEquals(dh(alice.privateKey, bobPublic), dh(bobPrivate, alice.publicKey))
    }

    @Test
    fun generatedKeyPairsAreRandom() {
        assertFalse(X25519.generateKeyPair().publicKey.contentEquals(X25519.generateKeyPair().publicKey))
    }

    /** X25519 Diffie-Hellman via cryptography-kotlin (used only to assert correctness). */
    private fun dh(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray {
        val xdh = CryptographyProvider.Default.get(XDH)
        val priv = xdh.privateKeyDecoder(XDH.Curve.X25519)
            .decodeFromByteArrayBlocking(XDH.PrivateKey.Format.RAW, privateKey)
        val pub = xdh.publicKeyDecoder(XDH.Curve.X25519)
            .decodeFromByteArrayBlocking(XDH.PublicKey.Format.RAW, peerPublicKey)
        return priv.sharedSecretGenerator().generateSharedSecretBlocking(pub).toByteArray()
    }

    private fun hex(s: String): ByteArray =
        s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
