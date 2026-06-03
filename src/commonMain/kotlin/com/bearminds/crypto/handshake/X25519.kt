package com.bearminds.crypto.handshake

import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.XDH

/**
 * X25519 ephemeral key generation, wrapping cryptography-kotlin's XDH.
 *
 * The handshake sends the ephemeral public key in HS_START and includes it in
 * the signed transcript. The private key is currently unused (payload encryption
 * is not yet implemented on the device) but is returned for forward-compatibility.
 */
object X25519 {

    const val KEY_SIZE = 32

    class KeyPair(val publicKey: ByteArray, val privateKey: ByteArray)

    private val provider = CryptographyProvider.Default

    fun generateKeyPair(): KeyPair {
        val pair = provider.get(XDH).keyPairGenerator(XDH.Curve.X25519).generateKeyBlocking()
        val publicKey = pair.publicKey.encodeToByteArrayBlocking(XDH.PublicKey.Format.RAW)
        val privateKey = pair.privateKey.encodeToByteArrayBlocking(XDH.PrivateKey.Format.RAW)
        check(publicKey.size == KEY_SIZE && privateKey.size == KEY_SIZE) {
            "Expected $KEY_SIZE-byte X25519 keys, got pub=${publicKey.size} priv=${privateKey.size}"
        }
        return KeyPair(publicKey, privateKey)
    }
}
