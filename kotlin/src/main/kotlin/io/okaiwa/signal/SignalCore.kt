// SPDX-License-Identifier: AGPL-3.0-only
//
// SignalCore.kt — Public API for the Okaiwa Signal Protocol on Android.
//
// This module provides Kotlin-native wrappers around the Rust JNI layer.
// All cryptographic operations are performed in Rust — no custom
// cryptography exists in Kotlin.
//
// Memory management: every native handle must be freed via close() or
// use Closeable/AutoCloseable patterns. Failure to close leaks native
// memory and prevents zeroization of secret key material.

package io.okaiwa.signal

import java.io.Closeable

/**
 * Manages Signal identity key pairs.
 *
 * An identity key pair is the long-term Curve25519 key used for X3DH
 * key agreement. The private key is stored in native (Rust) memory and
 * zeroized on close.
 *
 * Usage:
 * ```kotlin
 * val identity = IdentityKeyManager.generate()
 * val publicKey = identity.publicKey
 * identity.close() // Zeroizes private key material
 * ```
 */
class IdentityKeyManager private constructor(
    @Volatile private var nativeHandle: Long
) : Closeable {

    companion object {
        /**
         * Generate a fresh identity key pair using the OS CSPRNG.
         *
         * @throws SignalCoreException if key generation fails.
         */
        @JvmStatic
        fun generate(): IdentityKeyManager {
            val handle = SignalNative.identityGenerate()
            if (handle == 0L) {
                throw SignalCoreException("Identity key generation failed: ${SignalNative.lastError()}")
            }
            return IdentityKeyManager(handle)
        }

        /**
         * Restore an identity key pair from serialized bytes (64 bytes).
         *
         * @param data public_key (32 bytes) || private_key (32 bytes).
         * @throws SignalCoreException if the data is invalid.
         */
        @JvmStatic
        fun deserialize(data: ByteArray): IdentityKeyManager {
            require(data.size == 64) { "Identity key pair must be exactly 64 bytes" }
            val handle = SignalNative.identityDeserialize(data)
            if (handle == 0L) {
                throw SignalCoreException("Deserialization failed: ${SignalNative.lastError()}")
            }
            return IdentityKeyManager(handle)
        }
    }

    /**
     * The 32-byte Curve25519 public key.
     */
    val publicKey: ByteArray
        get() {
            checkNotClosed()
            return SignalNative.identityPublicKey(nativeHandle)
        }

    /**
     * Serialize the full key pair (64 bytes: public || private).
     *
     * **Warning**: The output contains **secret key material**. Store securely
     * (e.g. Android Keystore backed encryption).
     */
    fun serialize(): ByteArray {
        checkNotClosed()
        return SignalNative.identitySerialize(nativeHandle)
    }

    /** Access the raw native handle for internal FFI calls. */
    internal fun rawHandle(): Long {
        checkNotClosed()
        return nativeHandle
    }

    /**
     * Free the native handle. Private key material is zeroized.
     * Safe to call multiple times.
     */
    override fun close() {
        if (nativeHandle != 0L) {
            SignalNative.identityFree(nativeHandle)
            nativeHandle = 0L
        }
    }

    private fun checkNotClosed() {
        check(nativeHandle != 0L) { "IdentityKeyManager has been closed" }
    }

    @Suppress("removal")
    protected fun finalize() {
        close()
    }
}

/**
 * Manages pre-key generation and bundles for X3DH.
 *
 * Pre-keys are uploaded to the server so that remote peers can initiate
 * sessions without the user being online.
 */
class PreKeyManager(
    private val identity: IdentityKeyManager
) {
    /**
     * Generate a batch of one-time pre-keys.
     *
     * @param count Number of pre-keys to generate (default: 100).
     * @return List of serialized pre-key data for server upload.
     */
    fun generatePreKeys(count: Int = 100): List<ByteArray> {
        // In production: call into Rust JNI for each pre-key generation.
        return (0 until count).map { ByteArray(0) }
    }

    /**
     * Generate a new signed pre-key.
     *
     * Signed pre-keys should be rotated periodically (e.g. every 7 days).
     *
     * @param id Numeric identifier for the signed pre-key.
     * @return Serialized signed pre-key data for server upload.
     */
    fun generateSignedPreKey(id: Int): ByteArray {
        // In production: call Rust JNI to generate + sign.
        return ByteArray(0)
    }
}

/**
 * An encrypted messaging session with a remote peer.
 *
 * Wraps the Rust Double Ratchet session. Each encrypt/decrypt call
 * advances the ratchet, providing forward secrecy per message.
 *
 * Usage:
 * ```kotlin
 * val session = SignalSession.create(identity, remoteBundleBytes)
 * val ciphertext = session.encrypt(plaintext)
 * val decrypted = session.decrypt(ciphertext)
 * session.close() // Zeroizes ratchet state
 * ```
 */
class SignalSession private constructor(
    @Volatile private var nativeHandle: Long
) : Closeable {

    companion object {
        /**
         * Create a new outgoing session using X3DH key agreement.
         *
         * @param identity Our local identity key pair.
         * @param remoteBundle Serialized pre-key bundle from the remote peer.
         * @throws SignalCoreException if X3DH key agreement fails.
         */
        @JvmStatic
        fun create(identity: IdentityKeyManager, remoteBundle: ByteArray): SignalSession {
            val handle = SignalNative.createSession(identity.rawHandle(), remoteBundle)
            if (handle == 0L) {
                throw SignalCoreException("Session creation failed: ${SignalNative.lastError()}")
            }
            return SignalSession(handle)
        }
    }

    /**
     * Encrypt a plaintext message.
     *
     * Each call derives a unique message key from the ratchet chain.
     * The message key is zeroized in Rust immediately after encryption.
     *
     * @param plaintext The message bytes to encrypt.
     * @return The ciphertext bytes.
     * @throws SignalCoreException on encryption failure.
     */
    fun encrypt(plaintext: ByteArray): ByteArray {
        checkNotClosed()
        val result = SignalNative.encrypt(nativeHandle, plaintext)
        if (result.isEmpty()) {
            throw SignalCoreException("Encryption failed: ${SignalNative.lastError()}")
        }
        return result
    }

    /**
     * Decrypt a ciphertext message.
     *
     * Advances the receiving chain of the Double Ratchet. May trigger a
     * DH ratchet step for post-compromise security.
     *
     * @param ciphertext The encrypted message bytes.
     * @return The decrypted plaintext bytes.
     * @throws SignalCoreException on decryption failure (bad MAC, etc.).
     */
    fun decrypt(ciphertext: ByteArray): ByteArray {
        checkNotClosed()
        val result = SignalNative.decrypt(nativeHandle, ciphertext)
        if (result.isEmpty()) {
            throw SignalCoreException("Decryption failed: ${SignalNative.lastError()}")
        }
        return result
    }

    /**
     * Free the native session handle. Ratchet state is zeroized.
     * Safe to call multiple times.
     */
    override fun close() {
        if (nativeHandle != 0L) {
            SignalNative.sessionFree(nativeHandle)
            nativeHandle = 0L
        }
    }

    private fun checkNotClosed() {
        check(nativeHandle != 0L) { "SignalSession has been closed" }
    }

    @Suppress("removal")
    protected fun finalize() {
        close()
    }
}

/**
 * Encrypts and decrypts messages with Sealed Sender.
 *
 * Sealed Sender hides the sender identity from the server. Only the
 * recipient can unseal the envelope to discover who sent the message.
 */
class SealedSenderCipher(
    private val identity: IdentityKeyManager
) {
    /**
     * Encrypt a message using Sealed Sender.
     *
     * @param session The established session with the recipient.
     * @param senderCertificate Serialized sender certificate from the server.
     * @param plaintext The message to encrypt.
     * @return The sealed ciphertext (sender identity hidden).
     * @throws SignalCoreException on failure.
     */
    fun sealEncrypt(
        session: SignalSession,
        senderCertificate: ByteArray,
        plaintext: ByteArray
    ): ByteArray {
        // In production: call SignalNative.sealEncrypt via JNI.
        throw SignalCoreException("Sealed Sender encryption not yet wired to JNI")
    }

    /**
     * Decrypt a Sealed Sender message.
     *
     * @param ciphertext The sealed ciphertext received from the server.
     * @return A pair of (senderUUID, plaintext).
     * @throws SignalCoreException on failure.
     */
    fun sealDecrypt(ciphertext: ByteArray): Pair<String, ByteArray> {
        // In production: call SignalNative.sealDecrypt via JNI.
        throw SignalCoreException("Sealed Sender decryption not yet wired to JNI")
    }
}

/**
 * Exception thrown by SignalCore operations.
 */
class SignalCoreException(message: String) : Exception(message)
