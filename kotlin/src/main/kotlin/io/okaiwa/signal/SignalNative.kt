// SPDX-License-Identifier: AGPL-3.0-only
//
// SignalNative.kt — JNI native declarations for the okaiwa-signal-core Rust library.
//
// These declarations map to the `extern "C"` functions defined in
// `rust/src/ffi.rs`, exposed to the JVM via JNI. The Rust library is
// compiled as a shared library (libokaiwa_signal_core.so / .dylib)
// and loaded at runtime.
//
// Memory ownership:
// - Functions returning `Long` return opaque native handles.
// - Handles must be freed via the corresponding `*Free` function.
// - Failure to free handles leaks memory and prevents zeroization.

package io.okaiwa.signal

/**
 * JNI bridge to the okaiwa-signal-core Rust library.
 *
 * These `external` declarations map to JNI native functions. The Rust library
 * must expose JNI-compatible function names (e.g.
 * `Java_io_okaiwa_signal_SignalNative_lastError`) that internally delegate
 * to the C-ABI functions defined in `rust/src/ffi.rs`. This JNI-to-FFI
 * bridge layer handles opaque pointer <-> Long conversion and
 * ByteArray <-> FfiBuffer marshalling.
 *
 * All methods are synchronized on the native handle to prevent
 * concurrent access to non-thread-safe Rust state.
 */
internal object SignalNative {

    init {
        // Load the compiled Rust shared library.
        // On Android this resolves to libokaiwa_signal_core.so in the APK's
        // native library directory.
        System.loadLibrary("okaiwa_signal_core")
    }

    // -----------------------------------------------------------------------
    // Error reporting
    // -----------------------------------------------------------------------

    /**
     * Retrieve the last error message from the Rust layer.
     *
     * Returns an empty string if no error occurred. The value is
     * thread-local and valid until the next JNI call.
     */
    @JvmStatic
    external fun lastError(): String

    // -----------------------------------------------------------------------
    // Identity key pair
    // -----------------------------------------------------------------------

    /**
     * Generate a new Curve25519 identity key pair.
     *
     * Uses the OS CSPRNG. Private key is clamped per RFC 7748.
     *
     * @return Opaque native handle, or 0 on failure.
     */
    @JvmStatic
    external fun identityGenerate(): Long

    /**
     * Serialize an identity key pair to bytes.
     *
     * @param handle Native identity key pair handle.
     * @return 64 bytes: public_key (32) || private_key (32).
     *         **Contains secret material.**
     */
    @JvmStatic
    external fun identitySerialize(handle: Long): ByteArray

    /**
     * Deserialize an identity key pair from 64 bytes.
     *
     * @param data public_key (32 bytes) || private_key (32 bytes).
     * @return Opaque native handle, or 0 on failure.
     */
    @JvmStatic
    external fun identityDeserialize(data: ByteArray): Long

    /**
     * Get the 32-byte public key from an identity key pair.
     *
     * @param handle Native identity key pair handle.
     * @return 32-byte public key.
     */
    @JvmStatic
    external fun identityPublicKey(handle: Long): ByteArray

    /**
     * Free an identity key pair handle.
     *
     * Private key material is zeroized on drop in Rust.
     * Safe to call with handle = 0 (no-op).
     */
    @JvmStatic
    external fun identityFree(handle: Long)

    // -----------------------------------------------------------------------
    // Session management
    // -----------------------------------------------------------------------

    /**
     * Create a new outgoing session using X3DH key agreement.
     *
     * @param identityHandle Local identity key pair handle.
     * @param bundleData Serialized remote pre-key bundle.
     * @return Opaque session handle, or 0 on failure.
     */
    @JvmStatic
    external fun createSession(identityHandle: Long, bundleData: ByteArray): Long

    /**
     * Encrypt a plaintext message within an established session.
     *
     * Advances the Double Ratchet sending chain. Each message key is
     * unique and zeroized after use.
     *
     * @param sessionHandle Native session handle.
     * @param plaintext The message bytes to encrypt.
     * @return The ciphertext bytes (empty on failure).
     */
    @JvmStatic
    external fun encrypt(sessionHandle: Long, plaintext: ByteArray): ByteArray

    /**
     * Decrypt a ciphertext message within an established session.
     *
     * Advances the Double Ratchet receiving chain.
     *
     * @param sessionHandle Native session handle.
     * @param ciphertext The encrypted message bytes.
     * @return The plaintext bytes (empty on failure).
     */
    @JvmStatic
    external fun decrypt(sessionHandle: Long, ciphertext: ByteArray): ByteArray

    /**
     * Free a session handle. All ratchet state is zeroized.
     *
     * @param handle Native session handle.
     */
    @JvmStatic
    external fun sessionFree(handle: Long)

    // -----------------------------------------------------------------------
    // Sealed Sender
    // -----------------------------------------------------------------------

    /**
     * Encrypt a message using Sealed Sender.
     *
     * @param sessionHandle The established session handle.
     * @param plaintext Message bytes.
     * @param senderCert Serialized sender certificate.
     * @return Sealed ciphertext bytes (empty on failure).
     */
    @JvmStatic
    external fun sealEncrypt(
        sessionHandle: Long,
        plaintext: ByteArray,
        senderCert: ByteArray
    ): ByteArray

    /**
     * Decrypt a Sealed Sender message.
     *
     * @param identityHandle Local identity key pair handle.
     * @param ciphertext Sealed ciphertext bytes.
     * @return Decrypted plaintext bytes (empty on failure).
     */
    @JvmStatic
    external fun sealDecrypt(identityHandle: Long, ciphertext: ByteArray): ByteArray
}
