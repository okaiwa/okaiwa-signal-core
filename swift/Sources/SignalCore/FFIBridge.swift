// SPDX-License-Identifier: AGPL-3.0-only
//
// FFIBridge.swift — C function declarations for the okaiwa-signal-core Rust library.
//
// These declarations match the `extern "C"` surface defined in
// `rust/src/ffi.rs`. Memory ownership follows the Rust convention:
// functions returning pointers transfer ownership to the caller, who must
// free them with the corresponding `*_free` function.
//
// All secret key material lives in Rust memory and is zeroized on free.

import Foundation

// MARK: - FfiBuffer

/// Mirrors the Rust `FfiBuffer` repr(C) struct.
///
/// The caller owns the buffer and **must** free it via
/// `okaiwa_signal_buffer_free` to avoid memory leaks and to ensure
/// any secret material in the buffer is properly zeroized.
public struct FfiBuffer {
    public var data: UnsafeMutablePointer<UInt8>?
    public var len: Int
}

// MARK: - Error Reporting

/// Retrieve the last error message from the Rust layer.
///
/// Returns `NULL` if no error occurred since the last call. The pointer is
/// valid only until the next FFI call on the same thread.
@_silgen_name("okaiwa_signal_last_error")
func okaiwa_signal_last_error() -> UnsafePointer<CChar>?

// MARK: - Identity Key Pair

/// Generate a new Curve25519 identity key pair.
///
/// Uses the OS CSPRNG for key generation. The private key is clamped
/// per RFC 7748 for X25519 compatibility.
///
/// Returns an opaque handle or `NULL` on failure.
/// Caller must free with `okaiwa_signal_identity_free`.
@_silgen_name("okaiwa_signal_identity_generate")
func okaiwa_signal_identity_generate() -> OpaquePointer?

/// Serialize an identity key pair to bytes (64 bytes: public || private).
///
/// The returned `FfiBuffer` must be freed with `okaiwa_signal_buffer_free`.
/// **Warning**: the output contains secret key material.
@_silgen_name("okaiwa_signal_identity_serialize")
func okaiwa_signal_identity_serialize(_ handle: OpaquePointer) -> FfiBuffer

/// Deserialize an identity key pair from 64 bytes.
///
/// Returns an opaque handle or `NULL` on failure.
/// Caller must free with `okaiwa_signal_identity_free`.
@_silgen_name("okaiwa_signal_identity_deserialize")
func okaiwa_signal_identity_deserialize(_ data: UnsafePointer<UInt8>, _ len: Int) -> OpaquePointer?

/// Get the 32-byte public key from an identity key pair handle.
///
/// The returned `FfiBuffer` must be freed with `okaiwa_signal_buffer_free`.
@_silgen_name("okaiwa_signal_identity_public_key")
func okaiwa_signal_identity_public_key(_ handle: OpaquePointer) -> FfiBuffer

/// Free an identity key pair handle.
///
/// The private key material is zeroized on drop inside Rust.
/// Safe to call with `NULL` (no-op).
@_silgen_name("okaiwa_signal_identity_free")
func okaiwa_signal_identity_free(_ handle: OpaquePointer)

// MARK: - Session Management

/// Create a new outgoing session using X3DH key agreement.
///
/// - Parameters:
///   - identityHandle: Local identity key pair handle.
///   - bundleData: Serialized remote pre-key bundle.
///   - bundleLen: Length of bundleData.
/// - Returns: Opaque session handle, or `NULL` on failure.
@_silgen_name("okaiwa_signal_create_session")
func okaiwa_signal_create_session(
    _ identityHandle: OpaquePointer,
    _ bundleData: UnsafePointer<UInt8>,
    _ bundleLen: Int
) -> OpaquePointer?

/// Encrypt a plaintext message within an established session.
///
/// Each call advances the Double Ratchet sending chain. The per-message
/// key is derived uniquely and zeroized after encryption.
///
/// - Returns: An `FfiBuffer` containing the ciphertext. Free with
///   `okaiwa_signal_buffer_free`.
@_silgen_name("okaiwa_signal_encrypt")
func okaiwa_signal_encrypt(
    _ sessionHandle: OpaquePointer,
    _ plaintext: UnsafePointer<UInt8>,
    _ plaintextLen: Int
) -> FfiBuffer

/// Decrypt a ciphertext message within an established session.
///
/// Advances the Double Ratchet receiving chain. May trigger a DH ratchet
/// step for post-compromise security.
///
/// - Returns: An `FfiBuffer` containing the plaintext. Free with
///   `okaiwa_signal_buffer_free`.
@_silgen_name("okaiwa_signal_decrypt")
func okaiwa_signal_decrypt(
    _ sessionHandle: OpaquePointer,
    _ ciphertext: UnsafePointer<UInt8>,
    _ ciphertextLen: Int
) -> FfiBuffer

/// Free a session handle. All ratchet state is zeroized on drop.
@_silgen_name("okaiwa_signal_session_free")
func okaiwa_signal_session_free(_ handle: OpaquePointer)

// MARK: - Sealed Sender

/// Encrypt a message using Sealed Sender (sender identity hidden from server).
///
/// - Parameters:
///   - sessionHandle: The established session with the recipient.
///   - plaintext: Message bytes.
///   - plaintextLen: Length of plaintext.
///   - senderCert: Serialized sender certificate.
///   - senderCertLen: Length of senderCert.
/// - Returns: `FfiBuffer` with sealed ciphertext.
@_silgen_name("okaiwa_signal_seal_encrypt")
func okaiwa_signal_seal_encrypt(
    _ sessionHandle: OpaquePointer,
    _ plaintext: UnsafePointer<UInt8>,
    _ plaintextLen: Int,
    _ senderCert: UnsafePointer<UInt8>,
    _ senderCertLen: Int
) -> FfiBuffer

/// Decrypt a Sealed Sender message.
///
/// - Parameters:
///   - identityHandle: Local identity key pair.
///   - ciphertext: Sealed ciphertext bytes.
///   - ciphertextLen: Length of ciphertext.
/// - Returns: `FfiBuffer` with decrypted plaintext.
@_silgen_name("okaiwa_signal_seal_decrypt")
func okaiwa_signal_seal_decrypt(
    _ identityHandle: OpaquePointer,
    _ ciphertext: UnsafePointer<UInt8>,
    _ ciphertextLen: Int
) -> FfiBuffer

// MARK: - Buffer Management

/// Free an `FfiBuffer` returned by any signal-core function.
///
/// After this call the buffer pointer is invalid. Safe to call with
/// a null data pointer (no-op).
@_silgen_name("okaiwa_signal_buffer_free")
func okaiwa_signal_buffer_free(_ buf: FfiBuffer)
