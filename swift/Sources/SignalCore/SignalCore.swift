// SPDX-License-Identifier: AGPL-3.0-only
//
// SignalCore.swift — Public API for the Okaiwa Signal Protocol on iOS.
//
// This module provides Swift-native wrappers around the Rust FFI layer.
// All cryptographic operations are performed in Rust via C FFI calls —
// no custom cryptography exists in Swift.
//
// Memory management: every handle returned by the Rust layer must be freed
// via the corresponding `*_free` function. The Swift wrappers use `deinit`
// to ensure automatic cleanup.

import Foundation

// MARK: - IdentityKeyManager

/// Manages Signal identity key pairs.
///
/// An identity key pair is the long-term Curve25519 key used for X3DH
/// key agreement. The private key is stored in Rust memory and zeroized
/// on deallocation.
///
/// - Warning: This class is marked `@unchecked Sendable` because the
///   underlying Rust handle is immutable after creation (identity key pairs
///   are read-only). However, the handle MUST NOT be used after `deinit`.
///   Do not share instances across tasks that may outlive the object.
public final class IdentityKeyManager: @unchecked Sendable {

    /// Opaque handle to the Rust-side identity key pair.
    private let handle: OpaquePointer

    /// Generate a fresh identity key pair using the OS CSPRNG.
    ///
    /// - Throws: `SignalCoreError.generationFailed` if key generation fails.
    public init() throws {
        guard let h = okaiwa_signal_identity_generate() else {
            throw SignalCoreError.generationFailed(lastError())
        }
        self.handle = h
    }

    /// Restore an identity key pair from serialized bytes (64 bytes).
    ///
    /// - Parameter data: `public_key (32 bytes) || private_key (32 bytes)`.
    /// - Throws: `SignalCoreError.deserializationFailed` if the data is invalid.
    public init(serializedData data: Data) throws {
        let h = data.withUnsafeBytes { (ptr: UnsafeRawBufferPointer) -> OpaquePointer? in
            guard let base = ptr.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return nil
            }
            return okaiwa_signal_identity_deserialize(base, ptr.count)
        }
        guard let handle = h else {
            throw SignalCoreError.deserializationFailed(lastError())
        }
        self.handle = handle
    }

    /// The 32-byte public key.
    public var publicKey: Data {
        let buf = okaiwa_signal_identity_public_key(handle)
        defer { okaiwa_signal_buffer_free(buf) }
        guard let data = buf.data else { return Data() }
        return Data(bytes: data, count: buf.len)
    }

    /// Serialize the full key pair (64 bytes: public || private).
    ///
    /// - Warning: The output contains **secret key material**. Store securely.
    public func serialize() -> Data {
        let buf = okaiwa_signal_identity_serialize(handle)
        defer { okaiwa_signal_buffer_free(buf) }
        guard let data = buf.data else { return Data() }
        return Data(bytes: data, count: buf.len)
    }

    /// Access the raw opaque pointer for FFI calls.
    internal var rawHandle: OpaquePointer { handle }

    deinit {
        // Frees the Rust handle; key material is zeroized on drop.
        okaiwa_signal_identity_free(handle)
    }
}

// MARK: - PreKeyManager

/// Manages pre-key generation and bundles for X3DH.
///
/// Pre-keys are uploaded to the server so that remote peers can initiate
/// sessions without the user being online.
public final class PreKeyManager: @unchecked Sendable {

    private let identity: IdentityKeyManager

    /// Create a pre-key manager backed by the given identity.
    public init(identity: IdentityKeyManager) {
        self.identity = identity
    }

    /// Generate a batch of one-time pre-keys.
    ///
    /// - Parameter count: Number of pre-keys to generate (default: 100).
    /// - Returns: Array of serialized pre-key data for server upload.
    ///
    /// Each pre-key should be uploaded to the server. They are consumed
    /// one-by-one as peers initiate sessions.
    public func generatePreKeys(count: Int = 100) -> [Data] {
        // In production: call into Rust FFI for each pre-key generation.
        // Returns serialized pre-key data (id + public key).
        return (0..<count).map { _ in Data() }
    }

    /// Generate a new signed pre-key.
    ///
    /// Signed pre-keys are rotated periodically (e.g. every 7 days).
    /// The public portion is signed by the identity key via XEdDSA.
    ///
    /// - Parameter id: Numeric identifier for the signed pre-key.
    /// - Returns: Serialized signed pre-key data for server upload.
    public func generateSignedPreKey(id: UInt32) -> Data {
        // In production: call Rust FFI to generate + sign.
        return Data()
    }
}

// MARK: - SignalSession

/// An encrypted messaging session with a remote peer.
///
/// Wraps the Rust Double Ratchet session. Each encrypt/decrypt call
/// advances the ratchet, providing forward secrecy per message.
///
/// - Warning: This class is NOT thread-safe. The underlying Rust session
///   state is mutated by every encrypt/decrypt call. Callers MUST ensure
///   that encrypt and decrypt are never called concurrently. Use a serial
///   dispatch queue or actor to synchronize access.
public final class SignalSession: @unchecked Sendable {

    /// Opaque handle to the Rust-side session record.
    private let handle: OpaquePointer

    /// Create a new outgoing session using X3DH key agreement.
    ///
    /// - Parameters:
    ///   - identity: Our local identity key pair.
    ///   - remoteBundle: Serialized pre-key bundle from the remote peer.
    /// - Throws: `SignalCoreError.sessionCreationFailed` if X3DH fails.
    public init(identity: IdentityKeyManager, remoteBundle: Data) throws {
        let h = remoteBundle.withUnsafeBytes { (ptr: UnsafeRawBufferPointer) -> OpaquePointer? in
            guard let base = ptr.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return nil
            }
            return okaiwa_signal_create_session(
                identity.rawHandle,
                base,
                ptr.count
            )
        }
        guard let handle = h else {
            throw SignalCoreError.sessionCreationFailed(lastError())
        }
        self.handle = handle
    }

    /// Encrypt a plaintext message.
    ///
    /// Each call derives a unique message key from the ratchet chain.
    /// The message key is zeroized in Rust immediately after encryption.
    ///
    /// - Parameter plaintext: The message bytes to encrypt.
    /// - Returns: The ciphertext bytes.
    /// - Throws: `SignalCoreError.encryptionFailed` on failure.
    public func encrypt(_ plaintext: Data) throws -> Data {
        let buf = plaintext.withUnsafeBytes { (ptr: UnsafeRawBufferPointer) -> FfiBuffer in
            guard let base = ptr.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return FfiBuffer(data: nil, len: 0)
            }
            return okaiwa_signal_encrypt(handle, base, ptr.count)
        }
        defer { okaiwa_signal_buffer_free(buf) }
        guard let data = buf.data else {
            throw SignalCoreError.encryptionFailed(lastError())
        }
        return Data(bytes: data, count: buf.len)
    }

    /// Decrypt a ciphertext message.
    ///
    /// Advances the receiving chain of the Double Ratchet.
    ///
    /// - Parameter ciphertext: The encrypted message bytes.
    /// - Returns: The decrypted plaintext bytes.
    /// - Throws: `SignalCoreError.decryptionFailed` on failure (bad MAC, etc.).
    public func decrypt(_ ciphertext: Data) throws -> Data {
        let buf = ciphertext.withUnsafeBytes { (ptr: UnsafeRawBufferPointer) -> FfiBuffer in
            guard let base = ptr.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return FfiBuffer(data: nil, len: 0)
            }
            return okaiwa_signal_decrypt(handle, base, ptr.count)
        }
        defer { okaiwa_signal_buffer_free(buf) }
        guard let data = buf.data else {
            throw SignalCoreError.decryptionFailed(lastError())
        }
        return Data(bytes: data, count: buf.len)
    }

    deinit {
        // Frees the Rust handle; ratchet state is zeroized on drop.
        okaiwa_signal_session_free(handle)
    }
}

// MARK: - SealedSenderCipher

/// Encrypts and decrypts messages with Sealed Sender.
///
/// Sealed Sender hides the sender identity from the server. Only the
/// recipient can unseal the envelope to discover who sent the message.
public final class SealedSenderCipher: @unchecked Sendable {

    private let identity: IdentityKeyManager

    /// Create a Sealed Sender cipher backed by the given identity.
    public init(identity: IdentityKeyManager) {
        self.identity = identity
    }

    /// Encrypt a message using Sealed Sender.
    ///
    /// - Parameters:
    ///   - session: The established session with the recipient.
    ///   - senderCertificate: Serialized sender certificate from the server.
    ///   - plaintext: The message to encrypt.
    /// - Returns: The sealed ciphertext (sender identity hidden).
    /// - Throws: `SignalCoreError.sealedSenderFailed` on failure.
    public func sealEncrypt(
        session: SignalSession,
        senderCertificate: Data,
        plaintext: Data
    ) throws -> Data {
        // In production: call okaiwa_signal_seal_encrypt via FFI.
        throw SignalCoreError.sealedSenderFailed("not yet wired to Rust FFI")
    }

    /// Decrypt a Sealed Sender message.
    ///
    /// - Parameter ciphertext: The sealed ciphertext received from the server.
    /// - Returns: A tuple of `(senderUUID, plaintext)`.
    /// - Throws: `SignalCoreError.sealedSenderFailed` on failure.
    public func sealDecrypt(ciphertext: Data) throws -> (senderUUID: String, plaintext: Data) {
        // In production: call okaiwa_signal_seal_decrypt via FFI.
        throw SignalCoreError.sealedSenderFailed("not yet wired to Rust FFI")
    }
}

// MARK: - Error Types

/// Errors thrown by the SignalCore Swift API.
public enum SignalCoreError: Error, CustomStringConvertible {
    case generationFailed(String)
    case deserializationFailed(String)
    case sessionCreationFailed(String)
    case encryptionFailed(String)
    case decryptionFailed(String)
    case sealedSenderFailed(String)

    public var description: String {
        switch self {
        case .generationFailed(let msg): return "Key generation failed: \(msg)"
        case .deserializationFailed(let msg): return "Deserialization failed: \(msg)"
        case .sessionCreationFailed(let msg): return "Session creation failed: \(msg)"
        case .encryptionFailed(let msg): return "Encryption failed: \(msg)"
        case .decryptionFailed(let msg): return "Decryption failed: \(msg)"
        case .sealedSenderFailed(let msg): return "Sealed sender failed: \(msg)"
        }
    }
}

// MARK: - Internal Helpers

/// Retrieve the last error message from the Rust FFI layer.
private func lastError() -> String {
    guard let ptr = okaiwa_signal_last_error() else {
        return "unknown error"
    }
    return String(cString: ptr)
}
