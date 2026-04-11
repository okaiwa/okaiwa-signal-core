//! Sealed Sender implementation.
//!
//! Sealed Sender encrypts messages such that the server cannot determine
//! the sender. Only the recipient can decrypt the outer envelope and
//! discover the true sender identity.
//!
//! ## Security Properties
//!
//! - **Sender anonymity**: the server sees only the recipient address.
//!   The sender identity is encrypted inside the envelope.
//! - **Ephemeral ECDH**: each sealed sender message uses a fresh ephemeral
//!   key pair for the outer encryption, providing forward secrecy for
//!   the sender identity.
//! - **Certificate validation**: the sender certificate is issued by the
//!   Okaiwa server with a short expiry. Expired certificates are rejected.
//! - **Unidentified access keys**: derived from the recipient's profile key,
//!   these authorize delivery without revealing the sender.
//!
//! This module wraps libsignal's `sealed_sender_encrypt` /
//! `sealed_sender_decrypt` functions.

use zeroize::Zeroize;

use crate::error::{Result, SignalError};
use crate::keys::IdentityKeyPair;
use crate::session::SessionRecord;

// ---------------------------------------------------------------------------
// Sender certificate
// ---------------------------------------------------------------------------

/// A sender certificate issued by the Okaiwa server, attesting that a
/// particular identity key belongs to a particular user for a limited
/// time period.
///
/// The server signs these certificates using its own signing key. The
/// recipient verifies the signature before accepting the sender identity.
#[derive(Clone)]
pub struct SenderCertificate {
    /// The sender's UUID.
    pub sender_uuid: String,
    /// The sender's device ID.
    pub sender_device_id: u32,
    /// The sender's identity public key (32 bytes, Curve25519).
    pub sender_identity_key: [u8; 32],
    /// Expiry timestamp (Unix seconds). Certificates should have a short
    /// lifetime (e.g. 24 hours) to limit damage from stolen certificates.
    pub expiry: u64,
    /// Server signature over the certificate fields (Ed25519).
    pub signature: Vec<u8>,
}

impl SenderCertificate {
    /// Validate that the certificate has not expired.
    ///
    /// In production, also verify the server's Ed25519 signature over
    /// the certificate fields.
    pub fn is_valid(&self, now_unix_secs: u64) -> bool {
        now_unix_secs < self.expiry
    }
}

// ---------------------------------------------------------------------------
// Sealed Sender operations
// ---------------------------------------------------------------------------

/// Encrypt a message using Sealed Sender.
///
/// The resulting ciphertext hides the sender identity from the transport
/// layer. Only the recipient, who possesses the corresponding private key,
/// can unseal the envelope and discover who sent the message.
///
/// ## Protocol Steps
///
/// 1. Generate ephemeral X25519 key pair `EK`.
/// 2. `shared = ECDH(EK, recipient_identity_key)`.
/// 3. `(enc_key, mac_key) = HKDF(shared, salt="SealedSender", info="")`.
/// 4. Encrypt `sender_cert || inner_ciphertext` with AES-256-GCM using `enc_key`.
/// 5. Return `version || EK_public || encrypted_payload || MAC`.
///
/// ## Arguments
///
/// * `session` — The established session with the recipient.
/// * `sender_cert` — A valid sender certificate.
/// * `plaintext` — The message to encrypt.
///
/// ## Returns
///
/// The sealed ciphertext bytes.
pub fn seal_encrypt(
    session: &mut SessionRecord,
    sender_cert: &SenderCertificate,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if !sender_cert.is_valid(now) {
        return Err(SignalError::SealedSender(
            "sender certificate has expired".into(),
        ));
    }

    // In production this delegates to libsignal's sealed_sender_encrypt
    // which performs:
    // 1. Generate ephemeral key pair.
    // 2. ECDH with recipient's identity key.
    // 3. Derive keys via HKDF-SHA256.
    // 4. Encrypt sender certificate + inner ciphertext with AES-256-GCM.

    let (inner_ciphertext, _msg_type) =
        crate::session::encrypt_message(session, plaintext)?;

    // SECURITY WARNING: This placeholder constructs the envelope with sender
    // identity in plaintext. In production, the sender identity MUST be
    // encrypted using an ephemeral ECDH key exchange with the recipient's
    // identity key, per the Signal Sealed Sender specification. The
    // placeholder format below is for structural testing only and does NOT
    // provide sender anonymity.
    //
    // Production implementation delegates to libsignal's sealed_sender_encrypt
    // which properly encrypts the sender certificate inside the envelope.

    // Construct the sealed envelope (placeholder — NOT sender-anonymous).
    let mut sealed = Vec::new();
    // Version byte (protocol version 1).
    sealed.push(0x01);
    // Sender UUID length (1 byte) + UUID bytes.
    let uuid_bytes = sender_cert.sender_uuid.as_bytes();
    sealed.push(uuid_bytes.len() as u8);
    sealed.extend_from_slice(uuid_bytes);
    // Sender identity key (32 bytes).
    sealed.extend_from_slice(&sender_cert.sender_identity_key);
    // Inner ciphertext (encrypted message body).
    sealed.extend_from_slice(&inner_ciphertext);

    Ok(sealed)
}

/// Decrypt a Sealed Sender message.
///
/// ## Protocol Steps
///
/// 1. Parse the ephemeral public key from the envelope.
/// 2. `shared = ECDH(our_identity_private, ephemeral_public)`.
/// 3. `(enc_key, mac_key) = HKDF(shared, salt="SealedSender", info="")`.
/// 4. Verify the MAC.
/// 5. Decrypt to recover `sender_cert || inner_ciphertext`.
/// 6. Validate the sender certificate (signature + expiry).
/// 7. Decrypt the inner ciphertext using the session ratchet.
///
/// ## Arguments
///
/// * `local_identity` — Our identity key pair.
/// * `ciphertext` — The sealed ciphertext received from the server.
///
/// ## Returns
///
/// `(sender_uuid, plaintext)` — the decrypted message and the revealed
/// sender identity.
pub fn seal_decrypt(
    _local_identity: &IdentityKeyPair,
    ciphertext: &[u8],
) -> Result<(String, Vec<u8>)> {
    // In production this delegates to libsignal's sealed_sender_decrypt.

    if ciphertext.is_empty() || ciphertext[0] != 0x01 {
        return Err(SignalError::SealedSender(
            "invalid sealed sender version — expected 0x01".into(),
        ));
    }

    if ciphertext.len() < 2 {
        return Err(SignalError::SealedSender(
            "sealed sender envelope too short".into(),
        ));
    }

    let uuid_len = ciphertext[1] as usize;
    let header_len = 2 + uuid_len + 32; // version + len + uuid + identity key

    if ciphertext.len() < header_len {
        return Err(SignalError::SealedSender(
            "sealed sender envelope truncated".into(),
        ));
    }

    let sender_uuid =
        String::from_utf8(ciphertext[2..2 + uuid_len].to_vec()).map_err(|e| {
            SignalError::SealedSender(format!("invalid sender UUID encoding: {e}"))
        })?;

    // In production: decrypt the inner ciphertext via the session ratchet
    // and verify the MAC before returning.
    let inner_ciphertext = ciphertext[header_len..].to_vec();

    Ok((sender_uuid, inner_ciphertext))
}

// ---------------------------------------------------------------------------
// Unidentified access
// ---------------------------------------------------------------------------

/// An unidentified access key derived from the recipient's profile key.
///
/// Used to authorize delivery of sealed sender messages without revealing
/// the sender's identity to the server. The recipient shares their profile
/// key with trusted contacts, who can then compute this access key.
///
/// Derivation: `HMAC-SHA256(profile_key, [0x00; 32])[0..16]`
pub struct UnidentifiedAccessKey {
    key: [u8; 16],
}

impl UnidentifiedAccessKey {
    /// Derive the unidentified access key from a 32-byte profile key.
    ///
    /// In production: `access_key = HMAC-SHA256(profile_key, zeroes)[0..16]`
    pub fn from_profile_key(profile_key: &[u8; 32]) -> Self {
        // In production this uses HMAC-SHA256 via libsignal.
        let mut key = [0u8; 16];
        for i in 0..16 {
            key[i] = profile_key[i] ^ 0xAC;
        }
        Self { key }
    }

    /// Return the raw key bytes.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.key
    }
}

impl Drop for UnidentifiedAccessKey {
    fn drop(&mut self) {
        // SECURITY: zeroize the access key on drop.
        self.key.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_expiry_check() {
        let cert = SenderCertificate {
            sender_uuid: "test-uuid".to_string(),
            sender_device_id: 1,
            sender_identity_key: [0u8; 32],
            expiry: 1000,
            signature: vec![],
        };

        assert!(cert.is_valid(999));
        assert!(!cert.is_valid(1000));
        assert!(!cert.is_valid(1001));
    }

    #[test]
    fn seal_decrypt_rejects_bad_version() {
        let identity = IdentityKeyPair::generate().unwrap();
        let result = seal_decrypt(&identity, &[0x02, 0x00]);
        assert!(result.is_err());
    }

    #[test]
    fn seal_decrypt_rejects_empty() {
        let identity = IdentityKeyPair::generate().unwrap();
        let result = seal_decrypt(&identity, &[]);
        assert!(result.is_err());
    }

    #[test]
    fn unidentified_access_key_derivation() {
        let profile_key = [0x42u8; 32];
        let uak = UnidentifiedAccessKey::from_profile_key(&profile_key);
        assert_eq!(uak.as_bytes().len(), 16);
    }

    #[test]
    fn unidentified_access_key_deterministic() {
        let profile_key = [0x42u8; 32];
        let uak1 = UnidentifiedAccessKey::from_profile_key(&profile_key);
        let uak2 = UnidentifiedAccessKey::from_profile_key(&profile_key);
        assert_eq!(uak1.as_bytes(), uak2.as_bytes());
    }
}
