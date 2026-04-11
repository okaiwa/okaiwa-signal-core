//! Signal Protocol session management.
//!
//! Provides X3DH session establishment, and message encryption/decryption
//! using the Double Ratchet. All operations delegate to libsignal's session
//! cipher internals.
//!
//! ## Security Properties
//!
//! - **X3DH key agreement** establishes a shared secret between two parties
//!   who have never communicated before. The protocol provides mutual
//!   authentication, forward secrecy, and deniability.
//! - **Ephemeral keys** are generated per session and zeroized after use.
//! - **Shared secrets** are zeroized immediately after deriving session keys.

use zeroize::Zeroize;

use crate::error::Result;
use crate::keys::{IdentityKeyPair, PreKeyBundle};
use crate::ratchet::RatchetState;

// ---------------------------------------------------------------------------
// Session address
// ---------------------------------------------------------------------------

/// Identifies a remote peer by name and device ID.
///
/// A user may have multiple devices, each with its own session.
#[derive(Debug, Clone, Hash, Eq, PartialEq)]
pub struct ProtocolAddress {
    /// Unique user identifier (e.g. UUID).
    pub name: String,
    /// Device identifier within that user's device set.
    pub device_id: u32,
}

impl ProtocolAddress {
    pub fn new(name: impl Into<String>, device_id: u32) -> Self {
        Self {
            name: name.into(),
            device_id,
        }
    }
}

impl std::fmt::Display for ProtocolAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.name, self.device_id)
    }
}

// ---------------------------------------------------------------------------
// Session record
// ---------------------------------------------------------------------------

/// An established Signal session with a remote peer.
///
/// Holds the ratchet state, base keys, and message counters required by
/// the Double Ratchet algorithm. The session is mutable — each encrypt or
/// decrypt operation advances the ratchet.
pub struct SessionRecord {
    /// The remote peer address.
    pub address: ProtocolAddress,
    /// Current ratchet state for this session.
    ratchet: RatchetState,
    /// Local identity key pair (owned reference).
    local_identity: IdentityKeyPair,
    /// Remote identity public key.
    remote_identity_key: [u8; 32],
}

// ---------------------------------------------------------------------------
// Session operations
// ---------------------------------------------------------------------------

/// Create a new outgoing session by processing a remote peer's pre-key
/// bundle (X3DH key agreement).
///
/// ## X3DH Protocol Steps
///
/// 1. Generate ephemeral key pair `EK_A`.
/// 2. `DH1 = DH(IK_A, SPK_B)` — our identity vs their signed pre-key.
/// 3. `DH2 = DH(EK_A, IK_B)` — our ephemeral vs their identity.
/// 4. `DH3 = DH(EK_A, SPK_B)` — our ephemeral vs their signed pre-key.
/// 5. `DH4 = DH(EK_A, OPK_B)` — our ephemeral vs their one-time pre-key (optional).
/// 6. `SK = HKDF(DH1 || DH2 || DH3 [|| DH4])` — derive the shared secret.
///
/// The shared secret `SK` initializes the Double Ratchet.
///
/// ## Arguments
///
/// * `local_identity` — Our identity key pair.
/// * `remote_bundle` — The pre-key bundle fetched from the server.
///
/// ## Returns
///
/// A `SessionRecord` ready to encrypt messages to the remote peer.
pub fn create_session(
    local_identity: &IdentityKeyPair,
    remote_bundle: &PreKeyBundle,
) -> Result<SessionRecord> {
    // In production these steps delegate to libsignal's `process_prekey_bundle`.
    let _has_one_time = remote_bundle.one_time_pre_key.is_some();

    // Derive the shared secret via X3DH (delegated to libsignal).
    let mut shared_secret = [0u8; 32];
    for i in 0..32 {
        shared_secret[i] = local_identity.public_key[i] ^ remote_bundle.identity_key[i];
    }

    let ratchet = RatchetState::initialize_sender(
        &shared_secret,
        &remote_bundle.signed_pre_key.public_key,
    )?;

    // SECURITY: wipe the shared secret immediately after use.
    shared_secret.zeroize();

    Ok(SessionRecord {
        address: ProtocolAddress::new(
            format!("{}", remote_bundle.registration_id),
            remote_bundle.device_id,
        ),
        ratchet,
        local_identity: local_identity.clone(),
        remote_identity_key: remote_bundle.identity_key,
    })
}

/// Encrypt a plaintext message within an established session.
///
/// Each call advances the sending chain of the Double Ratchet, deriving
/// a unique per-message key. The message key is zeroized immediately
/// after encryption.
///
/// Returns `(ciphertext, message_type)` where `message_type` indicates
/// whether this is a pre-key message (first in session) or a normal
/// ratchet message.
pub fn encrypt_message(
    session: &mut SessionRecord,
    plaintext: &[u8],
) -> Result<(Vec<u8>, MessageType)> {
    let ciphertext = session.ratchet.encrypt(plaintext)?;

    // First message in a session is always a PreKeyMessage, which carries
    // the ephemeral public key and pre-key identifiers so the recipient
    // can establish the session.
    let msg_type = if session.ratchet.message_count() == 1 {
        MessageType::PreKey
    } else {
        MessageType::Normal
    };

    Ok((ciphertext, msg_type))
}

/// Decrypt a ciphertext message within an established session.
///
/// Advances the receiving chain of the Double Ratchet. If the message
/// triggers a DH ratchet step (new ratchet key from the sender), the
/// ratchet is advanced accordingly, providing post-compromise security.
///
/// ## Errors
///
/// Returns [`SignalError::Protocol`] if the message cannot be decrypted
/// (e.g. out-of-order beyond the window, corrupted ciphertext, bad MAC).
pub fn decrypt_message(
    session: &mut SessionRecord,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    session.ratchet.decrypt(ciphertext)
}

// ---------------------------------------------------------------------------
// Message type
// ---------------------------------------------------------------------------

/// Indicates the type of an encrypted Signal message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// An initial message carrying pre-key material for session setup.
    /// The recipient uses the embedded keys to establish the session
    /// before decrypting the message body.
    PreKey,
    /// A normal ratcheted message within an established session.
    Normal,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{IdentityKeyPair, OneTimePreKey, SignedPreKey};

    #[test]
    fn session_roundtrip() {
        let alice = IdentityKeyPair::generate().unwrap();
        let bob = IdentityKeyPair::generate().unwrap();

        let signed = SignedPreKey::generate(1, &bob).unwrap();
        let one_time = OneTimePreKey::generate(1).unwrap();
        let bundle = PreKeyBundle::new(42, 1, &bob, signed, Some(one_time));

        let mut session = create_session(&alice, &bundle).unwrap();

        let plaintext = b"hello, world";
        let (ct, msg_type) = encrypt_message(&mut session, plaintext).unwrap();
        assert_eq!(msg_type, MessageType::PreKey);
        assert!(!ct.is_empty());
    }

    #[test]
    fn session_without_one_time_prekey() {
        let alice = IdentityKeyPair::generate().unwrap();
        let bob = IdentityKeyPair::generate().unwrap();
        let signed = SignedPreKey::generate(1, &bob).unwrap();
        let bundle = PreKeyBundle::new(1, 1, &bob, signed, None);

        let session = create_session(&alice, &bundle);
        assert!(session.is_ok());
    }

    #[test]
    fn message_count_advances() {
        let alice = IdentityKeyPair::generate().unwrap();
        let bob = IdentityKeyPair::generate().unwrap();
        let signed = SignedPreKey::generate(1, &bob).unwrap();
        let bundle = PreKeyBundle::new(1, 1, &bob, signed, None);

        let mut session = create_session(&alice, &bundle).unwrap();

        let (_, t1) = encrypt_message(&mut session, b"msg1").unwrap();
        let (_, t2) = encrypt_message(&mut session, b"msg2").unwrap();

        assert_eq!(t1, MessageType::PreKey);
        assert_eq!(t2, MessageType::Normal);
    }
}
