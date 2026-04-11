//! Unified error types for the Okaiwa Signal Core crate.
//!
//! All error variants map to specific failure modes in the Signal Protocol
//! stack. No error message ever contains secret key material.

use thiserror::Error;

/// Top-level error type for all signal-core operations.
#[derive(Debug, Error)]
pub enum SignalError {
    /// An error originating from the underlying libsignal-protocol library.
    #[error("libsignal protocol error: {0}")]
    Protocol(String),

    /// The session with the given address does not exist or has been invalidated.
    #[error("no session found for address {0}")]
    SessionNotFound(String),

    /// Invalid key material was provided (wrong length, bad encoding, etc.).
    #[error("invalid key material: {0}")]
    InvalidKey(String),

    /// Pre-key has already been consumed or is otherwise invalid.
    #[error("invalid pre-key: {0}")]
    InvalidPreKey(String),

    /// Sealed Sender certificate or envelope is invalid or expired.
    #[error("sealed sender error: {0}")]
    SealedSender(String),

    /// Serialization / deserialization failure.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// An internal error that should not occur in normal usage.
    #[error("internal error: {0}")]
    Internal(String),
}

/// Convenience type alias used throughout the crate.
pub type Result<T> = std::result::Result<T, SignalError>;
