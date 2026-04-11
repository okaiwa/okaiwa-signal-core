//! # Okaiwa Signal Core
//!
//! Rust core of Okaiwa's Signal Protocol implementation.
//!
//! This crate wraps the official [libsignal](https://github.com/signalapp/libsignal)
//! library. **No custom cryptography is used.** All cryptographic operations
//! delegate to audited, proven implementations from Signal.
//!
//! ## Security Properties
//!
//! - **Forward secrecy**: each message key is derived from a ratcheting chain.
//!   Compromising one key does not reveal past or future messages.
//! - **Post-compromise security**: the Double Ratchet performs a DH ratchet
//!   step on every reply, so sessions self-heal after compromise.
//! - **Sealed Sender**: message envelopes hide the sender identity from the
//!   transport layer and the server.
//! - **Zeroization**: all private key material is zeroized on drop via the
//!   `zeroize` crate. FFI callers must invoke `*_free` functions to trigger
//!   secure cleanup.
//!
//! ## Modules
//!
//! - [`keys`] — Identity key pair generation, signed pre-keys, and pre-key bundles.
//! - [`session`] — X3DH session establishment, message encryption and decryption.
//! - [`ratchet`] — Double Ratchet algorithm for forward secrecy.
//! - [`sealed_sender`] — Sealed Sender to hide sender identity from the server.
//! - [`error`] — Unified error types for the crate.
//! - [`ffi`] — C-ABI FFI surface for Swift and Kotlin bindings.

pub mod error;
pub mod ffi;
pub mod keys;
pub mod ratchet;
pub mod sealed_sender;
pub mod session;
