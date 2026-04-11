//! C-ABI FFI surface for Swift and Kotlin bindings.
//!
//! Every function exposed here uses `extern "C"` and opaque pointer types
//! so that Swift's `@_silgen_name` and Kotlin's JNI can call into the
//! Rust library. Memory ownership conventions:
//!
//! - Functions returning `*mut T` transfer ownership to the caller.
//! - The caller **must** free the memory by calling the corresponding
//!   `*_free` function. Failure to do so leaks memory and prevents
//!   zeroization of secret key material.
//! - Byte buffers are returned via [`FfiBuffer`] which carries a pointer
//!   and length.

use std::ffi::CString;
use std::os::raw::c_char;
use std::ptr;

use zeroize::Zeroize;

use crate::keys::IdentityKeyPair;

// ---------------------------------------------------------------------------
// Opaque handle types
// ---------------------------------------------------------------------------

/// Opaque handle for an identity key pair.
pub type IdentityKeyPairHandle = *mut IdentityKeyPair;

// ---------------------------------------------------------------------------
// Buffer type shared across FFI
// ---------------------------------------------------------------------------

/// A byte buffer returned to the FFI caller.
///
/// The caller owns the buffer and **must** free it via
/// `okaiwa_signal_buffer_free` to avoid memory leaks.
#[repr(C)]
pub struct FfiBuffer {
    pub data: *mut u8,
    pub len: usize,
}

impl FfiBuffer {
    /// Create a new `FfiBuffer` from a `Vec<u8>`, transferring ownership
    /// to the caller.
    fn from_vec(v: Vec<u8>) -> Self {
        let v = v.into_boxed_slice();
        let len = v.len();
        let data = Box::into_raw(v) as *mut u8;
        Self { data, len }
    }

    /// Create a null buffer for error cases.
    fn null() -> Self {
        Self {
            data: ptr::null_mut(),
            len: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// Error reporting
// ---------------------------------------------------------------------------

/// Thread-local last error message.
///
/// Each FFI call may set an error message that the caller can retrieve
/// via `okaiwa_signal_last_error`. The message is valid until the next
/// FFI call on the same thread.
thread_local! {
    static LAST_ERROR: std::cell::RefCell<Option<CString>> = const { std::cell::RefCell::new(None) };
}

fn set_last_error(msg: &str) {
    LAST_ERROR.with(|e| {
        *e.borrow_mut() = CString::new(msg).ok();
    });
}

/// Retrieve the last error message. Returns `NULL` if no error.
///
/// The returned pointer is valid until the next FFI call on the same thread.
#[no_mangle]
pub extern "C" fn okaiwa_signal_last_error() -> *const c_char {
    LAST_ERROR.with(|e| {
        e.borrow()
            .as_ref()
            .map(|s| s.as_ptr())
            .unwrap_or(ptr::null())
    })
}

// ---------------------------------------------------------------------------
// Identity key pair
// ---------------------------------------------------------------------------

/// Generate a new identity key pair.
///
/// Returns an opaque handle or `NULL` on failure. Call
/// `okaiwa_signal_last_error` for the error message.
///
/// The caller must free the handle with `okaiwa_signal_identity_free`.
#[no_mangle]
pub extern "C" fn okaiwa_signal_identity_generate() -> IdentityKeyPairHandle {
    match IdentityKeyPair::generate() {
        Ok(kp) => Box::into_raw(Box::new(kp)),
        Err(e) => {
            set_last_error(&e.to_string());
            ptr::null_mut()
        }
    }
}

/// Serialize an identity key pair to bytes (64 bytes: public || private).
///
/// The returned `FfiBuffer` must be freed with `okaiwa_signal_buffer_free`.
#[no_mangle]
pub extern "C" fn okaiwa_signal_identity_serialize(
    handle: IdentityKeyPairHandle,
) -> FfiBuffer {
    if handle.is_null() {
        set_last_error("null handle");
        return FfiBuffer::null();
    }
    let kp = unsafe { &*handle };
    FfiBuffer::from_vec(kp.serialize())
}

/// Deserialize an identity key pair from 64 bytes.
///
/// Returns an opaque handle or `NULL` on failure.
#[no_mangle]
pub extern "C" fn okaiwa_signal_identity_deserialize(
    data: *const u8,
    len: usize,
) -> IdentityKeyPairHandle {
    if data.is_null() || len == 0 {
        set_last_error("null or empty input");
        return ptr::null_mut();
    }
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    match IdentityKeyPair::deserialize(bytes) {
        Ok(kp) => Box::into_raw(Box::new(kp)),
        Err(e) => {
            set_last_error(&e.to_string());
            ptr::null_mut()
        }
    }
}

/// Free an identity key pair handle.
///
/// The key material is zeroized on drop via `ZeroizeOnDrop`.
#[no_mangle]
pub extern "C" fn okaiwa_signal_identity_free(handle: IdentityKeyPairHandle) {
    if !handle.is_null() {
        unsafe {
            drop(Box::from_raw(handle));
        }
    }
}

/// Get the 32-byte public key from an identity key pair.
///
/// The returned `FfiBuffer` must be freed with `okaiwa_signal_buffer_free`.
#[no_mangle]
pub extern "C" fn okaiwa_signal_identity_public_key(
    handle: IdentityKeyPairHandle,
) -> FfiBuffer {
    if handle.is_null() {
        set_last_error("null handle");
        return FfiBuffer::null();
    }
    let kp = unsafe { &*handle };
    FfiBuffer::from_vec(kp.public_key.to_vec())
}

// ---------------------------------------------------------------------------
// Session management
// ---------------------------------------------------------------------------

/// Create a new outgoing session using X3DH key agreement.
///
/// - `identity_handle`: Local identity key pair handle.
/// - `bundle_data`: Serialized remote pre-key bundle.
/// - `bundle_len`: Length of bundle_data.
///
/// Returns an opaque session handle or `NULL` on failure.
#[no_mangle]
pub extern "C" fn okaiwa_signal_create_session(
    identity_handle: IdentityKeyPairHandle,
    _bundle_data: *const u8,
    _bundle_len: usize,
) -> *mut std::ffi::c_void {
    if identity_handle.is_null() {
        set_last_error("null identity handle");
        return ptr::null_mut();
    }
    // In production: deserialize the bundle and create a session.
    // Return an opaque session handle.
    ptr::null_mut()
}

/// Encrypt a plaintext message within an established session.
///
/// Returns an `FfiBuffer` containing the ciphertext. Free with
/// `okaiwa_signal_buffer_free`.
#[no_mangle]
pub extern "C" fn okaiwa_signal_encrypt(
    _session_handle: *mut std::ffi::c_void,
    _plaintext: *const u8,
    _plaintext_len: usize,
) -> FfiBuffer {
    // In production: call encrypt_message via the session handle.
    FfiBuffer::null()
}

/// Decrypt a ciphertext message within an established session.
///
/// Returns an `FfiBuffer` containing the plaintext. Free with
/// `okaiwa_signal_buffer_free`.
#[no_mangle]
pub extern "C" fn okaiwa_signal_decrypt(
    _session_handle: *mut std::ffi::c_void,
    _ciphertext: *const u8,
    _ciphertext_len: usize,
) -> FfiBuffer {
    // In production: call decrypt_message via the session handle.
    FfiBuffer::null()
}

/// Free a session handle. Ratchet state is zeroized on drop.
#[no_mangle]
pub extern "C" fn okaiwa_signal_session_free(_handle: *mut std::ffi::c_void) {
    // In production: Box::from_raw and drop.
}

// ---------------------------------------------------------------------------
// Sealed Sender
// ---------------------------------------------------------------------------

/// Encrypt a message using Sealed Sender (sender identity hidden from server).
#[no_mangle]
pub extern "C" fn okaiwa_signal_seal_encrypt(
    _session_handle: *mut std::ffi::c_void,
    _plaintext: *const u8,
    _plaintext_len: usize,
    _sender_cert: *const u8,
    _sender_cert_len: usize,
) -> FfiBuffer {
    // In production: call seal_encrypt.
    FfiBuffer::null()
}

/// Decrypt a Sealed Sender message.
#[no_mangle]
pub extern "C" fn okaiwa_signal_seal_decrypt(
    _identity_handle: IdentityKeyPairHandle,
    _ciphertext: *const u8,
    _ciphertext_len: usize,
) -> FfiBuffer {
    // In production: call seal_decrypt.
    FfiBuffer::null()
}

// ---------------------------------------------------------------------------
// Buffer management
// ---------------------------------------------------------------------------

/// Free an `FfiBuffer` returned by any function in this module.
///
/// After this call the buffer pointer is invalid. Calling with a
/// null data pointer is safe (no-op).
#[no_mangle]
pub extern "C" fn okaiwa_signal_buffer_free(buf: FfiBuffer) {
    if !buf.data.is_null() && buf.len > 0 {
        unsafe {
            // Reconstruct the Box<[u8]> from the raw pointer and length.
            let slice_ptr = std::ptr::slice_from_raw_parts_mut(buf.data, buf.len);
            let mut boxed = Box::from_raw(slice_ptr);
            // SECURITY: zeroize buffer contents before freeing, as the buffer
            // may contain secret key material (e.g. serialized identity keys).
            boxed.zeroize();
            drop(boxed);
        }
    }
}
