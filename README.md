# Okaiwa Signal Core

**libsignal wrapper for iOS and Android**

Okaiwa Signal Core provides a safe, auditable Rust wrapper around [libsignal](https://github.com/signalapp/libsignal) — the Signal Protocol implementation — with native bindings for Swift (iOS via SPM) and Kotlin (Android via JNI).

> **Security notice:** This library wraps audited cryptographic primitives from libsignal. No custom cryptography is implemented. All key material is zeroized on drop.

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                   Application Layer                  │
├──────────────────────┬──────────────────────────────┤
│   Swift (iOS)        │   Kotlin (Android)           │
│   SignalCore.swift   │   SignalCore.kt              │
│   FFIBridge.swift    │   SignalNative.kt (JNI)      │
├──────────────────────┴──────────────────────────────┤
│                    C FFI Boundary                    │
├─────────────────────────────────────────────────────┤
│              okaiwa-signal-core (Rust)               │
│  ┌─────────┬─────────┬──────────┬───────────────┐   │
│  │  keys   │ session │ ratchet  │ sealed_sender │   │
│  └─────────┴─────────┴──────────┴───────────────┘   │
├─────────────────────────────────────────────────────┤
│              libsignal-protocol (Rust)               │
│         X3DH · Double Ratchet · Sealed Sender        │
└─────────────────────────────────────────────────────┘
```

## Security Guarantees

- **End-to-end encryption** via the Signal Protocol (X3DH + Double Ratchet)
- **Forward secrecy** — compromise of long-term keys does not compromise past messages
- **Post-compromise security** — sessions self-heal after key compromise via ratchet steps
- **Sealed sender** — the server cannot observe who sent a message
- **Zeroization** — all secret key material is zeroized from memory on drop via the `zeroize` crate
- **No custom cryptography** — every cryptographic primitive delegates to libsignal

## Building

### Prerequisites

- Rust 1.75+ (edition 2021)
- For iOS: Xcode 15+, Swift 5.9+
- For Android: Android NDK r25+, JDK 17+

### Rust

```bash
cd rust
cargo build --release
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

### Swift (iOS)

```bash
cd swift
swift build
swift test
```

### Kotlin (Android)

```bash
cd kotlin
./gradlew build
./gradlew test
```

### Cross-compilation for mobile targets

```bash
# iOS (aarch64)
rustup target add aarch64-apple-ios
cargo build --release --target aarch64-apple-ios

# Android (aarch64)
rustup target add aarch64-linux-android
cargo build --release --target aarch64-linux-android
```

## Module Overview

| Module          | Description                                           |
|-----------------|-------------------------------------------------------|
| `keys`          | Identity key pair generation, signed pre-keys, bundles |
| `session`       | X3DH session establishment, message encrypt/decrypt    |
| `ratchet`       | Double Ratchet algorithm — forward secrecy per message |
| `sealed_sender` | Sealed Sender — hides sender identity from the server  |
| `error`         | Typed error hierarchy for the crate                    |
| `ffi`           | C-ABI foreign function interface for Swift/Kotlin      |

## License

This project is licensed under the **GNU Affero General Public License v3.0** — see [LICENSE](LICENSE) for details.

Copyright 2026 Globodai FZCO. All rights reserved.
