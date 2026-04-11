// swift-tools-version: 5.9
// SPDX-License-Identifier: AGPL-3.0-only
//
// Okaiwa Signal Core — Swift Package Manager configuration.
// Links against the compiled Rust static library via C FFI.

import PackageDescription

let package = Package(
    name: "SignalCore",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "SignalCore",
            targets: ["SignalCore"]
        ),
    ],
    targets: [
        .target(
            name: "SignalCore",
            dependencies: [],
            path: "Sources/SignalCore",
            linkerSettings: [
                // Link against the compiled Rust static library.
                .linkedLibrary("okaiwa_signal_core"),
                .unsafeFlags(["-L../rust/target/release"]),
            ]
        ),
        .testTarget(
            name: "SignalCoreTests",
            dependencies: ["SignalCore"]
        ),
    ]
)
