// swift-tools-version: 5.5

import Foundation
import PackageDescription

let local = "LocalCSSH/CSSH.xcframework"
let localPath = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent(local)
let cssh: Target = FileManager.default.fileExists(atPath: localPath.path)
    ? .binaryTarget(name: "CSSH", path: local)
    : .binaryTarget(
        name: "CSSH",
        url: "https://github.com/SigilTTY/Libssh2Prebuild/releases/download/2f9e833-openssl-3.5.10-webauthn2/CSSH-2f9e833-openssl-3.5.10-webauthn2-nested.xcframework.zip",
        checksum: "bcd05895f58619cd0cc8ab6ed1bf1292142d9e6005661ef6373103645871b5da"
    )

let package = Package(
    name: "NSRemoteShell",
    platforms: [.macOS("14.0"), .iOS("17.0")],
    products: [
        .library(
            name: "NSRemoteShell",
            targets: ["NSRemoteShell"]
        ),
    ],
    targets: [
        cssh,
        .target(
            name: "NSRemoteShell",
            dependencies: ["CSSH"],
            publicHeadersPath: "include"
        ),
        // Dead-connection detection regression tests (real sshd + cuttable
        // TCP proxy). Run with `swift test` in this package; macOS only.
        .testTarget(
            name: "NSRemoteShellNetworkTests",
            dependencies: ["NSRemoteShell"]
        ),
    ]
)
