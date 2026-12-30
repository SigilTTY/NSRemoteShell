import CryptoKit
import XCTest
@testable import NSRemoteShell

@available(macOS 10.15, *)
final class ExternalSignerTests: XCTestCase {
    private func field(_ data: Data) -> Data {
        var count = UInt32(data.count).bigEndian
        return Data(bytes: &count, count: 4) + data
    }

    private func integer(_ data: Data) -> Data {
        let magnitude = data.drop(while: { $0 == 0 })
        return field((magnitude.first ?? 0) >= 128 ? Data([0]) + magnitude : magnitude)
    }

    private func check(kex: String, cancel: Bool) throws {
        let rig = try NetworkCutTests.Rig(kex: kex == "mlkem768x25519-sha256" ? "curve25519-sha256,mlkem768x25519-sha256" : kex)
        defer { withExtendedLifetime(rig) {} }
        let key = P256.Signing.PrivateKey()
        let method = "ecdsa-sha2-nistp256"
        let blob = field(Data(method.utf8)) + field(Data("nistp256".utf8)) + field(key.publicKey.x963Representation)
        try "\(method) \(blob.base64EncodedString())\n".write(
            to: rig.work.appendingPathComponent("authorized_keys"), atomically: true, encoding: .utf8)
        let shell = NSRemoteShell().setupConnectionHost("127.0.0.1")
            .setupConnectionPort(NSNumber(value: rig.sshdPort))
            .setupConnectionTimeout(10)
        defer { shell.destroyPermanently() }
        shell.requestConnectAndWait()
        XCTAssertTrue(shell.isConnected, shell.getLastError() ?? "")
        XCTAssertEqual(shell.negotiatedKeyExchange, kex)
        var calls = 0
        shell.authenticate(with: NSUserName(), publicKeyBlob: blob) { message in
            calls += 1
            guard !cancel, let sig = try? key.signature(for: message).rawRepresentation else { return nil }
            return self.integer(sig.prefix(32)) + self.integer(sig.suffix(32))
        }
        XCTAssertEqual(calls, 1)
        XCTAssertEqual(shell.isAuthenticated, !cancel, shell.getLastError() ?? "")
    }

    func testHybridKEXAndP256() throws {
        try check(kex: "mlkem768x25519-sha256", cancel: false)
    }

    func testTraditionalKEXAndP256() throws {
        try check(kex: "curve25519-sha256", cancel: false)
    }

    func testCancelledSigner() throws {
        try check(kex: "curve25519-sha256", cancel: true)
    }

    /// Verify the patched SK packet against sshd with a disposable software
    /// authenticator. No hardware token or system UI required.
    func testWebAuthnPacket() throws {
        let rig = try NetworkCutTests.Rig()
        defer { withExtendedLifetime(rig) {} }
        let key = P256.Signing.PrivateKey()
        let rp = "example.test"
        let origin = "https://" + rp
        let method = "sk-ecdsa-sha2-nistp256@openssh.com"
        let blob = field(Data(method.utf8)) + field(Data("nistp256".utf8))
            + field(key.publicKey.x963Representation) + field(Data(rp.utf8))
        try "\(method) \(blob.base64EncodedString())\n".write(
            to: rig.work.appendingPathComponent("authorized_keys"), atomically: true, encoding: .utf8)
        var inner = Data(repeating: 1, count: 8) + blob + Data([1])
        inner += field(Data([1, 2, 3])) + field(Data())
        var pad: UInt8 = 1
        while inner.count % 8 != 0 { inner.append(pad); pad += 1 }
        var envelope = Data("openssh-key-v1\0".utf8)
        envelope += field(Data("none".utf8)) + field(Data("none".utf8)) + field(Data())
        envelope += Data([0, 0, 0, 1]) + field(blob) + field(inner)
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            + envelope.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
            + "\n-----END OPENSSH PRIVATE KEY-----\n"
        let shell = NSRemoteShell().setupConnectionHost("127.0.0.1")
            .setupConnectionPort(NSNumber(value: rig.sshdPort)).setupConnectionTimeout(10)
        defer { shell.destroyPermanently() }
        shell.requestConnectAndWait()
        XCTAssertTrue(shell.isConnected)
        shell.authenticate(with: NSUserName(), skPrivateKey: Data(pem.utf8), origin: origin) { challenge in
            let encoded = challenge.base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
            let json = Data(#"{"type":"webauthn.get","challenge":"\#(encoded)","origin":"\#(origin)","crossOrigin":false}"#.utf8)
            let auth = Data(SHA256.hash(data: Data(rp.utf8))) + Data([1, 0, 0, 0, 1])
            let assertion = NSRemoteShellSKAssertion()
            assertion.authenticatorData = auth
            assertion.clientDataJSON = json
            guard let sig = try? key.signature(for: auth + Data(SHA256.hash(data: json))) else { return nil }
            assertion.signatureDER = sig.derRepresentation
            return assertion
        }
        XCTAssertTrue(shell.isAuthenticated, shell.getLastError() ?? "")
    }
}
