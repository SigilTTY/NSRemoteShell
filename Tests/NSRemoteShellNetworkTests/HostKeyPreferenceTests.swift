import CryptoKit
import XCTest
@testable import NSRemoteShell

final class HostKeyPreferenceTests: XCTestCase {
    func testSameServerCanPresentThePreviouslyTrustedKey() throws {
        let rig = try NetworkCutTests.Rig(additionalHostKeys: ["ecdsa", "ed25519"])
        defer { withExtendedLifetime(rig) {} }
        let shell = NSRemoteShell().setupConnectionHost("127.0.0.1")
            .setupConnectionPort(NSNumber(value: rig.sshdPort)).setupConnectionTimeout(5)
        defer { shell.destroyPermanently() }

        func fingerprint(_ type: String) throws -> String {
            let url = rig.work.appendingPathComponent("host_\(type).pub")
            let fields = try String(contentsOf: url, encoding: .utf8).split(separator: " ")
            let blob = try XCTUnwrap(Data(base64Encoded: String(fields[1])))
            return "SHA256:" + Data(SHA256.hash(data: blob)).base64EncodedString().dropLast()
        }

        let ed = try fingerprint("ed25519")
        let legacy = try fingerprint("ecdsa")
        shell.requestConnectAndWait()
        XCTAssertEqual(shell.remoteFingerprintSHA256, ed)
        let kex = try XCTUnwrap(shell.negotiatedKeyExchange)

        XCTAssertEqual(shell.negotiatedHostKeyAlgorithm, "ssh-ed25519")
        shell.requestDisconnectAndWait()
        XCTAssertNil(shell.negotiatedHostKeyAlgorithm)
        shell.hostKeyPreference = .preferECDSA
        shell.requestConnectAndWait()
        XCTAssertEqual(shell.remoteFingerprintSHA256, legacy)
        XCTAssertEqual(shell.negotiatedKeyExchange, kex)
        XCTAssertFalse(shell.isAuthenticated)
        XCTAssertEqual(shell.negotiatedHostKeyAlgorithm, "ecdsa-sha2-nistp256")

        shell.hostKeyPreference = .default
        shell.requestConnectAndWait()
        XCTAssertEqual(shell.remoteFingerprintSHA256, ed)
    }

    func testPreferenceDoesNotExcludeOtherKeys() throws {
        let rig = try NetworkCutTests.Rig(additionalHostKeys: ["ed25519"])
        defer { withExtendedLifetime(rig) {} }
        let shell = NSRemoteShell().setupConnectionHost("127.0.0.1")
            .setupConnectionPort(NSNumber(value: rig.sshdPort)).setupConnectionTimeout(5)
        defer { shell.destroyPermanently() }
        shell.hostKeyPreference = .preferECDSA
        shell.requestConnectAndWait()
        XCTAssertEqual(shell.negotiatedHostKeyAlgorithm, "ssh-ed25519")
        XCTAssertNotNil(shell.remoteFingerprintSHA256)
    }
}
