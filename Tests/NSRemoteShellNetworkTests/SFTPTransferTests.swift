//
//  SFTPTransferTests.swift
//
//  Uploads and downloads ride the SFTP subsystem, never an `scp` exec:
//  servers that only offer SFTP (bastion hosts proxying the subsystem,
//  `ForceCommand internal-sftp` accounts) never answer an scp request, and
//  a transfer used to hang until the channel open timed out.
//
//  Needs an SSH server with SFTP. To prove the no-scp part, point it at one
//  that allows nothing else — e.g. a throwaway sshd with
//  `ForceCommand internal-sftp`:
//
//    NSREMOTESHELL_TEST_HOST=… NSREMOTESHELL_TEST_PORT=22 \
//    NSREMOTESHELL_TEST_USER=… NSREMOTESHELL_TEST_PASSWORD=… \
//    swift test --filter SFTPTransfer
//
//  Key auth instead of a password: NSREMOTESHELL_TEST_KEY=<private key path>.
//

import XCTest
@testable import NSRemoteShell

final class SFTPTransferTests: XCTestCase {
    private var shell: NSRemoteShell!
    private var remoteDir = ""
    private var localDir: URL!

    override func setUpWithError() throws {
        let env = ProcessInfo.processInfo.environment
        guard let host = env["NSREMOTESHELL_TEST_HOST"],
              let user = env["NSREMOTESHELL_TEST_USER"] else {
            throw XCTSkip("set NSREMOTESHELL_TEST_HOST/USER and PASSWORD or KEY to run")
        }
        let port = env["NSREMOTESHELL_TEST_PORT"].flatMap(Int.init) ?? 22

        shell = NSRemoteShell()
            .setupConnectionHost(host)
            .setupConnectionPort(NSNumber(value: port))
            .setupConnectionTimeout(NSNumber(value: 10))
        shell.requestConnectAndWait()
        XCTAssertTrue(shell.isConnected, shell.getLastError() ?? "no error")
        if let keyPath = env["NSREMOTESHELL_TEST_KEY"] {
            let key = try String(contentsOfFile: keyPath, encoding: .utf8)
            shell.authenticate(with: user, andPublicKey: nil, andPrivateKey: key, andPassword: nil)
        } else if let password = env["NSREMOTESHELL_TEST_PASSWORD"] {
            shell.authenticate(with: user, andPassword: password)
        } else {
            throw XCTSkip("set NSREMOTESHELL_TEST_PASSWORD or NSREMOTESHELL_TEST_KEY")
        }
        XCTAssertTrue(shell.isAuthenticated, shell.getLastError() ?? "no error")
        shell.requestConnectFileTransferAndWait()
        XCTAssertTrue(shell.isConnectedFileTransfer, shell.getLastFileTransferError() ?? "no error")

        let home = try XCTUnwrap(shell.requestRealpath(at: "."))
        remoteDir = "\(home)/nsremoteshell-sftp-test-\(UUID().uuidString)"
        XCTAssertTrue(shell.requestCreateDirAndWait(remoteDir))

        localDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nsremoteshell-sftp-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: localDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let shell, shell.isConnectedFileTransfer, !remoteDir.isEmpty {
            _ = shell.requestDelete(forFileAndWait: remoteDir,
                                    withProgressBlock: { _ in },
                                    withContinuationHandler: { true })
        }
        shell?.requestDisconnectAndWait()
        if let localDir { try? FileManager.default.removeItem(at: localDir) }
    }

    // MARK: Helpers

    private func makeLocalFile(_ name: String, bytes: Int) throws -> URL {
        var data = Data(count: bytes)
        data.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            arc4random_buf(base, bytes)
        }
        let url = localDir.appendingPathComponent(name)
        try data.write(to: url)
        return url
    }

    // Progress is delivered on the main queue, which never runs while a
    // test blocks on the transfer — so cancellation counts continuation
    // checks instead of bytes.
    private func upload(_ url: URL, to dir: String, cancelAfterChecks: Int64? = nil) -> Bool {
        let checks = ProgressBox()
        return shell.requestUpload(forFileAndWait: url.path, toDirectory: dir,
            onProgress: { _, _, _ in },
            withContinuationHandler: {
                guard let limit = cancelAfterChecks else { return true }
                checks.value += 1
                return checks.value < limit
            })
    }

    private func download(_ remote: String, to local: URL) -> Bool {
        shell.requestDownload(fromFileAndWait: remote, toLocalPath: local.path,
            onProgress: { _, _, _ in }, withContinuationHandler: { true })
    }

    private final class ProgressBox: @unchecked Sendable {
        private let lock = NSLock()
        private var _value: Int64 = 0
        var value: Int64 {
            get { lock.withLock { _value } }
            set { lock.withLock { _value = newValue } }
        }
    }

    // MARK: Tests

    func testRoundTripKeepsEveryByte() throws {
        let source = try makeLocalFile("payload.bin", bytes: 3 * 1024 * 1024 + 12345)
        XCTAssertTrue(upload(source, to: remoteDir), shell.getLastFileTransferError() ?? "")

        let info = try XCTUnwrap(shell.requestFileInfo(at: "\(remoteDir)/payload.bin"))
        XCTAssertEqual(info.size?.intValue, 3 * 1024 * 1024 + 12345)

        let back = localDir.appendingPathComponent("back.bin")
        XCTAssertTrue(download("\(remoteDir)/payload.bin", to: back), shell.getLastFileTransferError() ?? "")
        XCTAssertEqual(try Data(contentsOf: back), try Data(contentsOf: source))
    }

    func testEmptyFileRoundTrips() throws {
        let source = try makeLocalFile("empty.txt", bytes: 0)
        XCTAssertTrue(upload(source, to: remoteDir), shell.getLastFileTransferError() ?? "")
        let back = localDir.appendingPathComponent("empty-back.txt")
        XCTAssertTrue(download("\(remoteDir)/empty.txt", to: back), shell.getLastFileTransferError() ?? "")
        XCTAssertEqual(try Data(contentsOf: back).count, 0)
    }

    // Overwriting with a shorter file must not leave the old tail behind,
    // on either side.
    func testOverwriteTruncates() throws {
        let long = try makeLocalFile("same.bin", bytes: 200_000)
        XCTAssertTrue(upload(long, to: remoteDir))
        let shortData = Data("short".utf8)
        try shortData.write(to: long)
        XCTAssertTrue(upload(long, to: remoteDir), shell.getLastFileTransferError() ?? "")

        let back = localDir.appendingPathComponent("same-back.bin")
        try Data(count: 50_000).write(to: back) // stale local bytes to truncate
        XCTAssertTrue(download("\(remoteDir)/same.bin", to: back))
        XCTAssertEqual(try Data(contentsOf: back), shortData)
    }

    func testMissingRemoteFileSaysSo() throws {
        let back = localDir.appendingPathComponent("never.bin")
        XCTAssertFalse(download("\(remoteDir)/does-not-exist.bin", to: back))
        let error = shell.getLastFileTransferError() ?? ""
        XCTAssertTrue(error.contains("no such file"), error)
    }

    func testUploadIntoMissingDirectorySaysSo() throws {
        let source = try makeLocalFile("orphan.bin", bytes: 10)
        XCTAssertFalse(upload(source, to: "\(remoteDir)/no/such/dir"))
        let error = shell.getLastFileTransferError() ?? ""
        XCTAssertTrue(error.contains("no such file"), error)
    }

    func testCancelStopsTheUpload() throws {
        let source = try makeLocalFile("big.bin", bytes: 16 * 1024 * 1024)
        XCTAssertFalse(upload(source, to: remoteDir, cancelAfterChecks: 3))
        XCTAssertTrue(shell.isConnectedFileTransfer, "a cancel must leave the SFTP channel usable")
        // The channel still works after the cancel.
        let small = try makeLocalFile("after-cancel.bin", bytes: 1000)
        XCTAssertTrue(upload(small, to: remoteDir), shell.getLastFileTransferError() ?? "")
    }

    func testDirectoryDownloadRecurses() throws {
        let sub = "\(remoteDir)/tree"
        XCTAssertTrue(shell.requestCreateDirAndWait(sub))
        let a = try makeLocalFile("a.bin", bytes: 70_000)
        let b = try makeLocalFile("b.bin", bytes: 1)
        XCTAssertTrue(upload(a, to: sub))
        XCTAssertTrue(upload(b, to: sub))

        let target = localDir.appendingPathComponent("tree")
        XCTAssertTrue(download(sub, to: target), shell.getLastFileTransferError() ?? "")
        XCTAssertEqual(try Data(contentsOf: target.appendingPathComponent("a.bin")), try Data(contentsOf: a))
        XCTAssertEqual(try Data(contentsOf: target.appendingPathComponent("b.bin")), try Data(contentsOf: b))
    }
}
