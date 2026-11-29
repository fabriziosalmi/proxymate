//
//  MITMSidecarCATests.swift
//  proxymateTests
//
//  The mitmproxy sidecar must sign with Proxymate's Root CA. Before each
//  start the confdir loses the CA files mitmdump generated for itself, so it
//  cannot fall back to a CA the user never trusted.
//

import XCTest
@testable import proxymate

final class MITMSidecarCATests: XCTestCase {

    private var dir = ""

    override func setUpWithError() throws {
        dir = NSTemporaryDirectory() + "mitm-conf-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o755])
    }

    override func tearDown() {
        try? FileManager.default.removeItem(atPath: dir)
    }

    private func touch(_ name: String) {
        FileManager.default.createFile(atPath: (dir as NSString).appendingPathComponent(name), contents: Data("x".utf8))
    }

    func testGeneratedCAFilesAreRemovedAndOthersKept() throws {
        for f in ["mitmproxy-ca.pem", "mitmproxy-ca.p12", "mitmproxy-ca-cert.pem",
                  "mitmproxy-ca-cert.cer", "mitmproxy-ca-cert.p12", "mitmproxy-dhparam.pem", "config.yaml"] {
            touch(f)
        }
        MITMProxySidecar.prepareConfDir(dir)
        let left = Set(try FileManager.default.contentsOfDirectory(atPath: dir))
        XCTAssertEqual(left, ["mitmproxy-dhparam.pem", "config.yaml"])
    }

    func testConfDirIsOwnerOnly() throws {
        MITMProxySidecar.prepareConfDir(dir)
        let mode = try FileManager.default.attributesOfItem(atPath: dir)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o700)
    }

    func testMissingConfDirIsCreated() throws {
        let fresh = dir + "/nested"
        MITMProxySidecar.prepareConfDir(fresh)
        var isDir: ObjCBool = false
        XCTAssertTrue(FileManager.default.fileExists(atPath: fresh, isDirectory: &isDir) && isDir.boolValue)
    }

    func testCAFileNameIsWhatMitmproxyReads() {
        XCTAssertEqual(MITMProxySidecar.sidecarCAFileName, "mitmproxy-ca.pem")
    }

    // Lines the addon sends with type "log" reach the app's log.
    func testAddonLogEventsBecomeLogLines() {
        let l = MITMProxySidecar.logLine(from: ["type": "log", "level": "info",
                                                "message": "MITM: streaming media (audio/mpeg) from radio.example, auto-excluding"])
        XCTAssertEqual(l?.level, .info)
        XCTAssertEqual(l?.message, "MITM: streaming media (audio/mpeg) from radio.example, auto-excluding")
        XCTAssertEqual(MITMProxySidecar.logLine(from: ["level": "warn", "message": "x"])?.level, .warn)
        XCTAssertEqual(MITMProxySidecar.logLine(from: ["level": "loud", "message": "x"])?.level, .info)
        XCTAssertNil(MITMProxySidecar.logLine(from: ["level": "info"]))
        XCTAssertNil(MITMProxySidecar.logLine(from: ["message": ""]))
        XCTAssertEqual(MITMProxySidecar.logLine(from: ["message": String(repeating: "a", count: 900)])?.message.count, 500)
    }
}
