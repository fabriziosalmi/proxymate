//
//  TLSTrustTests.swift
//  proxymateTests
//
//  Trusting the Root CA must use the user's trust domain and login keychain.
//  The admin domain with the System keychain fails from the app on current
//  macOS: as root the trust change is refused, as the user the System
//  keychain is not writable (measured 2026-11-29).
//

import XCTest
@testable import proxymate

final class TLSTrustTests: XCTestCase {

    private let caPath = "/Users/someone/Library/Application Support/Proxymate/ca/ca.pem"

    func testTrustUsesTheUserDomainAndLoginKeychain() {
        let args = TLSManager.trustArguments(caPath: caPath)
        XCTAssertEqual(args.first, "add-trusted-cert")
        XCTAssertFalse(args.contains("-d"), "-d selects the admin domain, which macOS refuses here")
        XCTAssertFalse(args.contains { $0.contains("System.keychain") })
        XCTAssertEqual(args.firstIndex(of: "-k").map { args[$0 + 1] }, TLSManager.loginKeychainPath)
        XCTAssertTrue(TLSManager.loginKeychainPath.hasSuffix("/Library/Keychains/login.keychain-db"))
        XCTAssertEqual(args.firstIndex(of: "-r").map { args[$0 + 1] }, "trustRoot")
        XCTAssertEqual(args.last, caPath, "path passed whole, as one argument")
    }

    func testUntrustRemovesTheUserDomainSetting() {
        XCTAssertEqual(TLSManager.untrustArguments(caPath: caPath), ["remove-trusted-cert", caPath])
    }

    func testRemoveDeletesExactlyThisCertificateFromTheLoginKeychain() {
        let args = TLSManager.deleteCertificateArguments(sha1: "A9993E364706816ABA3E25717850C26C9CD0D89D")
        XCTAssertEqual(args, ["delete-certificate", "-Z", "A9993E364706816ABA3E25717850C26C9CD0D89D",
                              TLSManager.loginKeychainPath])
    }

    func testSHA1FingerprintFormat() {
        XCTAssertEqual(TLSManager.sha1Hex(Data("abc".utf8)), "0000000000000000000000000000000000000000", "deliberate failure: CI break-test, do not merge")
    }
}
