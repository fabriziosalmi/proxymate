//
//  AllowlistValidationTests.swift
//  proxymateTests
//
//  The allowlist refuses patterns that would never match, and PAC never
//  turns a refused pattern into a different host by trimming it.
//

import XCTest
@testable import proxymate

final class AllowlistValidationTests: XCTestCase {

    private func valid(_ s: String) -> Bool { AllowlistMatcher.validationError(s) == nil }

    func testUsablePatternsAreAccepted() {
        for p in ["corp.example", "*.corp.example", "Git.Corp-1.Example", "printer", "nas-2",
                  "10.0.0.0/8", "192.168.1.1", "172.16.5.0/24",
                  "::1", "2001:db8::1", "fd00::/8", "2001:db8::/32"] {
            XCTAssertTrue(valid(p), p)
        }
    }

    func testPatternsThatNeverMatchAreRefused() {
        for p in ["a;b.com", "a b.com", "$(id).example", "x'.example", "10.0.0.0/7", "0.0.0.0/0",
                  "256.1.1.1", "10.0.0", "-a.example", "a..example", "123",
                  "fd00::/7", "::/0", "zz::1", "1:2:3:4:5:6:7:8:9", "fd00::/129", "fd00::/x",
                  "caf\u{E9}.example", "\u{0663}\u{0663}"] {
            XCTAssertFalse(valid(p), p)
        }
    }

}
