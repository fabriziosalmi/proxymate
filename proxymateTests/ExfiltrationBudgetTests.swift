//
//  ExfiltrationBudgetTests.swift
//  proxymateTests
//

import XCTest
@testable import proxymate

final class ExfiltrationBudgetTests: XCTestCase {

    /// ~4 KB of ordinary browser headers: long cookies, user agent, accept.
    private let benignHeaders: String = {
        var h = "GET /path/to/page?x=1 HTTP/1.1\r\nHost: shop.example.com\r\n"
        h += "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15\r\n"
        h += "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-GB,en;q=0.9,it;q=0.8\r\n"
        h += "Cookie: " + (0..<40).map { "session_\($0)=\(String(repeating: "abcdef0123456789", count: 5))" }.joined(separator: "; ") + "\r\n\r\n"
        return h
    }()

    private func loadAllPacks() {
        let packs = ExfiltrationPack.builtIn.map { p -> ExfiltrationPack in var q = p; q.enabled = true; return q }
        ExfiltrationScanner.shared.loadPacks(packs)
        let deadline = Date().addingTimeInterval(3)
        while Date() < deadline,
              ExfiltrationScanner.shared.scan(headers: "X-Key: AKIAIOSFODNN7EXAMPLE\r\n", target: "/") == nil {
            usleep(20_000)
        }
    }

    /// Patterns used to be disabled for the rest of the session after five
    /// scans over 50 microseconds, which ordinary large headers reach.
    func testPatternsStayActiveAfterManyLargeBenignScans() {
        loadAllPacks()
        XCTAssertNotNil(ExfiltrationScanner.shared.scan(headers: "X-Key: AKIAIOSFODNN7EXAMPLE\r\n", target: "/"))
        for _ in 0..<30 { _ = ExfiltrationScanner.shared.scan(headers: benignHeaders, target: "/path") }
        usleep(200_000)
        let hit = ExfiltrationScanner.shared.scan(headers: benignHeaders + "X-Key: AKIAIOSFODNN7EXAMPLE\r\n", target: "/path")
        XCTAssertNotNil(hit, "a secret in a large header was not detected after ordinary traffic")
    }
}
