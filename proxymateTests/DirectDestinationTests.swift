//
//  DirectDestinationTests.swift
//  proxymateTests
//
//  Destinations the user adds to skip the proxy (#59). They reach a shell
//  run with administrator rights and the PAC script, so parsing is strict.
//

import XCTest
@testable import proxymate

final class DirectDestinationTests: XCTestCase {

    private func ok(_ raw: String) -> DirectDestination? { try? DirectDestination.parse(raw).get() }
    private func err(_ raw: String) -> DirectEntryError? {
        if case .failure(let e) = DirectDestination.parse(raw) { return e }
        return nil
    }

    func testDomainsAreNormalised() {
        XCTAssertEqual(ok("Corp.Example"), .domain("corp.example"))
        XCTAssertEqual(ok("*.corp.example"), .domain("corp.example"))
        XCTAssertEqual(ok(".corp.example"), .domain("corp.example"))
        XCTAssertEqual(ok("  git.corp-1.example  "), .domain("git.corp-1.example"))
        XCTAssertEqual(ok("headscale.example")?.systemExceptions, ["headscale.example", "*.headscale.example"])
    }

    func testIPv4NetworksAreNormalised() {
        XCTAssertEqual(ok("10.20.0.0/16"), .ipv4(network: "10.20.0.0", prefix: 16))
        XCTAssertEqual(ok("10.20.5.6/16"), .ipv4(network: "10.20.0.0", prefix: 16), "host bits cleared")
        XCTAssertEqual(ok("192.168.1.5"), .ipv4(network: "192.168.1.5", prefix: 32))
        XCTAssertEqual(ok("192.168.1.5")?.display, "192.168.1.5")
        XCTAssertEqual(ok("10.0.0.0/8")?.systemExceptions, ["10.0.0.0/8"])
    }

    func testShellAndScriptMetacharactersAreRefused() {
        for raw in ["a;rm -rf /", "$(id).example", "`id`.example", "x'.example", "x\".example",
                    "corp example", "a|b.example", "a&b.example", "a\nb.example", "c\\d.example",
                    "corp.example\"); return \"DIRECT"] {
            XCTAssertEqual(err(raw), .characters, raw)
        }
    }

    func testBadNetworksAreRefused() {
        XCTAssertEqual(err("10.0.0.0/7"), .tooBroad)
        XCTAssertEqual(err("0.0.0.0/0"), .tooBroad)
        for raw in ["256.1.1.1", "10.0.0", "10.0.0.0.0", "010.1.1.1", "10.0.0.0/33", "10.0.0.0/", "10.0.0.0/8/8"] {
            XCTAssertEqual(err(raw), .ipv4, raw)
        }
    }

    func testBadDomainsAreRefused() {
        XCTAssertEqual(err(""), .empty)
        XCTAssertEqual(err("   "), .empty)
        for raw in ["localhost", "-a.example", "a-.example", "a..example", "example.", "a/b.example",
                    String(repeating: "a", count: 64) + ".example"] {
            XCTAssertEqual(err(raw), .domain, raw)
        }
    }

    func testUserEntriesFollowTheBuiltInListWithoutDuplicates() {
        let list = ProxyManager.bypassList(extra: [.domain("corp.example"), .ipv4(network: "10.0.0.0", prefix: 8)])
        XCTAssertEqual(Array(list.prefix(ProxyManager.bypassList.count)), ProxyManager.bypassList)
        XCTAssertEqual(Array(list.suffix(2)), ["corp.example", "*.corp.example"])
        XCTAssertEqual(list.filter { $0 == "10.0.0.0/8" }.count, 1)
        XCTAssertEqual(ProxyManager.bypassList(extra: []), ProxyManager.bypassList)
    }
}
