//
//  PACRoutingTests.swift
//  proxymateTests
//
//  Runs the generated PAC script in JavaScriptCore and checks where each
//  host goes. Local networks and overlay VPNs (Tailscale, NetBird) go
//  DIRECT: their names resolve only through the VPN's DNS, which Squid
//  cannot use.
//

import XCTest
import JavaScriptCore
@testable import proxymate

final class PACRoutingTests: XCTestCase {

    // The PAC helpers browsers provide, enough for the generated script.
    private let helpers = """
    function isPlainHostName(h) { return h.indexOf('.') < 0; }
    function dnsDomainIs(h, d) { return h.length >= d.length && h.substring(h.length - d.length) === d; }
    function ip4(s) { var p = s.split('.'); return (((+p[0]) << 24) | ((+p[1]) << 16) | ((+p[2]) << 8) | (+p[3])) >>> 0; }
    function isInNet(h, pat, mask) { var m = ip4(mask); return ((ip4(h) & m) >>> 0) === ((ip4(pat) & m) >>> 0); }
    """

    private func route(_ host: String, mode: PACSettings.PACMode = .allTraffic,
                       direct: [String] = [], extra: [DirectDestination] = []) -> String {
        let script = PACServer.script(mode: mode, proxyPort: 8080, socks5Port: 0, directDomains: direct,
                                      extraDirect: extra)
        let ctx = JSContext()!
        ctx.exceptionHandler = { _, e in XCTFail("PAC error: \(e?.toString() ?? "?")") }
        ctx.evaluateScript(helpers)
        ctx.evaluateScript(script)
        return ctx.objectForKeyedSubscript("FindProxyForURL")
            .call(withArguments: ["http://\(host)/", host]).toString()
    }

    private func assertDirect(_ host: String, file: StaticString = #filePath, line: UInt = #line) {
        for mode in [PACSettings.PACMode.allTraffic, .smartBypass] {
            XCTAssertEqual(route(host, mode: mode), "DIRECT", "\(host) in \(mode)", file: file, line: line)
        }
    }

    private func assertProxied(_ host: String, file: StaticString = #filePath, line: UInt = #line) {
        for mode in [PACSettings.PACMode.allTraffic, .smartBypass] {
            XCTAssertTrue(route(host, mode: mode).hasPrefix("PROXY 127.0.0.1:8080"), "\(host) in \(mode)",
                          file: file, line: line)
        }
    }

    func testOverlayVPNsGoDirect() {
        assertDirect("100.101.2.3")                       // Tailscale / NetBird address
        assertDirect("100.64.0.1")
        assertDirect("100.127.255.254")
        assertDirect("laptop.tail1234.ts.net")            // Tailscale MagicDNS
        assertDirect("peer.netbird.cloud")                // NetBird
    }

    func testCGNATEdgesAndLookalikesAreProxied() {
        assertProxied("100.63.255.255")
        assertProxied("100.128.0.1")
        assertProxied("ts.net.example.com")
        assertProxied("evilts.net")
    }

    func testLocalNetworksGoDirect() {
        assertDirect("127.0.0.1")
        assertDirect("10.1.2.3")
        assertDirect("172.16.0.1")
        assertDirect("172.31.255.254")                    // /12, not /16
        assertDirect("192.168.1.10")
        assertDirect("169.254.10.1")
        assertDirect("nas.local")
        assertDirect("printer")
        assertDirect("localhost")
    }

    func testPublicDestinationsAreProxied() {
        assertProxied("example.com")
        assertProxied("172.32.0.1")
        assertProxied("10.evil.com")                      // not an IPv4 literal
        assertProxied("8.8.8.8")
    }

    func testSmartBypassStillHonoursAllowlist() {
        XCTAssertEqual(route("docs.example.org", mode: .smartBypass, direct: ["*.example.org"]), "DIRECT")
        XCTAssertTrue(route("docs.example.org", mode: .allTraffic, direct: ["*.example.org"]).hasPrefix("PROXY"))
    }

    func testSystemExceptionsMatchThePACLists() {
        let list = ProxyManager.bypassList
        for entry in ["localhost", "::1", "fd7a:115c:a1e0::/48", "127.0.0.0/8", "10.0.0.0/8",
                      "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
                      "*.local", "*.ts.net", "*.netbird.cloud"] {
            XCTAssertTrue(list.contains(entry), entry)
        }
        XCTAssertEqual(list.count, 12)
    }

    // #59: the user's own destinations go DIRECT in both modes.
    func testUserDestinationsGoDirect() {
        let extra: [DirectDestination] = [.domain("corp.example"), .ipv4(network: "203.0.113.0", prefix: 24)]
        for mode in [PACSettings.PACMode.allTraffic, .smartBypass] {
            XCTAssertEqual(route("corp.example", mode: mode, extra: extra), "DIRECT")
            XCTAssertEqual(route("git.corp.example", mode: mode, extra: extra), "DIRECT")
            XCTAssertEqual(route("203.0.113.77", mode: mode, extra: extra), "DIRECT")
            XCTAssertTrue(route("notcorp.example", mode: mode, extra: extra).hasPrefix("PROXY"))
            XCTAssertTrue(route("203.0.114.1", mode: mode, extra: extra).hasPrefix("PROXY"))
        }
    }

    // An allowlist entry with characters a domain cannot have is skipped,
    // not trimmed: "a;b.com" must not become a DIRECT rule for ab.com.
    func testInvalidAllowlistEntryIsSkippedNotTrimmed() {
        XCTAssertTrue(route("ab.com", mode: .smartBypass, direct: ["a;b.com"]).hasPrefix("PROXY"))
        XCTAssertTrue(route("ab.com", mode: .smartBypass, direct: ["a b.com", "a\"b.com"]).hasPrefix("PROXY"))
        XCTAssertEqual(route("ok.example", mode: .smartBypass, direct: ["a;b.com", "ok.example"]), "DIRECT")
    }
}
