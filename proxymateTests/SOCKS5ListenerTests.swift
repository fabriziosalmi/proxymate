//
//  SOCKS5ListenerTests.swift
//  proxymateTests
//

import XCTest
import Network
@testable import proxymate

final class SOCKS5ListenerTests: XCTestCase {

    private func freePort() -> UInt16 {
        let fd = socket(AF_INET, SOCK_STREAM, 0); defer { close(fd) }
        var addr = sockaddr_in(); addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1"); addr.sin_port = 0
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        withUnsafeMutablePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            _ = Darwin.bind(fd, $0, len); _ = Darwin.getsockname(fd, $0, &len) } }
        return UInt16(bigEndian: addr.sin_port)
    }

    /// Sends a SOCKS5 greeting offering no-auth and returns the reply bytes.
    private func greet(port: UInt16) -> Data? {
        let conn = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!, using: .tcp)
        let done = expectation(description: "reply")
        var reply: Data?
        conn.stateUpdateHandler = { st in
            if case .ready = st {
                conn.send(content: Data([0x05, 0x01, 0x00]), completion: .contentProcessed { _ in
                    conn.receive(minimumIncompleteLength: 2, maximumLength: 2) { d, _, _, _ in
                        reply = d; done.fulfill()
                    }
                })
            }
            if case .failed = st { done.fulfill() }
        }
        conn.start(queue: .global())
        wait(for: [done], timeout: 3)
        conn.cancel()
        return reply
    }

    /// start() called stop(), which only queued the cancel; it then ran after
    /// the new listener was assigned and cancelled it.
    func testListenerAcceptsConnectionsAfterStart() {
        let port = freePort()
        let l = SOCKS5Listener()
        l.start(port: port, rules: [], allowlist: [], blacklistSources: [])
        defer { l.stop() }
        XCTAssertTrue(MITMProxySidecar.waitForLocalPort(port, timeout: 2), "listener never accepted")
        XCTAssertEqual(greet(port: port), Data([0x05, 0x00]))
    }

    func testRestartKeepsTheListenerUp() {
        let port = freePort()
        let l = SOCKS5Listener()
        l.start(port: port, rules: [], allowlist: [], blacklistSources: [])
        XCTAssertTrue(MITMProxySidecar.waitForLocalPort(port, timeout: 2))
        l.start(port: port, rules: [], allowlist: [], blacklistSources: [])
        defer { l.stop() }
        usleep(300_000)
        XCTAssertEqual(greet(port: port), Data([0x05, 0x00]))
    }
}
