//
//  UpstreamFailureLogTests.swift
//  proxymateTests
//
//  An upstream failure names the request (method and host, never the path
//  or query) and the client's port, so the failing client can be found (#50).
//

import XCTest
import Network
@testable import proxymate

final class UpstreamFailureLogTests: XCTestCase {

    private func summary(_ request: String) -> String {
        ProxySession.requestSummary(Data(request.utf8))
    }

    func testAbsoluteURLKeepsOnlyMethodAndHost() {
        XCTAssertEqual(summary("GET http://ocsp.example.com/MFEwTzBNMEswSTAJBgUrDgMCGgUA?token=abc HTTP/1.1\r\nHost: x\r\n\r\n"),
                       "GET ocsp.example.com")
        XCTAssertEqual(summary("POST http://api.example.com:8080/v1/x HTTP/1.1\r\n\r\n"),
                       "POST api.example.com:8080")
    }

    func testConnectKeepsHostAndPort() {
        XCTAssertEqual(summary("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"),
                       "CONNECT example.com:443")
    }

    func testQueryWithoutPathIsDropped() {
        XCTAssertEqual(summary("GET http://example.com?secret=1 HTTP/1.1\r\n\r\n"), "GET example.com")
    }

    func testGarbageIsNotEchoed() {
        XCTAssertEqual(summary("garbage"), "unparsed request")
        XCTAssertEqual(summary(""), "unparsed request")
    }

    func testClientPortFromEndpoint() {
        XCTAssertEqual(ProxySession.remotePort(.hostPort(host: "127.0.0.1", port: 52731)), 52731)
        XCTAssertNil(ProxySession.remotePort(.unix(path: "/tmp/x")))
    }

    func testMessageFormat() {
        XCTAssertEqual(
            ProxySession.upstreamFailureMessage(upstream: "127.0.0.1:3128", request: "GET ocsp.example.com",
                                                clientPort: 52731, error: "Network is down", path: "path: none"),
            "Upstream 127.0.0.1:3128 failed for GET ocsp.example.com (client port 52731): Network is down [path: none]")
        XCTAssertTrue(ProxySession.upstreamFailureMessage(upstream: "u", request: "r", clientPort: nil,
                                                          error: "e", path: "p").contains("client port unknown"))
    }

    // The quiet close after a delivered response must not hide a real
    // failure: an upstream that refuses the connection still yields a 502
    // and an error line naming the request.
    func testRefusedUpstreamIsStillReported() throws {
        // A port with nothing listening: bind, read the port, close.
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        var addr = sockaddr_in(sin_len: UInt8(MemoryLayout<sockaddr_in>.size), sin_family: sa_family_t(AF_INET),
                               sin_port: 0, sin_addr: in_addr(s_addr: inet_addr("127.0.0.1")), sin_zero: (0,0,0,0,0,0,0,0))
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, len) } }
        _ = withUnsafeMutablePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.getsockname(fd, $0, &len) } }
        let deadPort = UInt16(bigEndian: addr.sin_port)
        Darwin.close(fd)

        let lock = NSLock()
        var logs: [String] = []
        let proxy = LocalProxy()
        proxy.onEvent = { e in
            if case .log(_, let m) = e { lock.lock(); logs.append(m); lock.unlock() }
        }
        var port: UInt16 = 0
        let sem = DispatchSemaphore(value: 0)
        proxy.start(upstream: .init(host: "127.0.0.1", port: deadPort),
                    rules: [], allowlist: [], privacy: PrivacySettings(), blacklistSources: []
        ) { r in if case .success(let p) = r { port = p }; sem.signal() }
        _ = sem.wait(timeout: .now() + 5)
        defer { proxy.stop() }

        let r = exchange(port: port, payload: Data("GET http://refused.test/a?k=v HTTP/1.1\r\nHost: refused.test\r\n\r\n".utf8),
                         seconds: 3)
        XCTAssertTrue(String(decoding: r.response, as: UTF8.self).hasPrefix("HTTP/1.1 502"))
        lock.lock(); let failures = logs.filter { $0.contains("failed for GET refused.test") }; lock.unlock()
        XCTAssertEqual(failures.count, 1, "logs: \(logs)")
    }
}
