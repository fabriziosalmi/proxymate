//
//  SessionLifetimeTests.swift
//  proxymateTests
//
//  Sessions end when their connection ends or goes idle, not on a fixed timer.
//

import XCTest
import Network
@testable import proxymate

final class SessionLifetimeTests: XCTestCase {

    private var savedIdle: TimeInterval = 0
    override func setUp() { savedIdle = ProxySession.idleTimeout }
    override func tearDown() { ProxySession.idleTimeout = savedIdle }

    private func startProxy(upstreamPort: UInt16) -> (LocalProxy, UInt16) {
        let proxy = LocalProxy()
        var port: UInt16 = 0
        let sem = DispatchSemaphore(value: 0)
        proxy.start(upstream: .init(host: "127.0.0.1", port: upstreamPort),
                    rules: [], allowlist: [], privacy: PrivacySettings(), blacklistSources: []
        ) { r in if case .success(let p) = r { port = p }; sem.signal() }
        _ = sem.wait(timeout: .now() + 5)
        return (proxy, port)
    }

    /// Finished sessions used to stay tracked for 300 s.
    func testFinishedSessionsAreReleased() throws {
        let upstream = RecordingUpstream(mode: .respondAndClose(64))
        try upstream.start()
        let (proxy, port) = startProxy(upstreamPort: upstream.port)
        defer { proxy.stop(); upstream.stop() }
        for i in 0..<3 {
            let r = exchange(port: port, payload: Data("GET http://ok.test/\(i) HTTP/1.1\r\nHost: ok.test\r\n\r\n".utf8), seconds: 0.5)
            XCTAssertTrue(String(decoding: r.response, as: UTF8.self).hasPrefix("HTTP/1.1 200"))
        }
        let deadline = Date().addingTimeInterval(2)
        while proxy.activeSessionCount > 0 && Date() < deadline { usleep(50_000) }
        XCTAssertEqual(proxy.activeSessionCount, 0)
    }

    /// A tunnel that keeps moving bytes outlives the idle timeout; an idle
    /// one is closed after it.
    func testActiveTunnelSurvivesIdleOneIsClosed() throws {
        ProxySession.idleTimeout = 1
        let upstream = RecordingUpstream(mode: .tunnel("HTTP/1.1 200 Connection Established"))
        try upstream.start()
        let (proxy, port) = startProxy(upstreamPort: upstream.port)
        defer { proxy.stop(); upstream.stop() }

        let connect = Data("CONNECT ok.test:443 HTTP/1.1\r\nHost: ok.test:443\r\n\r\n".utf8)
        let ticks = (0..<10).map { Data("t\($0);".utf8) }   // one every 0.2 s for ~2 s
        let active = exchange(port: port, payload: connect, later: ticks, seconds: 0.4)
        let text = String(decoding: active.response, as: UTF8.self)
        XCTAssertTrue(text.contains("t9;"), "active tunnel was cut: \(text.suffix(40))")

        // Idle tunnel: the client keeps the connection open for 3.5 s and
        // sends nothing after CONNECT; the proxy must close it after ~1 s.
        let clientDone = expectation(description: "idle client")
        var idleResponse = Data()
        DispatchQueue.global().async {
            idleResponse = exchange(port: port, payload: connect, seconds: 3.5).response
            clientDone.fulfill()
        }
        let start = Date()
        var sawSession = false
        var closedAt: TimeInterval?
        while Date().timeIntervalSince(start) < 3.2 {
            let n = proxy.activeSessionCount
            if n > 0 { sawSession = true }
            if sawSession && n == 0 { closedAt = Date().timeIntervalSince(start); break }
            usleep(50_000)
        }
        XCTAssertTrue(sawSession)
        XCTAssertNotNil(closedAt, "idle tunnel was not closed while the client kept it open")
        if let t = closedAt { XCTAssertLessThan(t, 3.0) }
        wait(for: [clientDone], timeout: 5)
        XCTAssertTrue(String(decoding: idleResponse, as: UTF8.self).contains("200"))
    }
}
