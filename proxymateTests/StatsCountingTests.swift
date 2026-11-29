//
//  StatsCountingTests.swift
//  proxymateTests
//
//  Every response the proxy blocks is counted once, whatever stopped it,
//  so the Stats total matches what the user's apps saw.
//

import XCTest
@testable import proxymate

final class StatsCountingTests: XCTestCase {

    private final class Events: @unchecked Sendable {
        private let lock = NSLock()
        private var items: [LocalProxy.Event] = []
        func add(_ e: LocalProxy.Event) { lock.lock(); items.append(e); lock.unlock() }
        var denied: Int { lock.lock(); defer { lock.unlock() }
            return items.filter { if case .denied = $0 { return true }; return false }.count }
        var allowed: Int { lock.lock(); defer { lock.unlock() }
            return items.filter { if case .allowed = $0 { return true }; return false }.count }
    }

    private func withProxy(rules: [WAFRule] = [], _ body: (LocalProxy, UInt16, Events) throws -> Void) throws {
        let upstream = RecordingUpstream(mode: .respondAndClose(2))
        try upstream.start()
        let proxy = LocalProxy()
        let events = Events()
        proxy.onEvent = { events.add($0) }
        var port: UInt16 = 0
        let sem = DispatchSemaphore(value: 0)
        proxy.start(upstream: .init(host: "127.0.0.1", port: upstream.port),
                    rules: rules, allowlist: [], privacy: PrivacySettings(), blacklistSources: []
        ) { r in if case .success(let p) = r { port = p }; sem.signal() }
        _ = sem.wait(timeout: .now() + 5)
        defer { proxy.stop(); upstream.stop() }
        try body(proxy, port, events)
    }

    private func status(_ port: UInt16, _ request: String) -> String {
        let r = exchange(port: port, payload: Data(request.utf8), seconds: 0.5)
        return String(String(decoding: r.response, as: UTF8.self).prefix(12))
    }

    func testBlockRuleCountsOneDenied() throws {
        let rule = WAFRule(name: "t", kind: .blockDomain, pattern: "blocked.test")
        try withProxy(rules: [rule]) { _, port, events in
            XCTAssertEqual(status(port, "GET http://blocked.test/ HTTP/1.1\r\nHost: blocked.test\r\n\r\n"), "HTTP/1.1 403")
            XCTAssertEqual(events.denied, 1)
            XCTAssertEqual(events.allowed, 0)
        }
    }

    func testC2BlockIsCountedAsDenied() throws {
        try withProxy { proxy, port, events in
            proxy.updateDetectionSettings(c2: C2Settings(enabled: true, action: .block),
                                          beaconing: BeaconingSettings(), aiAgents: AIAgentSettings())
            XCTAssertEqual(status(port, "GET http://shop.test/ga.js HTTP/1.1\r\nHost: shop.test\r\n\r\n"), "HTTP/1.1 403")
            XCTAssertEqual(events.denied, 1, "a C2 block used to reach no counter")
        }
    }

    func testAllowedRequestIsNotDenied() throws {
        try withProxy { _, port, events in
            XCTAssertEqual(status(port, "GET http://ok.test/ HTTP/1.1\r\nHost: ok.test\r\n\r\n"), "HTTP/1.1 200")
            XCTAssertEqual(events.denied, 0)
            XCTAssertEqual(events.allowed, 1)
        }
    }

    func testResetTrafficKeepsAIFigures() {
        var s = AppState.Stats()
        s.requestsAllowed = 5; s.requestsDenied = 2; s.requestsBlocked = 1; s.blacklistBlocked = 1
        s.c2Detections = 3; s.cacheHits = 4; s.aiRequests = 7; s.aiTotalCostUSD = 1.5
        let now = Date()
        s.resetTraffic(since: now)
        XCTAssertEqual(s.totalRequests, 0)
        XCTAssertEqual(s.requestsBlocked + s.blacklistBlocked + s.c2Detections + s.cacheHits, 0)
        XCTAssertEqual(s.aiRequests, 7)
        XCTAssertEqual(s.aiTotalCostUSD, 1.5)
        XCTAssertEqual(s.enabledSince, now)
    }
}
