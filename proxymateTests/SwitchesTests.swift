//
//  SwitchesTests.swift
//  proxymateTests
//
//  Settings that the UI offers must do what their label says.
//

import XCTest
@testable import proxymate

final class SwitchesTests: XCTestCase {

    private final class Events: @unchecked Sendable {
        private let lock = NSLock()
        private var items: [LocalProxy.Event] = []
        func add(_ e: LocalProxy.Event) { lock.lock(); items.append(e); lock.unlock() }
        var agentDetections: Int { lock.lock(); defer { lock.unlock() }
            return items.filter { if case .agentDetected = $0 { return true }; return false }.count }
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

    // #25: the tracking-cookie list names "fr" (Facebook) exactly, and
    // prefixes only for the underscore families such as _ga_XXXX.
    func testTrackingCookieMatching() {
        XCTAssertTrue(PrivacySettings.isTrackingCookie("fr"))
        XCTAssertTrue(PrivacySettings.isTrackingCookie("_ga"))
        XCTAssertTrue(PrivacySettings.isTrackingCookie("_ga_abc123"))
        XCTAssertFalse(PrivacySettings.isTrackingCookie("frontend_session"))
        XCTAssertFalse(PrivacySettings.isTrackingCookie("french_pref"))
    }

    // #25: shadow mode must not block, mock rules included: the request
    // has to reach the upstream instead of getting the fake answer.
    func testShadowModeDoesNotMock() throws {
        let upstream = RecordingUpstream(mode: .respondAndClose(2))
        try upstream.start()
        let proxy = LocalProxy()
        var port: UInt16 = 0
        let sem = DispatchSemaphore(value: 0)
        proxy.start(upstream: .init(host: "127.0.0.1", port: upstream.port),
                    rules: [WAFRule(name: "m", kind: .mockDomain, pattern: "mock.test")],
                    allowlist: [], privacy: PrivacySettings(), blacklistSources: []
        ) { r in if case .success(let p) = r { port = p }; sem.signal() }
        _ = sem.wait(timeout: .now() + 5)
        defer { proxy.stop(); upstream.stop() }
        proxy.updateShadowMode(true)
        _ = exchange(port: port, payload: Data("GET http://mock.test/shadow HTTP/1.1\r\nHost: mock.test\r\n\r\n".utf8), seconds: 0.5)
        XCTAssertTrue(upstream.text.contains("/shadow"), "in shadow mode the request reaches the upstream")
    }

    // #20: an agent set to Allow is not logged; Audit Only is.
    func testAllowPolicyIsSilentAndAuditLogs() throws {
        let agent = "GET http://agent.test/v1 HTTP/1.1\r\nHost: agent.test\r\nUser-Agent: claude-code/1.0\r\n\r\n"
        try withProxy { proxy, port, events in
            var ai = AIAgentSettings()
            if let i = ai.policies.firstIndex(where: { $0.agentId == "claude-code" }) { ai.policies[i].action = .allow }
            proxy.updateDetectionSettings(c2: C2Settings(), beaconing: BeaconingSettings(), aiAgents: ai)
            XCTAssertEqual(status(port, agent), "HTTP/1.1 200")
            XCTAssertEqual(events.agentDetections, 0, "Allow means no audit entry")
            if let i = ai.policies.firstIndex(where: { $0.agentId == "claude-code" }) { ai.policies[i].action = .audit }
            proxy.updateDetectionSettings(c2: C2Settings(), beaconing: BeaconingSettings(), aiAgents: ai)
            XCTAssertEqual(status(port, agent), "HTTP/1.1 200")
            XCTAssertEqual(events.agentDetections, 1)
        }
    }
}
