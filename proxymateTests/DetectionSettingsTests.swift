//
//  DetectionSettingsTests.swift
//  proxymateTests
//
//  The user's C2 and AI agent settings must reach the proxy.
//

import XCTest
@testable import proxymate

final class DetectionSettingsTests: XCTestCase {

    private func withProxy(_ body: (LocalProxy, UInt16) throws -> Void) throws {
        let upstream = RecordingUpstream(mode: .respondAndClose(2))
        try upstream.start()
        let proxy = LocalProxy()
        var port: UInt16 = 0
        let sem = DispatchSemaphore(value: 0)
        proxy.start(upstream: .init(host: "127.0.0.1", port: upstream.port),
                    rules: [], allowlist: [], privacy: PrivacySettings(), blacklistSources: []
        ) { r in if case .success(let p) = r { port = p }; sem.signal() }
        _ = sem.wait(timeout: .now() + 5)
        defer { proxy.stop(); upstream.stop() }
        try body(proxy, port)
    }

    private func status(_ port: UInt16, _ request: String) -> String {
        let r = exchange(port: port, payload: Data(request.utf8), seconds: 0.5)
        return String(String(decoding: r.response, as: UTF8.self).prefix(12))
    }

    private let c2Request = "GET http://shop.test/ga.js HTTP/1.1\r\nHost: shop.test\r\n\r\n"

    func testC2DefaultsToAlertOnly() {
        XCTAssertTrue(C2Settings().enabled)
        XCTAssertEqual(C2Settings().action, .alert)
    }

    func testC2SettingsReachTheProxy() throws {
        try withProxy { proxy, port in
            XCTAssertEqual(status(port, c2Request), "HTTP/1.1 200", "default C2 setting only alerts")
            var c2 = C2Settings(); c2.action = .block
            proxy.updateDetectionSettings(c2: c2, beaconing: BeaconingSettings(), aiAgents: AIAgentSettings())
            XCTAssertEqual(status(port, c2Request), "HTTP/1.1 403", "Block reaches the proxy")
            c2.enabled = false
            proxy.updateDetectionSettings(c2: c2, beaconing: BeaconingSettings(), aiAgents: AIAgentSettings())
            XCTAssertEqual(status(port, c2Request), "HTTP/1.1 200", "turning C2 off reaches the proxy")
        }
    }

    func testAgentBlockPolicyBlocks() throws {
        let agentRequest = "GET http://agent.test/v1 HTTP/1.1\r\nHost: agent.test\r\nUser-Agent: claude-code/1.0\r\n\r\n"
        try withProxy { proxy, port in
            XCTAssertEqual(status(port, agentRequest), "HTTP/1.1 200", "audit by default")
            var ai = AIAgentSettings()
            if let i = ai.policies.firstIndex(where: { $0.agentId == "claude-code" }) { ai.policies[i].action = .block }
            proxy.updateDetectionSettings(c2: C2Settings(), beaconing: BeaconingSettings(), aiAgents: ai)
            XCTAssertEqual(status(port, agentRequest), "HTTP/1.1 403")
        }
    }
}

final class C2AlertMigrationTests: XCTestCase {

    private func freshDefaults() -> UserDefaults {
        let name = "proxymate.tests.c2migration.\(UUID().uuidString)"
        let d = UserDefaults(suiteName: name)!
        d.removePersistentDomain(forName: name)
        return d
    }

    private func store(_ s: C2Settings, _ d: UserDefaults) {
        d.set(try! JSONEncoder().encode(s), forKey: "c2")
    }

    private func stored(_ d: UserDefaults) -> C2Settings? {
        d.data(forKey: "c2").flatMap { try? JSONDecoder().decode(C2Settings.self, from: $0) }
    }

    func testSavedBlockBecomesAlertOnce() {
        let d = freshDefaults()
        store(C2Settings(enabled: true, action: .block), d)
        XCTAssertTrue(C2Settings.migrateSavedBlockToAlert(defaults: d, key: "c2"))
        XCTAssertEqual(stored(d)?.action, .alert)
        XCTAssertEqual(stored(d)?.enabled, true)

        // A Block chosen after the migration stays.
        store(C2Settings(enabled: true, action: .block), d)
        XCTAssertFalse(C2Settings.migrateSavedBlockToAlert(defaults: d, key: "c2"))
        XCTAssertEqual(stored(d)?.action, .block)
    }

    func testAlertAndMissingSettingsAreLeftAlone() {
        let d = freshDefaults()
        XCTAssertFalse(C2Settings.migrateSavedBlockToAlert(defaults: d, key: "c2"))
        XCTAssertNil(d.data(forKey: "c2"))

        let d2 = freshDefaults()
        store(C2Settings(enabled: false, action: .alert), d2)
        XCTAssertFalse(C2Settings.migrateSavedBlockToAlert(defaults: d2, key: "c2"))
        XCTAssertEqual(stored(d2), C2Settings(enabled: false, action: .alert))
    }
}
