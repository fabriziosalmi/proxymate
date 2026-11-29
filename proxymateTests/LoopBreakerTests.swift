import XCTest
@testable import proxymate

final class LoopBreakerTests: XCTestCase {

    var breaker: AgentLoopBreaker!

    override func setUp() {
        breaker = AgentLoopBreaker()
        breaker.configure(LoopBreakerSettings(
            enabled: true,
            identicalThreshold: 3, identicalBlockThreshold: 5,
            identicalWindowSeconds: 10,
            rapidFireThreshold: 10, rapidFireBlockThreshold: 15,
            rapidFireWindowSeconds: 10,
            mcpRepeatThreshold: 2, mcpBlockThreshold: 3,
            mcpWindowSeconds: 10,
            maxCostPerMinuteUSD: 1.0,
            cooldownSeconds: 5
        ))
    }

    // MARK: - Identical body loop

    func testNoDetectionBelowThreshold() {
        let body = "same content".data(using: .utf8)!
        for _ in 0..<2 {
            XCTAssertNil(breaker.check(host: "api.openai.com", bodyData: body))
        }
    }

    func testWarnOnIdenticalThreshold() {
        let body = "same content".data(using: .utf8)!
        var lastResult: AgentLoopBreaker.LoopDetection?
        for _ in 0..<3 {
            lastResult = breaker.check(host: "api.openai.com", bodyData: body)
        }
        XCTAssertNotNil(lastResult)
        XCTAssertEqual(lastResult?.severity, .warn)
        XCTAssertEqual(lastResult?.kind, .identicalLoop)
    }

    func testBlockOnIdenticalBlockThreshold() {
        let body = "same content".data(using: .utf8)!
        var lastResult: AgentLoopBreaker.LoopDetection?
        for _ in 0..<5 {
            lastResult = breaker.check(host: "api.openai.com", bodyData: body)
        }
        XCTAssertNotNil(lastResult)
        XCTAssertEqual(lastResult?.severity, .block)
    }

    func testDifferentBodiesNoLoop() {
        for i in 0..<20 {
            let body = "different content \(i)".data(using: .utf8)!
            let result = breaker.check(host: "api.openai.com", bodyData: body)
            // Should never trigger identical loop (rapid-fire might at 10+)
            if let r = result {
                XCTAssertNotEqual(r.kind, .identicalLoop)
            }
        }
    }

    // MARK: - MCP loop

    func testMCPLoopWarn() {
        let body = "{\"method\":\"tools/call\",\"params\":{\"name\":\"read\"}}".data(using: .utf8)!
        var lastResult: AgentLoopBreaker.LoopDetection?
        for _ in 0..<2 {
            lastResult = breaker.check(host: "mcp.server.com", bodyData: body, mcpMethod: "tools/call")
        }
        XCTAssertNotNil(lastResult)
        XCTAssertEqual(lastResult?.kind, .mcpLoop)
        XCTAssertEqual(lastResult?.severity, .warn)
    }

    func testMCPLoopDetected() {
        // mcpRepeatThreshold=2, mcpBlockThreshold=3
        // Each call with same method+body should increment MCP counter
        let body = "{\"method\":\"tools/call\"}".data(using: .utf8)!
        var results: [AgentLoopBreaker.LoopDetection?] = []
        for _ in 0..<4 {
            results.append(breaker.check(host: "mcp.server.com", bodyData: body, mcpMethod: "tools/call"))
        }
        // At least one result should be non-nil (either warn or block)
        let detections = results.compactMap { $0 }.filter { $0.kind == .mcpLoop }
        XCTAssertFalse(detections.isEmpty, "Should detect MCP loop after repeated calls")
    }

    // MARK: - Cost runaway

    func testCostRunaway() {
        // maxCostPerMinuteUSD = 1.0, each call with cost=0.4
        // After 3 calls = $1.2 > $1.0 limit
        for _ in 0..<2 {
            _ = breaker.check(host: "api.openai.com", bodyData: nil, cost: 0.4)
        }
        // Third call should trigger cost runaway (accumulated $1.2)
        let result = breaker.check(host: "api.openai.com", bodyData: nil, cost: 0.4)
        XCTAssertNotNil(result)
        XCTAssertEqual(result?.kind, .costRunaway)
        XCTAssertEqual(result?.severity, .block)
    }

    // MARK: - Reset

    func testResetClearsState() {
        let body = "looping".data(using: .utf8)!
        for _ in 0..<5 {
            _ = breaker.check(host: "api.openai.com", bodyData: body)
        }
        breaker.reset()
        let result = breaker.check(host: "api.openai.com", bodyData: body)
        XCTAssertNil(result, "After reset, first request should not trigger")
    }

    // MARK: - Disabled

    func testDisabledReturnsNil() {
        breaker.configure(LoopBreakerSettings(enabled: false))
        let body = "same".data(using: .utf8)!
        for _ in 0..<100 {
            XCTAssertNil(breaker.check(host: "x.com", bodyData: body))
        }
    }
}

/// The app records AI cost after each response with recordCost; the
/// per-minute cap must use it on the next request.
final class LoopBreakerCostCapTests: XCTestCase {
    func testRecordedCostTripsTheCapOnTheNextRequest() {
        let breaker = AgentLoopBreaker()
        var s = LoopBreakerSettings()
        s.enabled = true
        s.maxCostPerMinuteUSD = 1.0
        breaker.configure(s)
        XCTAssertNil(breaker.check(host: "api.openai.com", bodyData: nil))
        breaker.recordCost(1.2)
        let result = breaker.check(host: "api.openai.com", bodyData: nil)
        XCTAssertEqual(result?.kind, .costRunaway)
        XCTAssertEqual(result?.severity, .block)
    }
}
