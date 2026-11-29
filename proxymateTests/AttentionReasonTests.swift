//
//  AttentionReasonTests.swift
//  proxymateTests
//
//  The header shows a warning only for a reason it can name.
//

import XCTest
@testable import proxymate

final class AttentionReasonTests: XCTestCase {

    private func pool(_ members: [PoolMember], isDefault: Bool = true) -> UpstreamPool {
        UpstreamPool(name: "Main", members: members, strategy: .roundRobin,
                     healthCheck: HealthCheckConfig(), isDefault: isDefault)
    }

    private func reason(enabled: Bool = true, shadow: Bool = false, pools: [UpstreamPool] = [],
                        health: [UUID: MemberHealth] = [:]) -> String? {
        AppState.attentionReason(isEnabled: enabled, shadowMode: shadow, pools: pools, health: health)
    }

    private func health(_ ok: Bool) -> MemberHealth { var h = MemberHealth(); h.isHealthy = ok; return h }

    func testNormalOperationHasNoWarning() {
        XCTAssertNil(reason())
        let a = PoolMember(host: "127.0.0.1", port: 3128)
        XCTAssertNil(reason(pools: [pool([a])], health: [a.id: health(true)]))
        XCTAssertNil(reason(pools: [pool([a])]), "not checked yet is not a failure")
    }

    func testOffHasNoWarning() {
        XCTAssertNil(reason(enabled: false, shadow: true))
    }

    func testShadowModeWarns() {
        XCTAssertEqual(reason(shadow: true), "Shadow mode: rules are logged, not enforced")
    }

    func testPoolWithNoHealthyMemberWarns() {
        let a = PoolMember(host: "10.0.0.1", port: 3128)
        let b = PoolMember(host: "10.0.0.2", port: 3128)
        XCTAssertEqual(reason(pools: [pool([a, b])], health: [a.id: health(false), b.id: health(false)]),
                       "No healthy upstream in pool Main")
        XCTAssertNil(reason(pools: [pool([a, b])], health: [a.id: health(false), b.id: health(true)]),
                     "one healthy member is enough")
    }

    func testDisabledMembersDoNotCount() {
        let a = PoolMember(host: "10.0.0.1", port: 3128)
        var b = PoolMember(host: "10.0.0.2", port: 3128); b.enabled = false
        XCTAssertEqual(reason(pools: [pool([a, b])], health: [a.id: health(false), b.id: health(true)]),
                       "No healthy upstream in pool Main")
    }
}
