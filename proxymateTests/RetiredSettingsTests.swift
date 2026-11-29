//
//  RetiredSettingsTests.swift
//  proxymateTests
//
//  Settings of removed features are deleted on load, and nothing else is.
//

import XCTest
@testable import proxymate

final class RetiredSettingsTests: XCTestCase {

    private var suiteName = ""
    private var defaults: UserDefaults!

    override func setUp() {
        suiteName = "proxymate.tests.retired.\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suiteName)
    }

    override func tearDown() {
        defaults.removePersistentDomain(forName: suiteName)
    }

    // #48: per-app process rules were saved but never enforced.
    func testSavedProcessRulesAreRemoved() {
        defaults.set(Data(#"[{"bundleId":"com.example","action":"block"}]"#.utf8),
                     forKey: "proxymate.processrules.v1")
        defaults.set(Data("{}".utf8), forKey: "proxymate.c2.v1")

        AppState.removeRetiredSettings(defaults: defaults)

        XCTAssertNil(defaults.object(forKey: "proxymate.processrules.v1"))
        XCTAssertNotNil(defaults.object(forKey: "proxymate.c2.v1"), "live settings stay")
    }
}
