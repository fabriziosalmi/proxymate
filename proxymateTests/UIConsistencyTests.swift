//
//  UIConsistencyTests.swift
//  proxymateTests
//

import XCTest
@testable import proxymate

final class UIConsistencyTests: XCTestCase {

    func testAllowlistCountSaysWhenSomeEntriesAreDisabled() {
        XCTAssertEqual(AllowlistSection.countLabel(active: 1, total: 1), "1 entry")
        XCTAssertEqual(AllowlistSection.countLabel(active: 3, total: 3), "3 entries")
        XCTAssertEqual(AllowlistSection.countLabel(active: 2, total: 3), "2 of 3 active")
    }

    /// Lists saved by 0.9.61 and earlier have no lastError key; they must
    /// still load, or every saved blacklist would be dropped on upgrade.
    func testBlacklistSourceSavedWithoutLastErrorStillDecodes() throws {
        var current = BlacklistSource(name: "Old", url: "https://example.invalid/l",
                                      category: .malware, format: .plainDomains)
        current.entryCount = 12
        current.lastError = "boom"
        var obj = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(current)) as? [String: Any])
        XCTAssertNotNil(obj.removeValue(forKey: "lastError"), "fixture must drop the new key")
        let old = try JSONSerialization.data(withJSONObject: obj)
        let s = try JSONDecoder().decode(BlacklistSource.self, from: old)
        XCTAssertEqual(s.entryCount, 12)
        XCTAssertNil(s.lastError)
    }

    func testLogLevelsHaveDistinctSymbolsAndNames() {
        let levels: [LogEntry.Level] = [.info, .warn, .error]
        XCTAssertEqual(Set(levels.map(\.symbol)).count, 3)
        XCTAssertEqual(Set(levels.map(\.displayName)).count, 3)
    }
}
