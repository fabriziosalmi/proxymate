//
//  LogCopyTests.swift
//  proxymateTests
//
//  Copied log lines carry date, time and level, and several lines come out
//  oldest first, so they read like the log file when pasted.
//

import XCTest
@testable import proxymate

final class LogCopyTests: XCTestCase {

    private let utc = TimeZone(identifier: "UTC")!

    private func entry(_ seconds: TimeInterval, _ level: LogEntry.Level, _ msg: String) -> LogEntry {
        LogEntry(timestamp: Date(timeIntervalSince1970: 1_796_000_000 + seconds), level: level, message: msg)
    }

    func testOneLine() {
        XCTAssertEqual(entry(0, .warn, "BLOCKED doubleclick.net").copyLine(timeZone: utc),
                       "2026-11-30 00:53:20 WARN BLOCKED doubleclick.net")
    }

    func testSeveralLinesOldestFirst() {
        let lines = [entry(2, .error, "third"), entry(0, .info, "first"), entry(1, .warn, "second")]
        XCTAssertEqual(LogEntry.copyText(lines, timeZone: utc), """
            2026-11-30 00:53:20 INFO first
            2026-11-30 00:53:21 WARN second
            2026-11-30 00:53:22 ERROR third
            """)
    }

    func testNoEntriesGiveEmptyText() {
        XCTAssertEqual(LogEntry.copyText([], timeZone: utc), "")
    }
}
