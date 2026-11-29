//
//  ExfiltrationScanner.swift
//  proxymate
//
//  Scans outbound HTTP request headers, URLs, and query strings for
//  credential/secret exfiltration patterns. Regex patterns are compiled
//  once when packs are loaded, not per-request.
//
//  Every enabled pattern runs on every request; the scanned text is capped
//  at maxScanLength.
//

import Foundation

nonisolated final class ExfiltrationScanner: @unchecked Sendable {

    static let shared = ExfiltrationScanner()

    private let queue = DispatchQueue(label: "proxymate.exfiltration", qos: .userInitiated)

    /// Compiled patterns with their metadata.
    private struct CompiledPattern: Sendable {
        let id: UUID
        let name: String
        let packId: String
        let severity: ExfiltrationPattern.Severity
        let regex: NSRegularExpression
    }

    private var compiled: [CompiledPattern] = []
    private let compiledLock = NSLock()
    /// Longest haystack scanned, in UTF-16 units. Request heads are already
    /// bounded when they are read; this keeps the scan bounded regardless.
    static let maxScanLength = 65_536

    struct ScanResult: Sendable {
        let patternName: String
        let packId: String
        let severity: ExfiltrationPattern.Severity
        let matchPreview: String  // redacted snippet around the match
    }

    // MARK: - Load packs

    func loadPacks(_ packs: [ExfiltrationPack]) {
        queue.async { [weak self] in
            guard let self else { return }
            var newCompiled: [CompiledPattern] = []
            for pack in packs where pack.enabled {
                for pattern in pack.patterns {
                    guard let regex = try? NSRegularExpression(pattern: pattern.regex, options: []) else {
                        continue
                    }
                    newCompiled.append(CompiledPattern(
                        id: pattern.id,
                        name: pattern.name,
                        packId: pack.id,
                        severity: pattern.severity,
                        regex: regex
                    ))
                }
            }
            self.compiledLock.lock()
            self.compiled = newCompiled
            self.compiledLock.unlock()
        }
    }

    // MARK: - Scan

    /// Scans the full header block (request line + headers). Returns the first
    /// match found, or nil if clean. Fast path: if no packs loaded, returns nil
    /// immediately.
    func scan(headers: String, target: String) -> ScanResult? {
        compiledLock.lock()
        let patterns = compiled
        compiledLock.unlock()
        guard !patterns.isEmpty else { return nil }

        // Combine target URL + headers into one string to scan. Every pattern
        // runs on every request: patterns used to be switched off for the
        // session after five scans slower than 50 microseconds, which
        // ordinary 4 KB browser headers reach, so secrets stopped being
        // detected during normal browsing.
        let haystack = target + "\n" + headers
        let nsRange = NSRange(location: 0, length: min((haystack as NSString).length, Self.maxScanLength))

        for i in patterns.indices {
            let match = patterns[i].regex.firstMatch(in: haystack, range: nsRange)
            if let match {
                let matchRange = Range(match.range, in: haystack) ?? haystack.startIndex..<haystack.startIndex
                let preview = Self.redactedPreview(haystack: haystack, range: matchRange)
                return ScanResult(
                    patternName: patterns[i].name,
                    packId: patterns[i].packId,
                    severity: patterns[i].severity,
                    matchPreview: preview
                )
            }
        }
        return nil
    }

    // MARK: - Helpers

    /// Returns a short preview around the match with the actual secret redacted.
    private static func redactedPreview(haystack: String, range: Range<String.Index>) -> String {
        let matchStr = String(haystack[range])
        let redacted: String
        if matchStr.count > 8 {
            let prefix = String(matchStr.prefix(4))
            let suffix = String(matchStr.suffix(4))
            redacted = "\(prefix)****\(suffix)"
        } else {
            redacted = "****"
        }

        // Context: up to 10 chars before
        let contextStart = haystack.index(range.lowerBound, offsetBy: -10, limitedBy: haystack.startIndex) ?? haystack.startIndex
        let before = String(haystack[contextStart..<range.lowerBound])
            .replacingOccurrences(of: "\r\n", with: " ")
            .replacingOccurrences(of: "\n", with: " ")

        return "\(before)\(redacted)"
    }
}
