//
//  BlacklistManager.swift
//  proxymate
//
//  Downloads, parses, and caches bulk blacklists (TOR exits, ad domains,
//  malware, etc.). Uses Set<String> for O(1) lookups. Persists parsed
//  sets to disk so restarts don't require re-downloading.
//

import Foundation
import os

/// Probabilistic set for O(1) domain pre-filtering. False positives OK (verified by Set),
/// false negatives impossible. Uses ~1.2 MB for 1M entries at 1% FP rate.
nonisolated private struct BloomFilter: Sendable {
    private var bits: [UInt64]
    private let bitCount: Int
    private let hashCount: Int

    init(expectedCount: Int, fpRate: Double = 0.01) {
        let m = max(64, Int(Double(-expectedCount) * log(fpRate) / (log(2) * log(2))))
        bitCount = m
        bits = [UInt64](repeating: 0, count: (m + 63) / 64)
        hashCount = max(1, Int(Double(m) / Double(max(1, expectedCount)) * log(2)))
    }

    mutating func insert(_ item: String) {
        for i in 0..<hashCount {
            let idx = hash(item, seed: UInt64(i)) % bitCount
            bits[idx / 64] |= 1 << (idx % 64)
        }
    }

    func mightContain(_ item: String) -> Bool {
        for i in 0..<hashCount {
            let idx = hash(item, seed: UInt64(i)) % bitCount
            if bits[idx / 64] & (1 << (idx % 64)) == 0 { return false }
        }
        return true
    }

    private func hash(_ s: String, seed: UInt64) -> Int {
        var h = seed &+ 0xcbf29ce484222325
        for byte in s.utf8 {
            h ^= UInt64(byte)
            h = h &* 0x100000001b3
        }
        return Int(h & 0x7FFFFFFFFFFFFFFF)
    }
}

nonisolated final class BlacklistManager: @unchecked Sendable {

    static let shared = BlacklistManager()

    private let queue = DispatchQueue(label: "proxymate.blacklist", qos: .utility)
    private let cacheDir: URL

    /// domain → set of source IDs that block it
    private var domainSets: [UUID: Set<String>] = [:]
    /// IP → set of source IDs that block it
    private var ipSets: [UUID: Set<String>] = [:]
    /// Bloom filter for fast negative lookups across all domain sets
    private var bloomFilter = BloomFilter(expectedCount: 1024)
    /// os_unfair_lock: fastest lock on Apple Silicon, no priority inversion.
    private var setsLock = os_unfair_lock()
    /// Cached aggregate counts. Recomputed on every mutation
    /// (refresh / load / clear) and read O(1) from the UI's 1 Hz
    /// statsTick. Without these, `uniqueEntries` would re-allocate a
    /// `Set<String>` and union every domain across every list every
    /// second the user is on the Lists tab — with TOR exits + Steven
    /// Black + URLhaus enabled that's 200–500k hash inserts/sec on the
    /// main thread, all while holding `setsLock` (which also gates the
    /// proxy's hot-path `lookup()`).
    private var _cachedTotalEntries: Int = 0
    private var _cachedUniqueEntries: Int = 0

    /// URLSession that bypasses system proxy (avoids circular dependency).
    private let directSession: URLSession = {
        let config = URLSessionConfiguration.default
        config.connectionProxyDictionary = [:]  // empty = no proxy
        config.timeoutIntervalForRequest = 30
        return URLSession(configuration: config)
    }()

    private init() {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        cacheDir = appSupport.appendingPathComponent("Proxymate/blacklists", isDirectory: true)
        try? FileManager.default.createDirectory(at: cacheDir, withIntermediateDirectories: true)
    }

    // MARK: - Lookup (called from proxy queue, must be fast)

    struct BlockResult: Sendable {
        let sourceName: String
        let category: BlacklistSource.BlacklistCategory
    }

    /// Check if a host (domain or IP) is in any enabled blacklist.
    /// Bloom filter provides O(1) fast-reject for the common case (not blocked).
    func lookup(host: String, enabledSources: [BlacklistSource]) -> BlockResult? {
        let h = host.lowercased()
        os_unfair_lock_lock(&setsLock)
        let bloom = bloomFilter
        let domains = domainSets
        let ips = ipSets
        os_unfair_lock_unlock(&setsLock)
        // Fast path: the bloom filter says none of the host or its parent
        // domains is in any list. Parents must be probed too, or a listed
        // domain never blocks its subdomains.
        if !Self.lookupCandidates(h).contains(where: { bloom.mightContain($0) }) { return nil }
        for source in enabledSources where source.enabled {
            if let d = domains[source.id] {
                if d.contains(h) || Self.matchesParentDomain(h, in: d) {
                    return BlockResult(sourceName: source.name, category: source.category)
                }
            }
            if let i = ips[source.id], i.contains(h) {
                return BlockResult(sourceName: source.name, category: source.category)
            }
        }
        return nil
    }

    /// The host itself plus, for names, each parent down to two labels
    /// (the same set matchesParentDomain checks).
    static func lookupCandidates(_ host: String) -> [String] {
        if RuleEngine.ipv4Octets(host) != nil { return [host] }
        var out = [host]
        var parts = host.split(separator: ".")
        while parts.count > 2 {
            parts.removeFirst()
            out.append(parts.joined(separator: "."))
        }
        return out
    }

    private static func matchesParentDomain(_ host: String, in domains: Set<String>) -> Bool {
        var parts = host.split(separator: ".")
        while parts.count > 2 {
            parts.removeFirst()
            if domains.contains(parts.joined(separator: ".")) { return true }
        }
        return false
    }

    // MARK: - Download & parse

    func refresh(source: BlacklistSource,
                 completion: @escaping @Sendable (Result<Int, Error>) -> Void) {
        queue.async { [weak self] in
            guard let self else { return }
            guard let url = URL(string: source.url), Self.isAllowedFeedURL(url) else {
                completion(.failure(BLError.invalidURL))
                return
            }
            let task = self.directSession.dataTask(with: url) { [weak self] data, response, error in
                guard let self else { return }
                self.queue.async {
                    // On any failure keep blocking with the cached copy, but
                    // report the failure: a cache hit is not a fresh list.
                    func fail(_ e: Error) {
                        self.loadFromDisk(source: source)
                        completion(.failure(e))
                    }
                    if let error { fail(error); return }
                    if let problem = Self.checkDownload(response: response, byteCount: data?.count ?? 0) {
                        fail(problem); return
                    }
                    guard let data,
                          let text = String(data: data, encoding: .utf8) else {
                        fail(BLError.parseError); return
                    }

                    let entries = Self.parse(text: text, format: source.format)
                    let count = entries.domains.count + entries.ips.count
                    // An error page or a changed format parses to nothing;
                    // do not overwrite the cache with it.
                    guard count > 0 else { fail(BLError.noEntries); return }

                    self.install(sourceID: source.id, domains: entries.domains, ips: entries.ips)

                    // Cache to disk
                    self.saveToDisk(source: source, entries: entries)

                    completion(.success(count))
                }
            }
            task.resume()
        }
    }

    /// Load all enabled sources from disk cache (called at app startup).
    func loadCachedSources(_ sources: [BlacklistSource]) {
        queue.async { [weak self] in
            guard let self else { return }
            for source in sources where source.enabled {
                _ = self.loadFromDisk(source: source)
            }
        }
    }

    /// Stores a source's parsed entries (an empty set keeps the previous one)
    /// and rebuilds the lookup structures.
    func install(sourceID: UUID, domains: Set<String>, ips: Set<String>) {
        os_unfair_lock_lock(&setsLock)
        if !domains.isEmpty { domainSets[sourceID] = domains }
        if !ips.isEmpty { ipSets[sourceID] = ips }
        rebuildBloomFilter()
        recomputeStatsLocked()
        os_unfair_lock_unlock(&setsLock)
    }

    /// Rebuild bloom filter from all domain and IP sets. Must be called with setsLock held.
    private func rebuildBloomFilter() {
        let totalCount = domainSets.values.reduce(0) { $0 + $1.count }
            + ipSets.values.reduce(0) { $0 + $1.count }
        var bloom = BloomFilter(expectedCount: max(1024, totalCount))
        for set in domainSets.values {
            for domain in set { bloom.insert(domain) }
        }
        // IP lists (TOR exits, plain-IP feeds) go in too, or lookup's
        // bloom fast path rejects every listed IP.
        for set in ipSets.values {
            for ip in set { bloom.insert(ip) }
        }
        bloomFilter = bloom
    }

    func clearSource(_ id: UUID) {
        queue.async { [weak self] in
            guard let self else { return }
            os_unfair_lock_lock(&self.setsLock)
            self.domainSets.removeValue(forKey: id)
            self.ipSets.removeValue(forKey: id)
            self.rebuildBloomFilter()
            self.recomputeStatsLocked()
            os_unfair_lock_unlock(&self.setsLock)
        }
    }

    func entryCount(for id: UUID) -> Int {
        os_unfair_lock_lock(&setsLock)
        let n = (domainSets[id]?.count ?? 0) + (ipSets[id]?.count ?? 0)
        os_unfair_lock_unlock(&setsLock)
        return n
    }

    /// Total entries across all sources (may include duplicates across
    /// sources). O(1) — served from the cache that is updated on every
    /// mutation under `setsLock`.
    var totalEntries: Int {
        os_unfair_lock_lock(&setsLock)
        let n = _cachedTotalEntries
        os_unfair_lock_unlock(&setsLock)
        return n
    }

    /// Unique entries (deduplicated across all sources). O(1) for the
    /// same reason — see `_cachedUniqueEntries` doc above for why the
    /// hot recompute was a real perf problem on the Lists tab.
    var uniqueEntries: Int {
        os_unfair_lock_lock(&setsLock)
        let n = _cachedUniqueEntries
        os_unfair_lock_unlock(&setsLock)
        return n
    }

    /// Refresh the cached aggregate counts. Caller MUST hold `setsLock`.
    /// Cheap-ish — one full union over all domain sets — but that's the
    /// price of O(1) reads, paid once per mutation instead of once per
    /// second per UI tick.
    private func recomputeStatsLocked() {
        let totalDomains = domainSets.values.reduce(0) { $0 + $1.count }
        let totalIPs = ipSets.values.reduce(0) { $0 + $1.count }
        _cachedTotalEntries = totalDomains + totalIPs

        if domainSets.isEmpty && ipSets.isEmpty {
            _cachedUniqueEntries = 0
        } else {
            var allDomains = Set<String>()
            for set in domainSets.values { allDomains.formUnion(set) }
            var allIPs = Set<String>()
            for set in ipSets.values { allIPs.formUnion(set) }
            _cachedUniqueEntries = allDomains.count + allIPs.count
        }
    }

    /// Number of active sources.
    var activeSourceCount: Int {
        os_unfair_lock_lock(&setsLock)
        let n = domainSets.count + ipSets.count
        os_unfair_lock_unlock(&setsLock)
        return n
    }

    // MARK: - Parsing

    private struct ParsedEntries {
        var domains: Set<String> = []
        var ips: Set<String> = []
    }

    private static func parse(text: String, format: BlacklistSource.ListFormat) -> ParsedEntries {
        var result = ParsedEntries()
        let lines = text.split(omittingEmptySubsequences: true, whereSeparator: \.isNewline)

        for rawLine in lines {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("!") { continue }

            switch format {
            case .plainDomains:
                let domain = line.lowercased()
                if Self.isValidDomain(domain) { result.domains.insert(domain) }

            case .plainIPs:
                let ip = line.lowercased()
                if Self.isValidIP(ip) { result.ips.insert(ip) }

            case .hosts:
                // Format: 0.0.0.0 domain  or  127.0.0.1 domain
                let parts = line.split(separator: " ", maxSplits: 1, omittingEmptySubsequences: true)
                guard parts.count == 2 else { continue }
                let addr = parts[0]
                guard addr == "0.0.0.0" || addr == "127.0.0.1" else { continue }
                let domain = String(parts[1]).lowercased()
                    .trimmingCharacters(in: .whitespaces)
                    .components(separatedBy: "#").first?
                    .trimmingCharacters(in: .whitespaces) ?? ""
                if domain != "localhost" && Self.isValidDomain(domain) {
                    result.domains.insert(domain)
                }

            case .adblockPlus:
                // Format: ||domain.com^ or ||domain.com
                if line.hasPrefix("||") {
                    var domain = String(line.dropFirst(2))
                    if domain.hasSuffix("^") { domain = String(domain.dropLast()) }
                    domain = domain.lowercased()
                    if Self.isValidDomain(domain) { result.domains.insert(domain) }
                }
            }
        }

        return result
    }

    private static func isValidDomain(_ s: String) -> Bool {
        !s.isEmpty && s.contains(".") && !s.contains(" ") && s.count < 256
    }

    private static func isValidIP(_ s: String) -> Bool {
        let parts = s.split(separator: ".")
        return parts.count == 4 && parts.allSatisfy { UInt8($0) != nil }
    }

    // MARK: - Disk cache

    private func cacheFile(for source: BlacklistSource) -> URL {
        cacheDir.appendingPathComponent("\(source.id.uuidString).txt")
    }

    private func saveToDisk(source: BlacklistSource, entries: ParsedEntries) {
        let all = entries.domains.union(entries.ips)
        let text = all.joined(separator: "\n")
        try? text.write(to: cacheFile(for: source), atomically: true, encoding: .utf8)
    }

    @discardableResult
    private func loadFromDisk(source: BlacklistSource) -> Int {
        let path = cacheFile(for: source)
        guard let text = try? String(contentsOf: path, encoding: .utf8) else { return 0 }
        let entries = Self.parse(text: text, format: .plainDomains) // cached as plain list
        // Also try IPs
        let ipEntries = Self.parse(text: text, format: .plainIPs)
        install(sourceID: source.id, domains: entries.domains, ips: ipEntries.ips)
        return entries.domains.count + ipEntries.ips.count
    }

    /// HTTPS only; plain HTTP is accepted for loopback (local lists, tests),
    /// since a list fetched over HTTP elsewhere can be altered in transit.
    static func isAllowedFeedURL(_ url: URL) -> Bool {
        switch url.scheme?.lowercased() {
        case "https": return url.host != nil
        case "http": return ["127.0.0.1", "localhost", "::1"].contains(url.host ?? "")
        default: return false
        }
    }

    static let maxFeedBytes = 64 * 1024 * 1024

    /// Rejects a response that is not a 2xx or is larger than maxFeedBytes.
    static func checkDownload(response: URLResponse?, byteCount: Int) -> BLError? {
        if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            return .httpStatus(http.statusCode)
        }
        if byteCount > maxFeedBytes { return .tooLarge(byteCount) }
        return nil
    }

    enum BLError: LocalizedError, Equatable {
        case invalidURL
        case parseError
        case httpStatus(Int)
        case tooLarge(Int)
        case noEntries
        var errorDescription: String? {
            switch self {
            case .invalidURL: return "Invalid blacklist URL (HTTPS required)"
            case .parseError: return "Failed to parse blacklist"
            case .httpStatus(let c): return "Server answered HTTP \(c)"
            case .tooLarge(let n): return "List is too large (\(n / 1_048_576) MB, limit 64 MB)"
            case .noEntries: return "No entries found in the downloaded list"
            }
        }
    }
}
