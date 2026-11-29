//
//  Allowlist.swift
//  proxymate
//
//  IP/domain allowlist with CIDR range support, optional port and protocol
//  scoping. An allow entry skips block rules and blacklists for that host;
//  the exfiltration scanner and C2 detection still run.
//

import Foundation

nonisolated struct AllowEntry: Identifiable, Codable, Hashable, Sendable {
    var id: UUID = UUID()
    var pattern: String        // IP, CIDR (10.0.0.0/8), or domain
    var port: Int?             // nil = any port
    var proto: Proto?          // nil = any protocol
    var note: String = ""
    var enabled: Bool = true

    enum Proto: String, Codable, CaseIterable, Identifiable, Sendable {
        case http  = "HTTP"
        case https = "HTTPS"
        case any   = "Any"
        var id: String { rawValue }
    }
}

nonisolated enum AllowlistMatcher {

    /// Check if a host:port is allowed by any entry in the allowlist.
    /// Why an allowlist pattern is refused, or nil when it is usable: a
    /// domain (`corp.example`, `*.corp.example`), an IPv4 address or network
    /// (at most /8 wide), or an IPv6 address or network (at most /8 wide).
    /// Anything else would never match, and the PAC script must not receive
    /// it either (#62 review: "a;b.com" turned into a DIRECT rule for ab.com).
    static func validationError(_ raw: String) -> String? {
        let t = raw.trimmingCharacters(in: .whitespaces).lowercased()
        if t.contains(":") {
            let parts = t.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count <= 2, parts[0].allSatisfy({ $0.isHexDigit || $0 == ":" }) else {
                return "Not a valid IPv6 address or network, e.g. fd00::/8."
            }
            var buf = in6_addr()
            guard inet_pton(AF_INET6, String(parts[0]), &buf) == 1 else {
                return "Not a valid IPv6 address or network, e.g. fd00::/8."
            }
            if parts.count == 2 {
                guard let p = Int(parts[1]), (0...128).contains(p) else {
                    return "Not a valid IPv6 address or network, e.g. fd00::/8."
                }
                guard p >= 8 else { return "IPv6 networks wider than /8 would allow too much." }
            }
            return nil
        }
        // A single label ("printer", "nas") is a valid LAN host name here.
        let label = t.hasPrefix("*.") ? String(t.dropFirst(2)) : t
        if (1...63).contains(label.count), label.first != "-", label.last != "-",
           label.allSatisfy({ ("a"..."z").contains($0) || ("0"..."9").contains($0) || $0 == "-" }),
           !label.allSatisfy({ ("0"..."9").contains($0) }) {
            return nil
        }
        if case .failure(let e) = DirectDestination.parse(t) {
            return e == .tooBroad ? "Networks wider than /8 would allow too much of the internet." : e.message
        }
        return nil
    }

    static func isAllowed(host: String, port: Int?, entries: [AllowEntry]) -> Bool {
        let h = host.lowercased()
        for entry in entries where entry.enabled {
            if matchesPattern(host: h, port: port, entry: entry) {
                return true
            }
        }
        return false
    }

    private static func matchesPattern(host: String, port: Int?, entry: AllowEntry) -> Bool {
        // Port check
        if let ep = entry.port, let rp = port, ep != rp { return false }

        let pattern = entry.pattern.lowercased().trimmingCharacters(in: .whitespaces)

        // CIDR check (IPv4 and IPv6)
        if pattern.contains("/") {
            if pattern.contains(":") {
                return IPv6Support.matchesCIDR6(ip: host, cidr: pattern)
            }
            return matchesCIDR(ip: host, cidr: pattern)
        }

        // Exact IP match
        if isIPv4(pattern) {
            return host == pattern
        }

        // Domain match (exact or suffix)
        if pattern.hasPrefix("*.") {
            let suffix = String(pattern.dropFirst(2))
            return host == suffix || host.hasSuffix("." + suffix)
        }
        return host == pattern || host.hasSuffix("." + pattern)
    }

    // MARK: - CIDR matching

    static func matchesCIDR(ip: String, cidr: String) -> Bool {
        let parts = cidr.split(separator: "/")
        guard parts.count == 2,
              let prefix = Int(parts[1]),
              prefix >= 0 && prefix <= 32 else { return false }

        guard let ipNum = ipToUInt32(String(parts[0])),
              let targetNum = ipToUInt32(ip) else { return false }

        if prefix == 0 { return true }
        let mask: UInt32 = ~0 << (32 - prefix)
        return (ipNum & mask) == (targetNum & mask)
    }

    /// Dotted-quad IPv4 literal to integer. Anything else, including names
    /// that contain four numeric labels ("10.0.0.1.evil.com"), is nil: an
    /// allow entry overrides every block, so only real addresses may match.
    static func ipToUInt32(_ ip: String) -> UInt32? {
        guard let octets = RuleEngine.ipv4Octets(ip) else { return nil }
        return (UInt32(octets[0]) << 24) |
               (UInt32(octets[1]) << 16) |
               (UInt32(octets[2]) << 8)  |
                UInt32(octets[3])
    }

    private static func isIPv4(_ s: String) -> Bool {
        RuleEngine.ipv4Octets(s) != nil
    }
}
