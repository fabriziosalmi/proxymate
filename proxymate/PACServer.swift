//
//  PACServer.swift
//  proxymate
//
//  Serves a dynamic PAC (Proxy Auto-Configuration) file on localhost.
//  macOS system proxy can be pointed at this URL via networksetup
//  -setautoproxyurl, which catches apps that respect PAC but ignore
//  HTTP_PROXY env vars (most Electron apps, Python requests, etc.).
//
//  The PAC script routes:
//  - Allowed domains → DIRECT (bypass proxy entirely)
//  - Everything else → PROXY 127.0.0.1:<localPort>
//
//  PAC is regenerated dynamically when rules change.
//

import Foundation
import Network

nonisolated struct PACSettings: Codable, Hashable, Sendable {
    var enabled: Bool = false
    var port: Int = 9280                  // PAC server port
    var mode: PACMode = .allTraffic

    enum PACMode: String, Codable, CaseIterable, Identifiable, Sendable {
        case allTraffic   = "All Traffic"      // everything through proxy
        case smartBypass  = "Smart Bypass"     // allowlist → DIRECT, rest → proxy
        var id: String { rawValue }
    }
}

nonisolated final class PACServer: @unchecked Sendable {

    static let shared = PACServer()

    private let queue = DispatchQueue(label: "proxymate.pac", qos: .userInitiated)
    private var listener: NWListener?
    private var proxyPort: UInt16 = 0
    private var directDomains: [String] = []
    private var extraDirect: [DirectDestination] = []
    private var socks5Port: UInt16 = 0
    private var settings = PACSettings()

    // MARK: - Lifecycle

    func start(settings: PACSettings, proxyPort: UInt16, socks5Port: UInt16,
               directDomains: [String]) {
        queue.async { [weak self] in
            guard let self else { return }
            self.stop()
            self.settings = settings
            self.proxyPort = proxyPort
            self.socks5Port = socks5Port
            self.directDomains = directDomains

            guard settings.port > 0 && settings.port <= 65535,
                  let nwPort = NWEndpoint.Port(rawValue: UInt16(settings.port)) else {
                // Previously returned silently — UI toggle could stay "on"
                // with an out-of-range port (0, 70000) and no server. Log
                // loudly so it surfaces in the app log + Console.
                NSLog("[PACServer] invalid port \(settings.port) — server not started")
                return
            }

            let params = NWParameters.tcp
            params.allowLocalEndpointReuse = true
            params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: nwPort)

            let l: NWListener
            do {
                l = try NWListener(using: params)
            } catch {
                NSLog("[PACServer] bind on :\(settings.port) failed: \(error.localizedDescription)")
                return
            }
            l.newConnectionHandler = { [weak self] conn in
                self?.handleRequest(conn)
            }
            l.start(queue: self.queue)
            self.listener = l
        }
    }

    func stop() {
        listener?.cancel()
        listener = nil
    }

    func updateDirectDomains(_ domains: [String]) {
        queue.async { [weak self] in
            self?.directDomains = domains
        }
    }

    /// The user's own destinations that skip the proxy (Proxies → Direct).
    func updateExtraDirect(_ entries: [DirectDestination]) {
        queue.async { [weak self] in
            self?.extraDirect = entries
        }
    }

    func updateProxyPort(_ port: UInt16) {
        queue.async { [weak self] in
            self?.proxyPort = port
        }
    }

    // MARK: - HTTP handler

    private func handleRequest(_ conn: NWConnection) {
        conn.start(queue: queue)
        conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { [weak self] data, _, _, _ in
            guard let self else { conn.cancel(); return }
            let pac = self.generatePAC()
            let response = """
            HTTP/1.1 200 OK\r
            Content-Type: application/x-ns-proxy-autoconfig\r
            Content-Length: \(pac.utf8.count)\r
            Cache-Control: no-cache\r
            Connection: close\r
            \r
            \(pac)
            """
            conn.send(content: response.data(using: .utf8), completion: .contentProcessed { _ in
                conn.cancel()
            })
        }
    }

    // MARK: - PAC generation

    private func generatePAC() -> String {
        Self.script(mode: settings.mode, proxyPort: proxyPort,
                    socks5Port: socks5Port, directDomains: directDomains,
                    extraDirect: extraDirect)
    }

    /// Destinations sent DIRECT in every mode, from the same lists as the
    /// system proxy exceptions (ProxyManager): plain host names, localhost,
    /// IPv4 literals in local and overlay-VPN ranges, and local or overlay
    /// domain suffixes. A name that merely starts with "10." or "127." is
    /// not an IPv4 literal and goes through the proxy.
    static func localDirectBlock(extra: [DirectDestination] = []) -> String {
        var ranges = ProxyManager.bypassIPv4Ranges
        var domainSuffixes = ProxyManager.bypassDomainSuffixes
        for e in extra {
            switch e {
            case .ipv4(let n, let p): ranges.append((n, p))
            case .domain(let d): domainSuffixes.append(d)
            }
        }
        let nets = ranges.map { r -> String in
            let mask = r.prefix == 0 ? 0 : UInt32.max << (32 - UInt32(r.prefix))
            let m = [24, 16, 8, 0].map { String((mask >> UInt32($0)) & 0xFF) }.joined(separator: ".")
            return "isInNet(host, \"\(r.network)\", \"\(m)\")"
        }.joined(separator: " ||\n             ")
        // A suffix covers the name itself and every name under it.
        let suffixes = domainSuffixes
            .map { "host == \"\($0)\" || dnsDomainIs(host, \".\($0)\")" }.joined(separator: " || ")
        return """
            // Local and overlay-VPN destinations direct.
            if (isPlainHostName(host) || host == "localhost" || \(suffixes)) {
                return "DIRECT";
            }
            if (/^\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}$/.test(host) &&
                (\(nets))) {
                return "DIRECT";
            }
        """
    }

    static func script(mode: PACSettings.PACMode, proxyPort: UInt16,
                       socks5Port: UInt16, directDomains: [String],
                       extraDirect: [DirectDestination] = []) -> String {
        let proxy = "PROXY 127.0.0.1:\(proxyPort)"
        let socks = socks5Port > 0 ? "; SOCKS5 127.0.0.1:\(socks5Port)" : ""
        let fallback = "\(proxy)\(socks); DIRECT"
        let localDirect = localDirectBlock(extra: extraDirect)

        switch mode {
        case .allTraffic:
            return """
            function FindProxyForURL(url, host) {
            \(localDirect)
                return "\(fallback)";
            }
            """

        case .smartBypass:
            // Sanitize domains to prevent JavaScript injection in PAC script
            let safeDomains = directDomains.map { $0.filter { $0.isASCII && "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._*-".contains($0) } }
            let conditions = safeDomains.filter { !$0.isEmpty }.map { domain -> String in
                if domain.hasPrefix("*.") {
                    let suffix = String(domain.dropFirst(2))
                    return "    if (dnsDomainIs(host, \".\(suffix)\") || host == \"\(suffix)\") return \"DIRECT\";"
                } else {
                    return "    if (host == \"\(domain)\" || dnsDomainIs(host, \".\(domain)\")) return \"DIRECT\";"
                }
            }.joined(separator: "\n")

            return """
            function FindProxyForURL(url, host) {
            \(localDirect)
                // Allowlisted domains bypass proxy
            \(conditions)
                // Everything else through proxy
                return "\(fallback)";
            }
            """
        }
    }

    /// The URL that should be set as the system auto-proxy URL.
    var pacURL: String {
        "http://127.0.0.1:\(settings.port)/proxy.pac"
    }
}

// MARK: - System proxy integration

extension PACServer {

    /// Set the system auto-proxy URL to our PAC server.
    static func applySystemPAC(port: Int) async throws {
        let shell = """
        networksetup -listallnetworkservices | tail -n +2 | grep -v '^\\*' | while IFS= read -r svc; do
          networksetup -setautoproxyurl "$svc" "http://127.0.0.1:\(port)/proxy.pac"
          networksetup -setautoproxystate "$svc" on
        done
        """
        try await Task.detached(priority: .userInitiated) {
            try PrivilegedHelper.shared.runAsRoot(shell)
        }.value
    }

    /// Clear the system auto-proxy URL.
    static func clearSystemPAC() async throws {
        let shell = """
        networksetup -listallnetworkservices | tail -n +2 | grep -v '^\\*' | while IFS= read -r svc; do
          networksetup -setautoproxystate "$svc" off
          networksetup -setautoproxyurl "$svc" ""
        done
        """
        try await ProxyManager.clearPAC(shell: shell)
    }
}
