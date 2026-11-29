//
//  LocalProxy.swift
//  proxymate
//
//  In-process HTTP/HTTPS forward proxy. Bound to 127.0.0.1 on a random port.
//  When the user enables Proxymate, the OS proxy is set to point at this
//  listener; we apply the WAF + privacy header stripping, then forward the
//  raw request to the upstream proxy chosen by the user.
//
//  Built on Network.framework — no third-party dependencies.
//

import Foundation
import Network

nonisolated final class LocalProxy: @unchecked Sendable {

    // MARK: - Public types

    struct Upstream: Sendable, Equatable {
        let host: String
        let port: UInt16
    }

    enum Event: Sendable {
        case started(port: UInt16)
        case stopped
        case allowed(host: String, method: String)
        case blocked(host: String, ruleName: String)
        /// One per response the proxy blocked (403, tarpit or mock), whatever
        /// stopped it. Stats count totals from this event only.
        case denied
        case blacklisted(host: String, sourceName: String, category: String)
        case exfiltration(host: String, patternName: String, severity: String, preview: String)
        case privacyStripped(host: String, actions: [String])
        case cacheHit(host: String, url: String)
        case cacheMiss(host: String, url: String)
        case mitmIntercepted(host: String)
        case beaconing(host: String, path: String, intervalSec: Double, count: Int)
        case c2Detected(host: String, framework: String, indicator: String, confidence: String)
        case agentDetected(host: String, agent: String, indicator: String)
        case mcpDetected(host: String, method: String)
        case aiDetected(host: String, provider: String)
        case aiBlocked(host: String, provider: String, reason: String)
        case aiUsage(provider: String, model: String, promptTokens: Int, completionTokens: Int, cost: Double)
        case log(LogEntry.Level, String)
    }

    enum LocalProxyError: LocalizedError {
        case alreadyRunning
        case listenerFailed(String)
        var errorDescription: String? {
            switch self {
            case .alreadyRunning: return "Local proxy is already running"
            case .listenerFailed(let m): return m
            }
        }
    }

    // MARK: - State (queue-confined)

    private let queue = DispatchQueue(label: "proxymate.localproxy", qos: .userInitiated)
    private var listener: NWListener?
    private var sessionCounter = 0
    private var activeSessions: [Int: ProxySession] = [:]
    private var rulesSnapshot: [WAFRule] = []
    private var allowlistSnapshot: [AllowEntry] = []
    private var privacySnapshot = PrivacySettings()
    private var blacklistSourcesSnapshot: [BlacklistSource] = []
    private var mitmSnapshot = MITMSettings()
    private var wafShadowMode = false
    private var beaconingSettings = BeaconingSettings()
    private var c2Settings = C2Settings()
    private var aiAgentSettings = AIAgentSettings()
    private let ruleEngine = RuleEngine()
    private var upstream: Upstream?
    private var startCompletion: (@Sendable (Result<UInt16, Error>) -> Void)?

    var onEvent: (@Sendable (Event) -> Void)?

    // MARK: - Lifecycle

    func start(upstream: Upstream,
               rules: [WAFRule],
               allowlist: [AllowEntry] = [],
               privacy: PrivacySettings,
               blacklistSources: [BlacklistSource],
               mitm: MITMSettings = MITMSettings(),
               completion: @escaping @Sendable (Result<UInt16, Error>) -> Void) {
        queue.async { [weak self] in
            guard let self else { return }
            if self.listener != nil {
                completion(.failure(LocalProxyError.alreadyRunning))
                return
            }
            self.upstream = upstream
            self.rulesSnapshot = rules
            self.ruleEngine.compile(rules: rules)
            self.allowlistSnapshot = allowlist
            self.privacySnapshot = privacy
            self.blacklistSourcesSnapshot = blacklistSources
            self.mitmSnapshot = mitm
            self.startCompletion = completion
            do {
                let params = NWParameters.tcp
                params.allowLocalEndpointReuse = true
                // Loopback only, like the PAC, SOCKS5 and metrics listeners.
                // Without this NWListener binds every interface and the proxy
                // is reachable from the LAN as an open relay.
                params.requiredLocalEndpoint = Self.loopbackEndpoint
                let listener = try NWListener(using: params)
                listener.stateUpdateHandler = { [weak self] state in
                    self?.handleListenerState(state, listener: listener)
                }
                listener.newConnectionHandler = { [weak self] conn in
                    self?.handle(client: conn)
                }
                self.listener = listener
                listener.start(queue: self.queue)

                // Start mitmproxy sidecar if MITM enabled
                if mitm.enabled, let up = self.upstream {
                    MITMProxySidecar.shared.onEvent = self.onEvent
                    do {
                        let mitmPort = try MITMProxySidecar.shared.start(
                            upstreamHost: up.host, upstreamPort: up.port)
                        self.onEvent?(.log(.info, "mitmproxy sidecar on port \(mitmPort)"))
                    } catch {
                        self.onEvent?(.log(.error, "mitmproxy failed: \(error.localizedDescription)"))
                    }
                }
            } catch {
                self.startCompletion = nil
                completion(.failure(error))
            }
        }
    }

    func stop() {
        queue.async { [weak self] in
            guard let self else { return }
            self.listener?.cancel()
            self.listener = nil
            self.upstream = nil
            // Drain in-flight sessions: finish() cancels their connections.
            for session in self.activeSessions.values { session.finish() }
            self.activeSessions.removeAll()
            MITMProxySidecar.shared.stop()
            self.onEvent?(.stopped)
        }
    }

    func updateRules(_ rules: [WAFRule]) {
        queue.async { [weak self] in
            self?.rulesSnapshot = rules
            self?.ruleEngine.compile(rules: rules)
        }
    }

    func updateAllowlist(_ entries: [AllowEntry]) {
        queue.async { [weak self] in self?.allowlistSnapshot = entries }
    }

    func updateUpstream(_ upstream: Upstream) {
        queue.async { [weak self] in self?.upstream = upstream }
    }

    func updatePrivacy(_ privacy: PrivacySettings) {
        queue.async { [weak self] in self?.privacySnapshot = privacy }
    }

    func updateBlacklistSources(_ sources: [BlacklistSource]) {
        queue.async { [weak self] in self?.blacklistSourcesSnapshot = sources }
    }

    /// Applies new TLS interception settings. When interception is turned
    /// on or off while the proxy runs, the mitmdump sidecar is started or
    /// stopped too; it used to start only with the proxy. `completion`
    /// gets the start error, if any, on the main queue.
    func updateMITM(_ settings: MITMSettings,
                    completion: (@MainActor @Sendable (Error?) -> Void)? = nil) {
        queue.async { [weak self] in
            guard let self else { return }
            let wasEnabled = self.mitmSnapshot.enabled
            self.mitmSnapshot = settings
            guard self.listener != nil, settings.enabled != wasEnabled else { return }
            if !settings.enabled {
                MITMProxySidecar.shared.stop()
                return
            }
            guard let up = self.upstream else { return }
            let onEvent = self.onEvent
            // Starting waits for the sidecar's port; keep that off the
            // proxy queue so traffic is not held up meanwhile.
            DispatchQueue.global(qos: .userInitiated).async {
                MITMProxySidecar.shared.onEvent = onEvent
                var failure: Error?
                do {
                    let port = try MITMProxySidecar.shared.start(upstreamHost: up.host, upstreamPort: up.port)
                    onEvent?(.log(.info, "mitmproxy sidecar on port \(port)"))
                } catch {
                    failure = error
                }
                let result = failure
                DispatchQueue.main.async { MainActor.assumeIsolated { completion?(result) } }
            }
        }
    }

    func updateShadowMode(_ enabled: Bool) {
        queue.async { [weak self] in self?.wafShadowMode = enabled }
    }

    /// C2, beaconing and AI agent settings as the user set them. They were
    /// never passed in, so the defaults always applied: C2 could not be
    /// turned off, beaconing Block and agent Block policies did nothing.
    func updateDetectionSettings(c2: C2Settings, beaconing: BeaconingSettings, aiAgents: AIAgentSettings) {
        queue.async { [weak self] in
            self?.c2Settings = c2
            self?.beaconingSettings = beaconing
            self?.aiAgentSettings = aiAgents
        }
    }

    private func handleListenerState(_ state: NWListener.State, listener: NWListener) {
        switch state {
        case .ready:
            if let cb = startCompletion, let port = listener.port?.rawValue {
                startCompletion = nil
                onEvent?(.started(port: port))
                cb(.success(port))
            }
        case .failed(let err):
            if let cb = startCompletion {
                startCompletion = nil
                cb(.failure(LocalProxyError.listenerFailed(err.localizedDescription)))
            }
            onEvent?(.log(.error, "Listener failed: \(err.localizedDescription)"))
            self.listener = nil
        case .cancelled:
            self.listener = nil
        default:
            break
        }
    }

    // MARK: - Per-connection

    private func handle(client: NWConnection) {
        client.start(queue: queue)
        readHeaders(connection: client) { [weak self] result in
            guard let self else { client.cancel(); return }
            switch result {
            case .failure(let err):
                self.onEvent?(.log(.warn, "Header read failed: \(err.localizedDescription)"))
                client.cancel()
            case .success(let (headerData, leftover)):
                self.routeRequest(client: client, headerData: headerData, leftover: leftover)
            }
        }
    }

    private func readHeaders(connection: NWConnection,
                             accumulator: Data = Data(),
                             completion: @escaping @Sendable (Result<(Data, Data), Error>) -> Void) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, isComplete, error in
            if let error {
                completion(.failure(error))
                return
            }
            var acc = accumulator
            if let data { acc.append(data) }
            if let range = acc.range(of: Data("\r\n\r\n".utf8)) {
                let headers = acc.subdata(in: 0..<range.upperBound)
                let leftover = acc.subdata(in: range.upperBound..<acc.count)
                completion(.success((headers, leftover)))
                return
            }
            if isComplete {
                // Client closed before sending complete headers — silent drop
                connection.cancel()
                return
            }
            if acc.count >= 65_536 {
                completion(.failure(NSError(
                    domain: "Proxymate.LocalProxy", code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "Headers too large (>\(acc.count) bytes)"])))
                return
            }
            self?.readHeaders(connection: connection, accumulator: acc, completion: completion)
        }
    }

    private func routeRequest(client: NWConnection, headerData: Data, leftover: Data) {
        // Defensive: validate headers before parsing
        // Strict RFC 9112 head syntax: anything an upstream parser might split
        // differently (bare LF, lone CR, obs-fold, whitespace or non-token
        // characters in a field name) could hide a second request or a body
        // length from the policy checks, so it is refused.
        guard Self.isStrictRequestHead(headerData) else {
            onEvent?(.log(.warn, "Malformed request rejected (non-strict header syntax)"))
            sendErrorResponse(client: client, status: "400 Bad Request", body: "Malformed HTTP request\n")
            return
        }
        guard HTTPParser.validateHeaders(headerData) else {
            onEvent?(.log(.warn, "Malformed request rejected (invalid headers)"))
            sendErrorResponse(client: client, status: "400 Bad Request", body: "Malformed HTTP request\n")
            return
        }

        guard let headerString = String(data: headerData, encoding: .utf8) else {
            client.cancel()
            return
        }
        let firstLineEnd = headerString.range(of: "\r\n")?.lowerBound ?? headerString.endIndex
        let firstLine = String(headerString[headerString.startIndex..<firstLineEnd])
        let parts = firstLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard parts.count >= 2 else {
            sendErrorResponse(client: client, status: "400 Bad Request", body: "Invalid request line\n")
            return
        }
        let method = String(parts[0])
        let target = String(parts[1])

        // URL length check
        guard target.count <= HTTPParser.maxURLLength else {
            sendErrorResponse(client: client, status: "414 URI Too Long", body: "URL exceeds \(HTTPParser.maxURLLength) bytes\n")
            return
        }

        let host = Self.extractHost(method: method, target: target, headers: headerString)

        // Allow check: RuleEngine (O(1) domain) + allowlist (CIDR)
        let isAllowed = ruleEngine.isAllowed(host: host)
            || AllowlistMatcher.isAllowed(host: host, port: nil, entries: allowlistSnapshot)

        // Mock check: stealth 200 OK (before block — mock takes priority)
        if !isAllowed && ruleEngine.checkMock(host: host) {
            if wafShadowMode {
                onEvent?(.log(.warn, "SHADOW mock: \(host)"))
            } else {
                onEvent?(.blocked(host: host, ruleName: "Mock: \(host)"))
                sendMockResponse(client: client, host: host)
                return
            }
        }

        // WAF check: RuleEngine fast path (Set for domains/IPs, then content)
        // In shadow mode, log detections but allow traffic through (dry run / audit).
        if !isAllowed {
            if let blockReason = ruleEngine.checkBlock(host: host) {
                if wafShadowMode {
                    onEvent?(.log(.warn, "SHADOW block: \(host) (\(blockReason))"))
                } else {
                    onEvent?(.blocked(host: host, ruleName: blockReason))
                    sendBlockedResponse(client: client, ruleName: blockReason)
                    return
                }
            }
            let bodyStr = leftover.isEmpty ? "" : (String(data: leftover.prefix(8192), encoding: .utf8) ?? "")
            if let contentReason = ruleEngine.checkContent(target: target, headers: headerString, body: bodyStr, host: host) {
                if wafShadowMode {
                    onEvent?(.log(.warn, "SHADOW content: \(host) (\(contentReason))"))
                } else {
                    onEvent?(.blocked(host: host, ruleName: contentReason))
                    sendBlockedResponse(client: client, ruleName: contentReason)
                    return
                }
            }
        }

        // Blacklist check (skipped if explicitly allowed)
        if !isAllowed, let hit = BlacklistManager.shared.lookup(host: host, enabledSources: blacklistSourcesSnapshot) {
            if wafShadowMode {
                onEvent?(.log(.warn, "SHADOW blacklist: \(host) (\(hit.sourceName)) [\(hit.category.rawValue)]"))
            } else {
                onEvent?(.blacklisted(host: host, sourceName: hit.sourceName, category: hit.category.rawValue))
                sendBlockedResponse(client: client, ruleName: "\(hit.sourceName) [\(hit.category.rawValue)]")
                return
            }
        }

        // DNS-level blocking: check cached DNS only (never blocks).
        // resolveAsync populates cache for future requests.
        if !isAllowed {
            DNSResolver.shared.resolveAsync(host)
            let resolvedIPs = DNSResolver.shared.lookupCacheOnly(host)
            for ip in resolvedIPs {
                if let hit = BlacklistManager.shared.lookup(host: ip, enabledSources: blacklistSourcesSnapshot) {
                    if wafShadowMode {
                        onEvent?(.log(.warn, "SHADOW blacklist: \(host) resolves to \(ip) (\(hit.sourceName))"))
                        break
                    }
                    onEvent?(.blacklisted(host: host, sourceName: "\(hit.sourceName) (resolved IP \(ip))",
                                          category: hit.category.rawValue))
                    sendBlockedResponse(client: client, ruleName: "DNS→IP: \(hit.sourceName) [\(ip)]")
                    return
                }
            }
        }

        // Exfiltration scan (headers + URL only, not body)
        if let hit = ExfiltrationScanner.shared.scan(headers: headerString, target: target) {
            onEvent?(.exfiltration(host: host, patternName: hit.patternName,
                                   severity: hit.severity.rawValue, preview: hit.matchPreview))
            // Tarpit high-severity exfiltration — hold connection indefinitely
            if hit.severity == .critical || hit.severity == .high {
                sendTarpitResponse(client: client)
            } else {
                sendBlockedResponse(client: client, ruleName: "Exfiltration: \(hit.patternName)")
            }
            return
        }

        // C2 framework detection
        if let c2 = C2Detector.scan(headers: headerString, target: target, settings: c2Settings) {
            onEvent?(.c2Detected(host: host, framework: c2.framework,
                                  indicator: c2.indicator, confidence: c2.confidence.rawValue))
            if c2Settings.action == .block {
                sendBlockedResponse(client: client, ruleName: "C2: \(c2.framework) (\(c2.indicator))")
                return
            }
        }

        // AI Agent enforcement (Claude Code, Cursor, MCP, etc.)
        var detectedMCPMethod: String?
        if let agentDetection = AIAgentEnforcer.detectAgent(headers: headerString, host: host) {
            let agentAction = aiAgentSettings.enabled
                ? AIAgentEnforcer.getAction(agentId: agentDetection.agentId, settings: aiAgentSettings)
                : .audit
            // Allow: let the agent through without an audit entry.
            // Audit Only: log it. Block: log it and refuse.
            if agentAction != .allow {
                onEvent?(.agentDetected(host: host, agent: agentDetection.agentName,
                                         indicator: agentDetection.indicator))
            }
            if agentAction == .block {
                let reason = "AI agent policy: \(agentDetection.agentName)"
                onEvent?(.blocked(host: host, ruleName: reason))
                sendBlockedResponse(client: client, ruleName: reason)
                return
            }
            // MCP detection on request body
            if !leftover.isEmpty, let mcp = AIAgentEnforcer.detectMCP(body: leftover, host: host) {
                onEvent?(.mcpDetected(host: host, method: mcp.method))
                detectedMCPMethod = mcp.method
            }
        }

        // Loop breaker: only runs on AI/agent traffic (not normal browsing)
        if detectedMCPMethod != nil || AIAgentEnforcer.detectAgent(headers: headerString, host: host) != nil || AITracker.shared.detect(host: host) != nil,
           let loop = AgentLoopBreaker.shared.check(
            host: host, bodyData: leftover.isEmpty ? nil : leftover,
            mcpMethod: detectedMCPMethod
        ) {
            switch loop.severity {
            case .warn:
                // Log the first warning of each kind, suppress repeats
                // (count changes each time).
                let lb = AgentLoopBreaker.shared.settings
                let warnAt: Int
                switch loop.kind {
                case .identicalLoop: warnAt = lb.identicalThreshold
                case .rapidFire: warnAt = lb.rapidFireThreshold
                case .mcpLoop: warnAt = lb.mcpRepeatThreshold
                case .costRunaway: warnAt = loop.count
                }
                if loop.count == warnAt {
                    onEvent?(.log(.warn, "LOOP WARNING [\(loop.kind.rawValue)] \(host): \(loop.detail)"))
                }
            case .block:
                // Actually block — threshold far exceeded, definitely a loop
                onEvent?(.log(.error, "LOOP BLOCKED [\(loop.kind.rawValue)] \(host): \(loop.detail)"))
                sendErrorResponse(client: client, status: "429 Too Many Requests",
                                  body: "Proxymate Loop Breaker: \(loop.kind.rawValue)\n\n\(loop.detail)\n\nThis request was blocked because it matched a runaway loop pattern.\nThe block will auto-expire in \(AgentLoopBreaker.shared.settings.cooldownSeconds)s.\n")
                return
            }
        }

        // Beaconing detection
        let path = target.components(separatedBy: "?").first ?? target
        if let beacon = BeaconingDetector.shared.record(host: host, path: path) {
            if beacon.firstAlert {
                onEvent?(.beaconing(host: host, path: beacon.path,
                                    intervalSec: beacon.intervalSeconds, count: beacon.consecutiveCount))
            }
            if beaconingSettings.action == .block {
                sendBlockedResponse(client: client, ruleName: "Beaconing: \(host)\(path) every \(Int(beacon.intervalSeconds))s")
                return
            }
        }

        // WebSocket upgrade detection (log only — frame inspection requires MITM)
        if method.uppercased() != "CONNECT" && WebSocketInspector.isUpgradeRequest(headerString) {
            onEvent?(.log(.info, "WebSocket upgrade: \(host)"))
        }

        // Bound the session to this one checked request (see RequestFraming).
        guard let framing = Self.requestFraming(method: method, headers: headerString) else {
            onEvent?(.log(.warn, "Request rejected: ambiguous body length"))
            sendErrorResponse(client: client, status: "400 Bad Request", body: "Ambiguous request body length\n")
            return
        }

        // Privacy header stripping (only for plain HTTP, not CONNECT tunnels)
        var finalHeaderData = headerData
        if method.uppercased() != "CONNECT" {
            let (rewritten, actions) = Self.applyPrivacy(
                headerString: headerString,
                settings: privacySnapshot
            )
            if !actions.isEmpty {
                onEvent?(.privacyStripped(host: host, actions: actions))
            }
            // One request per upstream connection: policy is evaluated per
            // connection, so the upstream must not keep it alive for another.
            let upgrade: Bool
            if case .streamAfterStatus = framing { upgrade = true } else { upgrade = false }
            let closed = Self.forceSingleRequest(headerString: rewritten, keepUpgrade: upgrade)
            finalHeaderData = Data(closed.utf8)
        }

        onEvent?(.allowed(host: host, method: method))

        // Host memory + fingerprint (skip CONNECT — tunnel setup has minimal headers by design)
        HostMemory.shared.recordRequest(host: host)
        if method.uppercased() != "CONNECT" {
            let fp = RequestFingerprint.compute(headerString)
            if let suspicion = RequestFingerprint.isSuspicious(fp) {
                onEvent?(.log(.warn, "Suspicious fingerprint \(host): \(suspicion) [fp:\(fp.hash)]"))
            }
        }

        // MITM interception via mitmproxy sidecar
        if method.uppercased() == "CONNECT" &&
           mitmSnapshot.enabled &&
           MITMProxySidecar.shared.isRunning &&
           TLSManager.shared.shouldIntercept(host: host, settings: mitmSnapshot) {
            // Chain through mitmproxy — it handles TLS, we get decrypted events via socket
            let mitmPort = MITMProxySidecar.shared.port
            sessionCounter += 1
            let sessionID = sessionCounter
            let session = ProxySession(client: client, sessionID: sessionID, onEvent: onEvent)
            register(session, id: sessionID)
            // Forward the raw CONNECT to mitmproxy (it acts as upstream proxy)
            session.connectAndForward(
                headerData: headerData,
                leftover: leftover,
                upstreamHost: "127.0.0.1",
                upstreamPort: mitmPort,
                framing: framing
            )
            return
        }

        // Cache check (plain HTTP GET only)
        if method.uppercased() == "GET" {
            let headerStr = String(data: finalHeaderData, encoding: .utf8) ?? headerString
            if let cached = CacheManager.shared.lookup(method: method, url: target, requestHeaders: headerStr) {
                onEvent?(.cacheHit(host: host, url: target))
                let response = "\(cached.statusLine)\r\n\(cached.responseHeaders)\r\n\r\n"
                var responseData = Data(response.utf8)
                responseData.append(cached.body)
                client.send(content: responseData, completion: .contentProcessed { _ in
                    client.cancel()
                })
                return
            }
            onEvent?(.cacheMiss(host: host, url: target))
        }

        // Resolve upstream: pool router first, then legacy single upstream
        let selected = PoolRouter.shared.select(forHost: host)
        let resolvedHost: String
        let resolvedPort: UInt16
        let memberId: UUID?
        if let sel = selected {
            resolvedHost = sel.host
            resolvedPort = sel.port
            memberId = sel.memberId
            PoolRouter.shared.connectionStarted(memberId: sel.memberId)
        } else if let up = upstream {
            resolvedHost = up.host
            resolvedPort = up.port
            memberId = nil
        } else {
            sendErrorResponse(client: client, status: "502 Bad Gateway", body: "No upstream configured.")
            return
        }
        let resolvedUpstream = Upstream(host: resolvedHost, port: resolvedPort)

        // Pass cache context for GET requests so the response gets stored
        // AI provider detection + budget blocking
        var aiProvider: AIProvider?
        if let detection = AITracker.shared.detect(host: host) {
            aiProvider = detection.provider
            onEvent?(.aiDetected(host: host, provider: detection.provider.name))
            let (blocked, reason) = AITracker.shared.isBlocked(providerId: detection.provider.id)
            if blocked {
                onEvent?(.aiBlocked(host: host, provider: detection.provider.name,
                                     reason: reason ?? "blocked"))
                sendBlockedResponse(client: client,
                                     ruleName: "AI Budget: \(reason ?? "blocked")")
                return
            }
            // Model allowlist/blocklist check (extract from request body in leftover)
            if let model = AITracker.shared.extractModelFromRequest(leftover) {
                let (modelBlocked, modelReason) = AITracker.shared.isModelBlocked(model)
                if modelBlocked {
                    onEvent?(.aiBlocked(host: host, provider: detection.provider.name,
                                         reason: modelReason ?? "model blocked"))
                    sendBlockedResponse(client: client,
                                         ruleName: "AI Model: \(modelReason ?? "blocked")")
                    return
                }
            }
        }

        let cacheCtx: CacheContext? = (method.uppercased() == "GET")
            ? CacheContext(method: method, url: target,
                           requestHeaders: String(data: finalHeaderData, encoding: .utf8) ?? headerString)
            : nil
        let aiCtx: AIContext? = aiProvider.map { AIContext(provider: $0) }
        forward(client: client, headerData: finalHeaderData, leftover: leftover,
                upstream: resolvedUpstream, framing: framing,
                cacheContext: cacheCtx, aiContext: aiCtx,
                memberId: memberId)
    }

    // MARK: - One request per connection

    /// Loopback endpoint for the main listener (ephemeral port).
    static let loopbackEndpoint: NWEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)

    /// RFC 9110 tchar set for field names and methods.
    private static let tchar: Set<UInt8> = {
        var s = Set<UInt8>()
        for c in UInt8(ascii: "0")...UInt8(ascii: "9") { s.insert(c) }
        for c in UInt8(ascii: "A")...UInt8(ascii: "Z") { s.insert(c) }
        for c in UInt8(ascii: "a")...UInt8(ascii: "z") { s.insert(c) }
        for c in "!#$%&'*+-.^_`|~".utf8 { s.insert(c) }
        return s
    }()

    /// True when `head` (request line + fields + terminating CRLFCRLF) uses
    /// only strict HTTP/1.1 syntax: CRLF line endings, a `METHOD SP target SP
    /// HTTP/1.x` request line, no obs-fold, token field names immediately
    /// followed by ':', no control characters other than HTAB in values, and
    /// no Transfer-Encoding on an HTTP/1.0 request.
    static func isStrictRequestHead(_ head: Data) -> Bool {
        let bytes = [UInt8](head)
        guard bytes.count >= 4, bytes.suffix(4) == [13, 10, 13, 10] else { return false }
        // Every CR must start CRLF and every LF must end one.
        for (i, b) in bytes.enumerated() {
            if b == 13 && (i + 1 >= bytes.count || bytes[i + 1] != 10) { return false }
            if b == 10 && (i == 0 || bytes[i - 1] != 13) { return false }
            if b == 0 { return false }
        }
        var lines: [ArraySlice<UInt8>] = []
        var start = 0
        var i = 0
        while i + 1 < bytes.count {
            if bytes[i] == 13 && bytes[i + 1] == 10 {
                lines.append(bytes[start..<i]); start = i + 2; i += 2
            } else { i += 1 }
        }
        // lines = request line, fields..., "" (end of head)
        guard lines.count >= 2, lines.last?.isEmpty == true else { return false }
        let fieldLines = lines.dropFirst().dropLast()
        if fieldLines.contains(where: { $0.isEmpty }) { return false }

        let requestLine = lines[0]
        let parts = requestLine.split(separator: 32, omittingEmptySubsequences: false)
        guard parts.count == 3, !parts[0].isEmpty, parts[0].allSatisfy({ tchar.contains($0) }),
              !parts[1].isEmpty, !parts[1].contains(where: { $0 < 0x21 || $0 == 0x7F }) else { return false }
        let version = String(decoding: parts[2], as: UTF8.self)
        guard version == "HTTP/1.1" || version == "HTTP/1.0" else { return false }

        var hasTE = false
        for line in fieldLines {
            guard let first = line.first, first != 32, first != 9 else { return false }  // obs-fold
            guard let colon = line.firstIndex(of: UInt8(ascii: ":")), colon > line.startIndex else { return false }
            guard line[line.startIndex..<colon].allSatisfy({ tchar.contains($0) }) else { return false }
            let value = line[(colon + 1)...]
            if value.contains(where: { ($0 < 0x20 && $0 != 9) || $0 == 0x7F }) { return false }
            let name = String(decoding: line[line.startIndex..<colon], as: UTF8.self).lowercased()
            if name == "transfer-encoding" { hasTE = true }
        }
        if version == "HTTP/1.0" && hasTE { return false }
        return true
    }

    /// Splits a strict head into (lowercased name, OWS-trimmed value) pairs.
    /// Callers rely on isStrictRequestHead having accepted the head.
    static func fields(of headers: String) -> [(name: String, value: String)] {
        headers.components(separatedBy: "\r\n").dropFirst().compactMap { line in
            guard let colon = line.firstIndex(of: ":") else { return nil }
            let ows = CharacterSet(charactersIn: " \t")
            return (String(line[..<colon]).lowercased(),
                    line[line.index(after: colon)...].trimmingCharacters(in: ows))
        }
    }

    /// How many client bytes after the header block belong to this request.
    /// Returns nil when the length is ambiguous (conflicting or invalid
    /// Content-Length), which is rejected rather than guessed.
    static func requestFraming(method: String, headers: String) -> ProxySession.RequestFraming? {
        if method.uppercased() == "CONNECT" { return .streamAfterStatus(["2"]) }
        var contentLengths: [String] = []
        var transferEncoding: String?
        var hasUpgrade = false
        var connectionUpgrade = false
        for (name, value) in fields(of: headers) {
            switch name {
            case "content-length": contentLengths.append(value)
            case "transfer-encoding":
                transferEncoding = (transferEncoding.map { $0 + "," } ?? "") + value.lowercased()
            case "upgrade": hasUpgrade = !value.isEmpty
            case "connection":
                connectionUpgrade = connectionUpgrade || value.lowercased()
                    .split(separator: ",").contains { $0.trimmingCharacters(in: .whitespaces) == "upgrade" }
            default: break
            }
        }
        if let te = transferEncoding {
            // RFC 9112 6.1: chunked must be the final coding; with it present,
            // Content-Length is ignored. Anything else is not framable.
            let codings = te.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            guard codings.last == "chunked", contentLengths.isEmpty else { return nil }
            return .chunked
        }
        if !contentLengths.isEmpty {
            let values = Set(contentLengths.flatMap { $0.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) } })
            guard values.count == 1, let v = values.first, !v.isEmpty,
                  v.allSatisfy(\.isASCII), v.allSatisfy(\.isNumber), v.count <= 15,
                  let n = Int(v) else { return nil }
            return n == 0 ? ProxySession.RequestFraming.none : .length(n)
        }
        if hasUpgrade && connectionUpgrade { return .streamAfterStatus(["101"]) }
        return ProxySession.RequestFraming.none
    }

    /// Rewrites hop-by-hop connection headers so the upstream closes the
    /// connection after this response (`Connection: close`), or keeps only the
    /// upgrade token for a protocol upgrade.
    static func forceSingleRequest(headerString: String, keepUpgrade: Bool) -> String {
        var lines = headerString.split(separator: "\r\n", omittingEmptySubsequences: false).map(String.init)
        guard lines.count > 1 else { return headerString }
        lines = [lines[0]] + lines.dropFirst().filter { line in
            guard let colon = line.firstIndex(of: ":") else { return true }
            let name = line[..<colon].lowercased()
            return !(name == "connection" || name == "proxy-connection" || name == "keep-alive")
        }
        let insertAt = lines.firstIndex(of: "") ?? lines.count
        lines.insert(keepUpgrade ? "Connection: Upgrade" : "Connection: close", at: insertAt)
        return lines.joined(separator: "\r\n")
    }

    private struct CacheContext {
        let method: String
        let url: String
        let requestHeaders: String
    }

    private struct AIContext {
        let provider: AIProvider
    }

    // MARK: - Privacy header rewriting

    static func applyPrivacy(headerString: String, settings: PrivacySettings) -> (String, [String]) {
        var actions: [String] = []
        var lines = headerString.split(separator: "\r\n", omittingEmptySubsequences: false)
            .map(String.init)
        guard lines.count > 1 else { return (headerString, []) }

        // Track which headers we need to inject
        var hasDNT = false
        var hasGPC = false

        var i = 1  // skip request line
        while i < lines.count {
            let lower = lines[i].lowercased()

            // User-Agent
            if lower.hasPrefix("user-agent:") && settings.stripUserAgent {
                lines[i] = "User-Agent: \(settings.customUserAgent)"
                actions.append("UA")
            }

            // Referer
            if lower.hasPrefix("referer:") || lower.hasPrefix("referrer:") {
                if settings.stripReferer {
                    switch settings.refererPolicy {
                    case .strip:
                        lines.remove(at: i)
                        actions.append("Ref-strip")
                        continue
                    case .originOnly:
                        let val = lines[i].drop(while: { $0 != ":" }).dropFirst()
                            .trimmingCharacters(in: .whitespaces)
                        if let url = URL(string: val),
                           let scheme = url.scheme, let host = url.host {
                            let port = url.port.map { ":\($0)" } ?? ""
                            lines[i] = "Referer: \(scheme)://\(host)\(port)/"
                            actions.append("Ref-origin")
                        }
                    }
                }
            }

            // Cookie — strip tracking cookies
            if lower.hasPrefix("cookie:") && settings.stripTrackingCookies {
                let colonIdx = lines[i].firstIndex(of: ":") ?? lines[i].startIndex
                let rawValue = String(lines[i][lines[i].index(after: colonIdx)...])
                    .trimmingCharacters(in: .whitespaces)
                let cookies = rawValue.split(separator: ";").map { $0.trimmingCharacters(in: .whitespaces) }
                let filtered = cookies.filter { cookie in
                    let name = String(cookie.prefix(while: { $0 != "=" }))
                    return !PrivacySettings.isTrackingCookie(name)
                }
                if filtered.count < cookies.count {
                    actions.append("Cookie(\(cookies.count - filtered.count))")
                    if filtered.isEmpty {
                        lines.remove(at: i)
                        continue
                    } else {
                        // Preserve original header name casing
                        let headerName = String(lines[i][..<colonIdx])
                        lines[i] = headerName + ": " + filtered.joined(separator: "; ")
                    }
                }
            }

            // ETag (If-None-Match in request — supercookie tracking)
            if (lower.hasPrefix("if-none-match:") || lower.hasPrefix("if-match:")) && settings.stripETag {
                lines.remove(at: i)
                actions.append("ETag")
                continue
            }

            // Detect existing DNT / GPC
            if lower.hasPrefix("dnt:") { hasDNT = true }
            if lower.hasPrefix("sec-gpc:") { hasGPC = true }

            i += 1
        }

        // Inject DNT and Sec-GPC before the header/body separator (\r\n\r\n).
        // Find the first empty line (the separator) — insert before it.
        let insertIdx: Int
        if let emptyIdx = lines.firstIndex(of: "") {
            insertIdx = emptyIdx
        } else {
            insertIdx = lines.count
        }
        if settings.forceDNT && !hasDNT {
            lines.insert("DNT: 1", at: insertIdx)
            actions.append("DNT")
        }
        if settings.forceGPC && !hasGPC {
            lines.insert("Sec-GPC: 1", at: insertIdx + (settings.forceDNT && !hasDNT ? 1 : 0))
            actions.append("GPC")
        }

        if actions.isEmpty {
            return (headerString, [])
        }
        return (lines.joined(separator: "\r\n"), actions)
    }

    // MARK: - Forwarding (via ProxySession — per-connection queue)

    private func forward(client: NWConnection,
                         headerData: Data,
                         leftover: Data,
                         upstream: Upstream,
                         framing: ProxySession.RequestFraming,
                         cacheContext: CacheContext? = nil,
                         aiContext: AIContext? = nil,
                         memberId: UUID? = nil) {
        sessionCounter += 1
        let sessionID = sessionCounter
        let session = ProxySession(client: client, sessionID: sessionID, onEvent: onEvent)
        register(session, id: sessionID, memberId: memberId)

        session.connectAndForward(
            headerData: headerData,
            leftover: leftover,
            upstreamHost: upstream.host,
            upstreamPort: upstream.port,
            framing: framing,
            cacheContext: cacheContext.map {
                ProxySession.CacheContext(method: $0.method, url: $0.url, requestHeaders: $0.requestHeaders)
            },
            aiContext: aiContext.map {
                ProxySession.AIContext(provider: $0.provider)
            }
        )
    }

    /// CONNECT tunnel — forward raw bytes between client and upstream
    private func forwardTunnel(client: NWConnection, host: String, port: UInt16,
                                upstreamHost: String, upstreamPort: UInt16) {
        sessionCounter += 1
        let sessionID = sessionCounter
        let session = ProxySession(client: client, sessionID: sessionID, onEvent: onEvent)
        register(session, id: sessionID)

        session.tunnel(upstreamHost: upstreamHost, upstreamPort: upstreamPort)
    }

    /// Tracks a session until it finishes. Sessions used to be dropped only
    /// by a fixed 300 s timer, which kept every finished one in memory for
    /// five minutes, inflated the pool's connection counts, and cut long
    /// streams; a session now ends on close or after ProxySession.idleTimeout
    /// of inactivity, and is dropped then.
    private func register(_ session: ProxySession, id: Int, memberId: UUID? = nil) {
        activeSessions[id] = session
        session.onFinish = { [weak self] in
            self?.queue.async {
                guard let self, self.activeSessions.removeValue(forKey: id) != nil else { return }
                if let mid = memberId { PoolRouter.shared.connectionEnded(memberId: mid) }
            }
        }
    }

    /// Sessions currently tracked (tests and diagnostics).
    var activeSessionCount: Int { queue.sync { activeSessions.count } }

    /// Parses a buffered HTTP response into status line, headers, and body,
    /// then stores it in the cache.
    private static func storeInCache(responseData: Data, context: CacheContext) {
        guard let headerEnd = responseData.range(of: Data("\r\n\r\n".utf8)) else { return }
        let headerPart = responseData.subdata(in: 0..<headerEnd.lowerBound)
        let body = responseData.subdata(in: headerEnd.upperBound..<responseData.count)
        guard let headerStr = String(data: headerPart, encoding: .utf8) else { return }

        let lines = headerStr.split(separator: "\r\n", maxSplits: 1, omittingEmptySubsequences: false)
        guard let statusLine = lines.first else { return }
        let responseHeaders = lines.count > 1 ? String(lines[1]) : ""

        CacheManager.shared.store(
            method: context.method,
            url: context.url,
            requestHeaders: context.requestHeaders,
            statusLine: String(statusLine),
            responseHeaders: responseHeaders,
            body: body
        )
    }

    private func extractAIUsage(responseData: Data, context: AIContext) {
        // Skip response headers, get body only
        guard let headerEnd = responseData.range(of: Data("\r\n\r\n".utf8)) else { return }
        let body = responseData.subdata(in: headerEnd.upperBound..<responseData.count)
        guard let usage = AITracker.shared.extractUsage(provider: context.provider,
                                                         responseBody: body) else { return }
        onEvent?(.aiUsage(provider: usage.providerId, model: usage.model,
                          promptTokens: usage.promptTokens,
                          completionTokens: usage.completionTokens,
                          cost: usage.estimatedCost))
    }

    private func sendBlockedResponse(client: NWConnection, ruleName: String) {
        onEvent?(.denied)
        let body = "Blocked by Proxymate: \(ruleName)\n"
        let headers = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n"
        var data = Data(headers.utf8)
        data.append(Data(body.utf8))
        client.send(content: data, completion: .contentProcessed { _ in
            client.cancel()
        })
    }

    /// Tarpit: hold the connection open indefinitely instead of returning 403.
    /// Malicious apps won't detect they've been blocked — they'll just hang.
    private func sendTarpitResponse(client: NWConnection) {
        onEvent?(.denied)
        let partial = Data("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n".utf8)
        client.send(content: partial, completion: .contentProcessed { [weak self] _ in
            self?.tarpitDrip(client: client)
        })
    }

    private func tarpitDrip(client: NWConnection) {
        DispatchQueue.global(qos: .background).asyncAfter(deadline: .now() + 30) { [weak self] in
            guard self != nil else { client.cancel(); return }
            let drip = Data("1\r\n \r\n".utf8)
            client.send(content: drip, completion: .contentProcessed { [weak self] error in
                if error == nil {
                    self?.tarpitDrip(client: client)
                }
            })
        }
    }

    /// Stealth mock: return fake 200 OK so the tracker thinks it succeeded.
    private func sendMockResponse(client: NWConnection, host: String) {
        onEvent?(.denied)
        // Return realistic responses based on common tracker patterns
        let contentType: String
        let body: Data
        if host.contains("analytics") || host.contains("collect") || host.contains("pixel") {
            // Tracking pixel — return 1x1 transparent GIF
            contentType = "image/gif"
            body = Data([0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00,
                         0x01, 0x00, 0x80, 0x00, 0x00, 0xFF, 0xFF, 0xFF,
                         0x00, 0x00, 0x00, 0x21, 0xF9, 0x04, 0x01, 0x00,
                         0x00, 0x00, 0x00, 0x2C, 0x00, 0x00, 0x00, 0x00,
                         0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44,
                         0x01, 0x00, 0x3B]) // 1x1 transparent GIF
        } else if host.contains("tag") || host.contains("gtm") || host.contains("js") {
            // Script tag — return empty JS
            contentType = "application/javascript"
            body = Data("/* */".utf8)
        } else {
            // Generic — return empty JSON
            contentType = "application/json"
            body = Data("{}".utf8)
        }
        let response = "HTTP/1.1 200 OK\r\nContent-Type: \(contentType)\r\nContent-Length: \(body.count)\r\nConnection: close\r\nAccess-Control-Allow-Origin: *\r\n\r\n"
        var full = Data(response.utf8)
        full.append(body)
        client.send(content: full, completion: .contentProcessed { _ in
            client.cancel()
        })
    }

    private func sendErrorResponse(client: NWConnection, status: String, body: String) {
        let headers = "HTTP/1.1 \(status)\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n"
        var data = Data(headers.utf8)
        data.append(Data(body.utf8))
        client.send(content: data, completion: .contentProcessed { _ in
            client.cancel()
        })
    }

    // MARK: - Parsing helpers

    static func extractHost(method: String, target: String, headers: String) -> String {
        var host: String
        if method.uppercased() == "CONNECT" {
            host = IPv6Support.parseHostPort(target).host
        } else if let url = URL(string: target), let h = url.host {
            host = h
        } else {
            host = ""
            for line in headers.split(separator: "\r\n", omittingEmptySubsequences: false) {
                if line.lowercased().hasPrefix("host:") {
                    let value = line.dropFirst("host:".count).trimmingCharacters(in: .whitespaces)
                    host = IPv6Support.parseHostPort(value).host
                    break
                }
            }
        }
        // Strip trailing dot (valid DNS, but breaks rule matching and cache keys)
        if host.hasSuffix(".") { host = String(host.dropLast()) }
        return host
    }

    static func matchesDomain(host: String, pattern: String) -> Bool {
        let h = host.lowercased()
        let p = pattern.lowercased()
        return h == p || h.hasSuffix("." + p)
    }

    static func matches(rule: WAFRule, host: String, target: String, headers: String) -> Bool {
        let pat = rule.pattern.lowercased()
        guard !pat.isEmpty else { return false }
        let h  = host.lowercased()
        let t  = target.lowercased()
        let hd = headers.lowercased()
        switch rule.kind {
        case .allowDomain:
            return false  // allow rules are checked separately, not in the block path
        case .blockIP:
            return h == pat
        case .blockDomain:
            return h == pat || h.hasSuffix("." + pat)
        case .blockContent:
            return t.contains(pat) || hd.contains(pat)
        case .blockRegex:
            guard let regex = try? NSRegularExpression(pattern: rule.pattern, options: []) else { return false }
            let combined = t + "\n" + hd
            return regex.firstMatch(in: combined, range: NSRange(combined.startIndex..., in: combined)) != nil
        case .mockDomain:
            return false  // mock handled separately via checkMock, not in block path
        }
    }
}
