//
//  ContentView.swift
//  proxymate
//
//  Popover content shown by MenuBarExtra. Header (status + master toggle),
//  tab bar, and the five tab bodies.
//

import SwiftUI
import AppKit
import Charts

// MARK: - Input validation helpers
//
// Used by every "Add X" sheet in this file to gate the submit button and
// surface inline hints. Centralised here so the rules stay in sync across
// the Proxies, Pools, Rules, and Blacklists editors.

private enum InputValidator {

    /// Host validator mirroring ProxyManager.validate(host:port:) at the
    /// privilege boundary. Accepts IPv4, IPv6, or RFC1123 hostnames; rejects
    /// every shell metacharacter so a value that passes here is safe to
    /// interpolate into the osascript shell script downstream.
    static func isValidHost(_ s: String) -> Bool {
        let trimmed = s.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, trimmed.count <= 253 else { return false }
        let allowed = CharacterSet(charactersIn:
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:")
        return trimmed.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    /// TCP port in the valid user range.
    static func isValidPort(_ s: String) -> Bool {
        guard let n = Int(s.trimmingCharacters(in: .whitespaces)) else { return false }
        return (1...65535).contains(n)
    }

    /// Best-effort regex pattern validation. Calls the same constructor the
    /// RuleEngine will use at match time — if it throws here, it would have
    /// crashed the first incoming request.
    static func isValidRegex(_ pattern: String) -> Bool {
        (try? NSRegularExpression(pattern: pattern)) != nil
    }

    /// Accepts only http/https URLs with a non-empty host. Used by the
    /// custom-blacklist-source sheet; external fetches that bypass the
    /// system proxy rely on URLSession accepting the URL as-is.
    static func isValidHTTPURL(_ s: String) -> Bool {
        let trimmed = s.trimmingCharacters(in: .whitespaces)
        guard let url = URL(string: trimmed), let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = url.host, !host.isEmpty else { return false }
        return true
    }
}

struct ContentView: View {
    @EnvironmentObject var state: AppState
    @State private var tab: Tab = .proxies
    @State private var showOnboarding = !UserDefaults.standard.bool(forKey: "proxymate.onboarded")
    @State private var showAbout = false
    @State private var showQuitConfirm = false

    /// "vX.Y.Z" pulled from the running bundle's Info.plist. Computed once
    /// at first access; no IO during view body evaluation.
    static let appVersionString: String = {
        let v = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
        return "v\(v)"
    }()

    enum Tab: String, CaseIterable, Identifiable {
        case proxies = "Proxies"
        case logs    = "Logs"
        case stats   = "Stats"
        case rules   = "Rules"
        case ai      = "AI"
        case cache   = "Cache"
        case privacy = "Privacy"
        var id: String { rawValue }
        var systemImage: String {
            switch self {
            case .proxies: return "network"
            case .logs:    return "list.bullet.rectangle"
            case .stats:   return "chart.bar"
            case .rules:   return "shield.lefthalf.filled"
            case .ai:      return "brain"
            case .cache:   return "internaldrive"
            case .privacy: return "eye.slash"
            }
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            header
            ToastOverlay()
            Divider()
            tabBar
            Divider()
            content
                .frame(minHeight: 380, maxHeight: 500)
            CommunityBar(onQuit: requestQuit)
        }
        .frame(width: 420)
        .animation(.easeInOut(duration: 0.15), value: tab)
        .background(shortcuts)
        .sheet(isPresented: $showAbout) {
            AboutView().environmentObject(state)
        }
        .alert("Quit Proxymate?", isPresented: $showQuitConfirm) {
            Button("Cancel", role: .cancel) {}
            Button("Quit", role: .destructive) { NSApplication.shared.terminate(nil) }
        } message: {
            Text(state.isEnabled
                 ? "The proxy is currently active. Quitting will disable it and restore direct connections."
                 : "Are you sure you want to quit?")
        }
        .sheet(isPresented: $showOnboarding) {
            // Do NOT flip the onboarded flag on onDisappear — dismissing via
            // ESC / clicking outside / closing the window would permanently
            // skip the wizard without applying any settings. The wizard marks
            // itself completed only from applyAndDismiss() after the user
            // actually clicks Finish.
            OnboardingView(isPresented: $showOnboarding)
                .environmentObject(state)
        }
    }

    /// Quit asks first while the proxy is on, then quits through the normal
    /// cleanup (system proxy restored, sidecars stopped).
    private func requestQuit() {
        if state.isEnabled { showQuitConfirm = true } else { NSApplication.shared.terminate(nil) }
    }

    /// Hidden buttons that capture keyboard shortcuts within the popover.
    @ViewBuilder
    private var shortcuts: some View {
        Group {
            Button("") { Task { await state.toggle() } }
                .keyboardShortcut("t", modifiers: .command)
            Button("") { tab = .proxies }
                .keyboardShortcut("1", modifiers: .command)
            Button("") { tab = .logs }
                .keyboardShortcut("2", modifiers: .command)
            Button("") { tab = .stats }
                .keyboardShortcut("3", modifiers: .command)
            Button("") { tab = .rules }
                .keyboardShortcut("4", modifiers: .command)
            Button("") { tab = .ai }
                .keyboardShortcut("5", modifiers: .command)
            Button("") { tab = .cache }
                .keyboardShortcut("6", modifiers: .command)
            Button("") { tab = .privacy }
                .keyboardShortcut("7", modifiers: .command)
            Button("") { requestQuit() }
                .keyboardShortcut("q", modifiers: .command)
        }
        .frame(width: 0, height: 0)
        .opacity(0)
    }

    // MARK: - Header

    private var header: some View {
        HStack(spacing: 12) {
            // Green check while protection works; the warning badge only
            // for a reason the tooltip names (it used to show whenever the
            // proxy was on).
            let attention = state.attentionReason
            Image(systemName: !state.isEnabled ? "shield.lefthalf.filled"
                  : attention == nil ? "checkmark.shield.fill"
                  : "shield.lefthalf.filled.trianglebadge.exclamationmark")
                .font(.title2)
                .foregroundStyle(!state.isEnabled ? Color.secondary : attention == nil ? Color.green : Color.orange)
                .help(!state.isEnabled ? "Proxymate is off" : attention ?? "Protection active")
                .accessibilityLabel(!state.isEnabled ? "Off" : attention ?? "Protection active")

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Button("Proxymate") { showAbout = true }
                        .font(.headline).buttonStyle(.plain)
                        .accessibilityLabel("About Proxymate")
                    // Always-visible version label so testers (and us during
                    // diagnosis) never have to guess which build is running.
                    Text(Self.appVersionString)
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.tertiary)
                }
                Text(state.isEnabled
                     ? (PoolRouter.trafficPool(in: state.pools).map { "Active • Pool \($0.name)" }
                        ?? "Active • \(state.selectedProxy?.name ?? "—")")
                     : "Disabled")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer()
            if state.isBusy {
                ProgressView().controlSize(.small)
            }
            // Emergency killswitch: instantly stops everything (#38).
            // Icon is `stop.fill`, deliberately different from the
            // adjacent power toggle. Before, both controls used a
            // power glyph and were distinguishable only by the red
            // background and a tooltip — so a first-time user read
            // them as duplicate on/off controls.
            if state.isEnabled {
                Button {
                    Task { await state.disable() }
                } label: {
                    Image(systemName: "stop.fill")
                        .font(.caption.bold())
                        .foregroundStyle(.white)
                        .frame(width: 22, height: 22)
                        .background(Color.red, in: RoundedRectangle(cornerRadius: 5))
                }
                .buttonStyle(.plain)
                .help("Killswitch: stop the proxy now and restore direct connections")
                .accessibilityLabel("Killswitch: stop the proxy now")
            }
            Toggle("", isOn: Binding(
                get: { state.isEnabled },
                set: { _ in Task { await state.toggle() } }
            ))
            .toggleStyle(.switch)
            .labelsHidden()
            .disabled(state.selectedProxy == nil || state.isBusy)
            .help(state.selectedProxy == nil ? "Add or select a proxy first" : (state.isEnabled ? "Turn Proxymate off" : "Turn Proxymate on"))
            .accessibilityLabel("Toggle Proxy")
            .accessibilityValue(state.isEnabled ? "On" : "Off")
        }
        .padding(12)
    }

    // MARK: - Tab bar

    private var tabBar: some View {
        HStack(spacing: 0) {
            ForEach(Array(Tab.allCases.enumerated()), id: \.element) { index, t in
                Button {
                    tab = t
                } label: {
                    // Icon only: the name and shortcut are in the tooltip
                    // and the accessibility label.
                    Image(systemName: t.systemImage)
                        .font(.system(size: 16, weight: tab == t ? .semibold : .regular))
                        .frame(maxWidth: .infinity, minHeight: 28)
                        .foregroundStyle(tab == t ? Color.accentColor : .secondary)
                        .background(
                            RoundedRectangle(cornerRadius: 6)
                                .fill(tab == t ? Color.accentColor.opacity(0.14) : .clear)
                        )
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("\(t.rawValue)  ⌘\(index + 1)")
                .accessibilityLabel("\(t.rawValue) tab")
                .accessibilityAddTraits(tab == t ? .isSelected : [])
            }
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 4)
    }

    // MARK: - Content router

    @ViewBuilder
    private var content: some View {
        switch tab {
        case .proxies: ProxiesView()
        case .logs:    LogsView()
        case .stats:   StatsView()
        case .rules:   RulesView()
        case .ai:      AIView()
        case .cache:   CacheView()
        case .privacy: PrivacyView()
        }
    }
}

// MARK: - Proxies tab

struct ProxiesView: View {
    @EnvironmentObject var state: AppState
    @State private var section: ProxySection = .proxies

    enum ProxySection: String, CaseIterable, Identifiable {
        case proxies = "Quick"
        case pools   = "Pools"
        case pac     = "PAC"
        case direct  = "Direct"
        var id: String { rawValue }
    }

    var body: some View {
        VStack(spacing: 0) {
            Picker("Section", selection: $section) {
                ForEach(ProxySection.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .padding(8)
            Divider()
            switch section {
            case .proxies: QuickProxiesSection()
            case .pools:   PoolsSection()
            case .pac:     PACSection()
            case .direct:  DirectSection()
            }
        }
    }
}

// MARK: Quick proxies (legacy single upstream)

struct QuickProxiesSection: View {
    @EnvironmentObject var state: AppState
    @State private var showingAdd = false
    @State private var pendingDelete: ProxyConfig?

    var body: some View {
        VStack(spacing: 0) {
            if state.proxies.isEmpty {
                VStack(spacing: 8) {
                    Spacer()
                    Image(systemName: "network.slash")
                        .font(.title2).foregroundStyle(.quaternary)
                    Text("No proxies configured").font(.caption).foregroundStyle(.secondary)
                    Text("Add an upstream proxy server to get started.")
                        .font(.caption2).foregroundStyle(.tertiary)
                        .multilineTextAlignment(.center).padding(.horizontal, 20)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
            } else {
                List {
                    ForEach(state.proxies) { p in
                        ProxyRow(proxy: p, isSelected: p.id == state.selectedProxyID)
                            .contentShape(Rectangle())
                            .onTapGesture { state.select(p.id) }
                            .accessibilityAddTraits(.isButton)
                            .accessibilityHint("Use this proxy")
                            .contextMenu {
                                Button("Use this proxy") { state.select(p.id) }
                                Button("Create Pool from this") {
                                    state.createPoolFromProxy(p)
                                }
                                Divider()
                                Button("Delete", role: .destructive) { pendingDelete = p }
                            }
                            .listRowInsets(EdgeInsets(top: 2, leading: 4, bottom: 2, trailing: 4))
                    }
                    .onMove { state.moveProxy(from: $0, to: $1) }
                    .onDelete { state.deleteProxies(at: $0) }
                }
                .listStyle(.plain)
            }
            Divider()
            HStack {
                Button { showingAdd = true } label: {
                    Label("Add", systemImage: "plus")
                }.buttonStyle(.borderless)
                Spacer()
            }
            .padding(8)
        }
        .sheet(isPresented: $showingAdd) {
            AddProxySheet { p in
                state.addProxy(p)
                state.select(p.id)
            }
        }
        .confirmationDialog("Delete proxy?",
                            isPresented: Binding(
                                get: { pendingDelete != nil },
                                set: { if !$0 { pendingDelete = nil } }),
                            titleVisibility: .visible,
                            presenting: pendingDelete) { proxy in
            Button("Delete \(proxy.name)", role: .destructive) {
                state.removeProxy(proxy.id)
                pendingDelete = nil
            }
            Button("Cancel", role: .cancel) { pendingDelete = nil }
        } message: { proxy in
            Text("\(proxy.host):\(proxy.port). This action can't be undone.")
        }
    }
}

// MARK: Pools section

struct PoolsSection: View {
    @EnvironmentObject var state: AppState
    @State private var showingAdd = false
    @State private var showingOverride = false
    @State private var pendingPoolDelete: UpstreamPool?
    @State private var pendingOverrideDelete: PoolOverride?

    var body: some View {
        VStack(spacing: 0) {
            if state.pools.isEmpty {
                VStack(spacing: 8) {
                    Spacer()
                    Image(systemName: "square.stack.3d.up")
                        .font(.title2).foregroundStyle(.secondary)
                    Text("No pools configured").foregroundStyle(.secondary)
                    Text("A pool routes traffic through its upstream proxy. The app adds a pool with one member, so it has no failover yet. While any pool exists, traffic goes through it instead of the quick proxy.")
                        .font(.caption2).foregroundStyle(.tertiary)
                        .multilineTextAlignment(.center).padding(.horizontal, 20)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 4) {
                        ForEach(state.pools) { pool in
                            PoolRow(pool: pool, health: state.poolHealth)
                                .contextMenu {
                                    Button(pool.isDefault ? "Default Pool" : "Set as Default") {
                                        state.setDefaultPool(pool.id)
                                    }
                                    .disabled(pool.isDefault)
                                    Divider()
                                    Button("Delete", role: .destructive) {
                                        pendingPoolDelete = pool
                                    }
                                }
                        }

                        // Override chain
                        if !state.poolOverrides.isEmpty {
                            Text("ROUTING OVERRIDES")
                                .font(.caption2.weight(.medium)).foregroundStyle(.secondary)
                                .padding(.horizontal, 12).padding(.top, 8)
                            ForEach(state.poolOverrides) { ov in
                                OverrideRow(override: ov,
                                            poolName: state.pools.first { $0.id == ov.poolId }?.name ?? "?")
                                    .contextMenu {
                                        Button("Delete", role: .destructive) {
                                            pendingOverrideDelete = ov
                                        }
                                    }
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }
            }
            Divider()
            HStack {
                Button { showingAdd = true } label: {
                    Label("Pool", systemImage: "plus")
                }.buttonStyle(.borderless)
                if !state.pools.isEmpty {
                    Button { showingOverride = true } label: {
                        Label("Route", systemImage: "arrow.triangle.branch")
                    }.buttonStyle(.borderless)
                }
                Spacer()
                Text(verbatim: state.pools.count == 1 ? "1 pool" : "\(state.pools.count) pools")
                    .font(.caption).foregroundStyle(.secondary)
            }
            .padding(8)
        }
        .sheet(isPresented: $showingAdd) {
            AddPoolSheet { state.addPool($0) }
        }
        .sheet(isPresented: $showingOverride) {
            AddOverrideSheet(pools: state.pools) { state.addPoolOverride($0) }
        }
        .modifier(PoolsConfirmations(pendingPoolDelete: $pendingPoolDelete,
                                     pendingOverrideDelete: $pendingOverrideDelete,
                                     state: state))
    }
}

/// Extracted as a ViewModifier because attaching two confirmationDialogs
/// directly on PoolsSection's body pushed SwiftUI's type-checker past its
/// reasonable-time threshold. The modifier carries the binding state in
/// and invokes the same mutations that would have happened inline.
private struct PoolsConfirmations: ViewModifier {
    @Binding var pendingPoolDelete: UpstreamPool?
    @Binding var pendingOverrideDelete: PoolOverride?
    let state: AppState

    func body(content: Content) -> some View {
        content
            .confirmationDialog("Delete pool?",
                                isPresented: Binding(
                                    get: { pendingPoolDelete != nil },
                                    set: { if !$0 { pendingPoolDelete = nil } }),
                                titleVisibility: .visible,
                                presenting: pendingPoolDelete) { pool in
                Button("Delete \(pool.name)", role: .destructive) {
                    state.removePool(pool.id)
                    pendingPoolDelete = nil
                }
                Button("Cancel", role: .cancel) { pendingPoolDelete = nil }
            } message: { pool in
                Text("\(pool.members.count) member(s). Routing overrides that use this pool are deleted too.")
            }
            .confirmationDialog("Delete routing override?",
                                isPresented: Binding(
                                    get: { pendingOverrideDelete != nil },
                                    set: { if !$0 { pendingOverrideDelete = nil } }),
                                titleVisibility: .visible,
                                presenting: pendingOverrideDelete) { ov in
                Button("Delete", role: .destructive) {
                    state.removePoolOverride(ov.id)
                    pendingOverrideDelete = nil
                }
                Button("Cancel", role: .cancel) { pendingOverrideDelete = nil }
            } message: { ov in
                Text("Pattern \"\(ov.hostPattern)\" will no longer route to its pool.")
            }
    }
}

struct OverrideRow: View {
    let override: PoolOverride
    let poolName: String
    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "arrow.triangle.branch")
                .foregroundStyle(.orange).frame(width: 20)
            Text(override.hostPattern)
                .font(.system(.caption, design: .monospaced))
            Image(systemName: "arrow.right")
                .font(.caption2).foregroundStyle(.tertiary)
            Text(poolName)
                .font(.caption.weight(.medium)).foregroundStyle(.blue)
            Spacer()
        }
        .padding(.horizontal, 12).padding(.vertical, 4)
    }
}

struct AddOverrideSheet: View {
    @Environment(\.dismiss) private var dismiss
    let pools: [UpstreamPool]
    @State private var pattern = ""
    @State private var selectedPoolId: UUID?
    let onAdd: (PoolOverride) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Add Routing Override").font(.headline)
            VStack(alignment: .leading, spacing: 6) {
                Text("Host pattern").font(.caption).foregroundStyle(.secondary)
                TextField("*.github.com", text: $pattern)
                    .textFieldStyle(.roundedBorder)
                Text("Route to Pool").font(.caption).foregroundStyle(.secondary)
                Picker("Route to pool", selection: $selectedPoolId) {
                    Text("Select...").tag(nil as UUID?)
                    ForEach(pools) { Text($0.name).tag($0.id as UUID?) }
                }
                .labelsHidden()
            }
            Text("Requests matching this pattern will use the selected pool instead of the default.")
                .font(.caption2).foregroundStyle(.tertiary)
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Add") {
                    guard let pid = selectedPoolId else { return }
                    onAdd(PoolOverride(hostPattern: pattern, poolId: pid))
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(pattern.isEmpty || selectedPoolId == nil)
            }
        }
        .padding(16).frame(width: 380)    }
}

// MARK: Direct section (destinations that skip the proxy)

struct DirectSection: View {
    @EnvironmentObject var state: AppState
    @State private var entry = ""
    @State private var refusal: String?

    private var hint: String? {
        let t = entry.trimmingCharacters(in: .whitespaces)
        if t.isEmpty { return nil }
        if case .failure(let e) = DirectDestination.parse(t) { return e.message }
        return nil
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("Destinations here never go through the proxy: no rules, no logging, no cache. Use it for private networks whose names only your VPN can resolve, such as a Headscale tailnet with its own domain or company names behind a VPN.")
                    .font(.caption2).foregroundStyle(.secondary)

                HStack(spacing: 4) {
                    TextField("corp.example or 10.20.0.0/16", text: $entry)
                        .textFieldStyle(.roundedBorder).font(.caption)
                        .accessibilityLabel("Domain or IPv4 network to skip the proxy")
                        .onSubmit(add)
                    Button("Add", action: add)
                        .controlSize(.small)
                        .disabled(entry.trimmingCharacters(in: .whitespaces).isEmpty || hint != nil)
                        .help(hint ?? "Add this destination")
                }
                if let message = hint ?? refusal {
                    Text(message).font(.caption2).foregroundStyle(.orange)
                }
                Text(state.isEnabled
                     ? "Changes apply at once; macOS asks for your password to update the system proxy."
                     : "Changes apply the next time you Enable.")
                    .font(.caption2).foregroundStyle(.tertiary)

                if state.directDestinations.isEmpty {
                    Text("No destinations added.").font(.caption2).foregroundStyle(.tertiary)
                } else {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(state.directDestinations, id: \.self) { d in
                            HStack(spacing: 6) {
                                Button {
                                    state.removeDirectDestination(d)
                                } label: {
                                    Image(systemName: "minus.circle")
                                }
                                .buttonStyle(.plain)
                                .help("Remove \(d)")
                                .accessibilityLabel("Remove \(d)")
                                Text(d).font(.system(.caption, design: .monospaced))
                                    .copyable(d, label: "Copy destination")
                            }
                        }
                    }
                }

                DisclosureGroup {
                    Text(ProxyManager.bypassList.joined(separator: ", "))
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.tertiary)
                        .textSelection(.enabled)
                } label: {
                    Text("Always direct (\(ProxyManager.bypassList.count)): this Mac, local networks, Tailscale, NetBird")
                        .font(.caption2).foregroundStyle(.secondary)
                }
            }
            .padding(12)
        }
    }

    private func add() {
        refusal = state.addDirectDestination(entry)
        if refusal == nil { entry = "" }
    }
}

// MARK: PAC section

struct PACSection: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text("Enable PAC Server").font(.caption)
                    Spacer()
                    Toggle("Enable PAC Server", isOn: pacBinding(\.enabled))
                        .labelsHidden().toggleStyle(.switch).controlSize(.mini)
                }

                if state.pacSettings.enabled {
                    Text("PAC (Proxy Auto-Configuration) catches apps that ignore HTTP_PROXY env vars. Most Electron apps (Slack, VSCode), Python, and Node.js respect PAC.")
                        .font(.caption2).foregroundStyle(.tertiary)

                    HStack {
                        Text("PAC Port").font(.caption)
                        Spacer()
                        TextField("PAC port", value: pacBinding(\.port), format: .number)
                            .textFieldStyle(.roundedBorder).frame(width: 70).font(.caption)
                    }

                    Picker("Mode", selection: pacBinding(\.mode)) {
                        ForEach(PACSettings.PACMode.allCases) { Text($0.rawValue).tag($0) }
                    }.font(.caption)

                    if state.pacSettings.mode == .smartBypass {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("DIRECT BYPASS").font(.caption2.weight(.medium)).foregroundStyle(.secondary)
                            Text("Domains in your Allowlist (Rules → Allow tab) will bypass the proxy entirely via PAC DIRECT.")
                                .font(.caption2).foregroundStyle(.tertiary)
                            let directCount = state.allowlist.filter(\.enabled).filter { !$0.pattern.contains("/") }.count
                            Text(verbatim: "\(directCount) domains configured for DIRECT bypass")
                                .font(.caption2).foregroundStyle(.secondary)
                        }
                    }

                    if state.isEnabled {
                        HStack {
                            Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                            Text(verbatim: PACServer.shared.pacURL)
                                .font(.system(.caption2, design: .monospaced))
                                .copyable(PACServer.shared.pacURL, label: "Copy PAC URL")
                        }
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        Text("APP COMPATIBILITY").font(.caption2.weight(.medium)).foregroundStyle(.secondary)
                        CompatRow(app: "Safari", works: true)
                        CompatRow(app: "Chrome / Edge", works: true)
                        CompatRow(app: "Electron (Slack, VSCode)", works: true)
                        CompatRow(app: "Python requests / httpx", works: true)
                        CompatRow(app: "Node.js fetch", works: true)
                        CompatRow(app: "curl", works: true)
                        CompatRow(app: "gRPC (Windsurf/Codeium)", works: false)
                    }
                }
            }
            .padding(12)
        }
    }

    private func pacBinding<T>(_ keyPath: WritableKeyPath<PACSettings, T>) -> Binding<T> {
        Binding(
            get: { state.pacSettings[keyPath: keyPath] },
            set: { newVal in
                var s = state.pacSettings
                s[keyPath: keyPath] = newVal
                state.updatePAC(s)
            }
        )
    }
}

struct CompatRow: View {
    let app: String
    let works: Bool
    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: works ? "checkmark.circle.fill" : "xmark.circle")
                .font(.caption2)
                .foregroundStyle(works ? .green : .red)
            Text(app).font(.caption2)
        }
    }
}

struct PoolRow: View {
    @EnvironmentObject var state: AppState
    let pool: UpstreamPool
    let health: [UUID: MemberHealth]

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: pool.isDefault ? "star.fill" : "square.stack.3d.up")
                .foregroundStyle(pool.isDefault ? .yellow : .secondary)
                .frame(width: 20)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 4) {
                    Text(pool.name)
                        .font(.callout)
                    if pool.id == PoolRouter.trafficPool(in: state.pools)?.id {
                        Text("IN USE")
                            .font(.caption2.weight(.medium))
                            .padding(.horizontal, 4).padding(.vertical, 1)
                            .background(.yellow.opacity(0.2), in: RoundedRectangle(cornerRadius: 3))
                            .foregroundStyle(.yellow)
                            .help("Receives every request that no routing override sends elsewhere. While any pool exists, the quick proxy is not used.")
                    }
                }
                HStack(spacing: 6) {
                    Text(pool.strategy.rawValue)
                    Text(verbatim: pool.members.count == 1 ? "• 1 member" : "• \(pool.members.count) members")
                    let healthy = pool.members.filter { health[$0.id]?.isHealthy ?? true }.count
                    Text(verbatim: "• \(healthy)/\(pool.members.count) healthy")
                        .foregroundStyle(healthy == pool.members.count ? .green : .orange)
                }
                .font(.caption2).foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(.horizontal, 12).padding(.vertical, 6)
    }
}

struct AddPoolSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var host = ""
    @State private var port = "8080"
    @State private var strategy: UpstreamPool.Strategy = .failover
    let onAdd: (UpstreamPool) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Add Pool").font(.headline)
            VStack(alignment: .leading, spacing: 6) {
                Text("Pool Name").font(.caption).foregroundStyle(.secondary)
                TextField("My Pool", text: $name)
                    .textFieldStyle(.roundedBorder)
                Text("First Member Host").font(.caption).foregroundStyle(.secondary)
                TextField("proxy1.example.com", text: $host)
                    .textFieldStyle(.roundedBorder)
                Text("Port").font(.caption).foregroundStyle(.secondary)
                TextField("8080", text: $port)
                    .textFieldStyle(.roundedBorder)
                Text("Strategy").font(.caption).foregroundStyle(.secondary)
                Picker("Strategy", selection: $strategy) {
                    ForEach(UpstreamPool.Strategy.allCases) { Text($0.rawValue).tag($0) }
                }
                .labelsHidden()
            }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Add") {
                    let pool = UpstreamPool(
                        name: name.isEmpty ? "Pool" : name,
                        members: [PoolMember(host: host.trimmingCharacters(in: .whitespaces),
                                             port: Int(port) ?? 8080)],
                        strategy: strategy,
                        healthCheck: HealthCheckConfig()
                    )
                    onAdd(pool)
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!InputValidator.isValidHost(host) || !InputValidator.isValidPort(port))
            }
            if !host.isEmpty && (!InputValidator.isValidHost(host) || !InputValidator.isValidPort(port)) {
                Text("Enter a host name or IP address, and a port from 1 to 65535.")
                    .font(.caption2).foregroundStyle(.orange)
            }
        }
        .padding(16).frame(width: 340)    }
}

struct ProxyRow: View {
    let proxy: ProxyConfig
    let isSelected: Bool

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: isSelected ? "largecircle.fill.circle" : "circle")
                .foregroundStyle(isSelected ? Color.accentColor : .secondary)
            VStack(alignment: .leading, spacing: 1) {
                Text(proxy.name)
                    .font(.callout)
                Text(verbatim: "\(proxy.host):\(proxy.port)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .copyable("\(proxy.host):\(proxy.port)", label: "Copy address")
            }
            Spacer()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(
            isSelected
            ? Color.accentColor.opacity(0.10)
            : Color.clear,
            in: RoundedRectangle(cornerRadius: 6)
        )
        .padding(.horizontal, 6)
    }
}

struct AddProxySheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var host = ""
    @State private var port = "8080"
    let onAdd: (ProxyConfig) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Add Proxy").font(.headline)

            VStack(alignment: .leading, spacing: 6) {
                Text("Name").font(.caption).foregroundStyle(.secondary)
                TextField("My Proxy", text: $name)
                    .textFieldStyle(.roundedBorder)

                Text("Host").font(.caption).foregroundStyle(.secondary)
                TextField("192.168.1.1 or proxy.example.com", text: $host)
                    .textFieldStyle(.roundedBorder)

                Text("Port").font(.caption).foregroundStyle(.secondary)
                TextField("8080", text: $port)
                    .textFieldStyle(.roundedBorder)

                Text("The proxy carries both HTTP and HTTPS traffic.")
                    .font(.caption2).foregroundStyle(.tertiary)
                    .padding(.top, 4)
            }

            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Add") {
                    let p = ProxyConfig(
                        name: name.isEmpty ? "Proxy" : name,
                        host: host.trimmingCharacters(in: .whitespaces),
                        port: Int(port) ?? 8080,
                        applyToHTTPS: true
                    )
                    onAdd(p)
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!InputValidator.isValidHost(host) || !InputValidator.isValidPort(port))
                .disabled(host.isEmpty)
            }
            if !host.isEmpty && (!InputValidator.isValidHost(host) || !InputValidator.isValidPort(port)) {
                Text("Enter a host name or IP address, and a port from 1 to 65535.")
                    .font(.caption2).foregroundStyle(.orange)
            }
        }
        .padding(16)
        .frame(width: 320)    }
}

// MARK: - Logs tab (search, filter, click-to-rule)

struct LogsView: View {
    @EnvironmentObject var state: AppState
    @State private var search = ""
    @State private var debouncedSearch = ""
    @State private var levelFilter: LogEntry.Level?
    @State private var confirmingClear = false

    private var filteredLogs: [LogEntry] {
        state.logs.filter { entry in
            if let lf = levelFilter, entry.level != lf { return false }
            if debouncedSearch.isEmpty { return true }
            let q = debouncedSearch.lowercased()
            return entry.message.lowercased().contains(q) ||
                   entry.host.lowercased().contains(q)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            // Search + filter bar
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(.secondary)
                    .font(.caption)
                TextField("Search logs...", text: $search)
                    .textFieldStyle(.plain)
                    .font(.caption)

                Picker("Level", selection: $levelFilter) {
                    Text("All").tag(LogEntry.Level?.none)
                    ForEach([LogEntry.Level.info, .warn, .error], id: \.self) { level in
                        Label(level.displayName, systemImage: level.symbol)
                            .labelStyle(.iconOnly)
                            .tag(LogEntry.Level?.some(level))
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .controlSize(.small)
                .fixedSize()
                .help("Filter by level: all, info, warnings, errors")
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)

            Divider()

            if filteredLogs.isEmpty {
                Spacer()
                VStack(spacing: 6) {
                    Image(systemName: state.logs.isEmpty ? "doc.text" : "magnifyingglass")
                        .font(.title2).foregroundStyle(.quaternary)
                    Text(state.logs.isEmpty ? "No logs yet" : "No matching logs")
                        .font(.caption).foregroundStyle(.secondary)
                    if state.logs.isEmpty {
                        Text("Logs appear here when the proxy is active")
                            .font(.caption2).foregroundStyle(.tertiary)
                    }
                }
                Spacer()
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 2) {
                        ForEach(filteredLogs.reversed()) { entry in
                            EquatableView(content: LogRow(entry: entry))
                                .contextMenu {
                                    if !entry.host.isEmpty {
                                        Button("Block \(entry.host)") {
                                            state.addRule(WAFRule(
                                                name: "Block \(entry.host)",
                                                kind: .blockDomain,
                                                pattern: entry.host,
                                                category: "Custom"
                                            ))
                                        }
                                        Button("Allow \(entry.host)") {
                                            state.addAllowRule(entry.host)
                                        }
                                        Button("Search: \(entry.host)") {
                                            search = entry.host
                                        }
                                        Divider()
                                    }
                                    Button("Copy") { Clipboard.copy(entry.copyLine()) }
                                    Button("Copy as JSON") {
                                        let obj: [String: Any] = [
                                            "timestamp": ISO8601DateFormatter().string(from: entry.timestamp),
                                            "level": entry.level.rawValue,
                                            "host": entry.host,
                                            "message": entry.message,
                                        ]
                                        if let data = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]),
                                           let str = String(data: data, encoding: .utf8) {
                                            NSPasteboard.general.clearContents()
                                            NSPasteboard.general.setString(str, forType: .string)
                                        }
                                    }
                                }
                        }
                    }
                    .padding(6)
                }
            }

            Divider()
            HStack {
                Text(verbatim: "\(filteredLogs.count)\(filteredLogs.count != state.logs.count ? " / \(state.logs.count)" : "") entries")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .help("The list keeps the last 500 entries. BLOCKED, BLACKLIST and AGENT lines appear once per host and rule, so this is not a count of blocks: see the Stats tab.")
                Spacer()
                Button("Copy visible") { Clipboard.copy(LogEntry.copyText(filteredLogs)) }
                    .buttonStyle(.borderless)
                    .disabled(filteredLogs.isEmpty)
                    .help("Copy the entries shown, oldest first, with date, time and level")
                Button("Clear") { confirmingClear = true }
                    .buttonStyle(.borderless)
                    .disabled(state.logs.isEmpty)
            }
            .padding(8)
        }
        .task(id: search) {
            try? await Task.sleep(for: .milliseconds(300))
            if !Task.isCancelled { debouncedSearch = search }
        }
        .confirmationDialog("Clear all log entries?",
                            isPresented: $confirmingClear,
                            titleVisibility: .visible) {
            Button("Clear \(state.logs.count) entries", role: .destructive) {
                state.clearLogs()
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Clears the list. The log file on disk is kept, and its last 200 entries are shown again at the next launch.")
        }
    }
}

struct LogRow: View, Equatable {
    let entry: LogEntry
    private static let formatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    static func == (lhs: LogRow, rhs: LogRow) -> Bool {
        lhs.entry.id == rhs.entry.id
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text(Self.formatter.string(from: entry.timestamp))
                .font(.system(.caption2, design: .monospaced))
                .foregroundStyle(.tertiary)
            Image(systemName: entry.level.symbol)
                .font(.caption2)
                .foregroundStyle(color)
                .accessibilityLabel(entry.level.displayName)
            Text(entry.message)
                .font(.caption2)
                .lineLimit(2)
                .help(entry.message)
            Spacer(minLength: 0)
        }
        .copyable(entry.copyLine(), label: "Copy log line")
        .padding(.vertical, 1)
    }
    private var color: Color {
        switch entry.level {
        case .info:  return .blue
        case .warn:  return .orange
        case .error: return .red
        }
    }
}

// MARK: - Community bar

struct CommunityBar: View {
    @Environment(\.openURL) private var openURL
    var onQuit: () -> Void = {}

    private let links: [(icon: String, label: String, url: String)] = [
        ("star",              "Star on GitHub",    "https://github.com/fabriziosalmi/proxymate"),
        ("ant",               "Report a bug",      "https://github.com/fabriziosalmi/proxymate/issues/new?labels=bug&template=bug_report.yml"),
        ("plus.bubble",       "Suggest an idea",   "https://github.com/fabriziosalmi/proxymate/issues/new?labels=enhancement&template=feature_request.yml"),
        ("text.bubble",       "Discussions",       "https://github.com/fabriziosalmi/proxymate/discussions"),
        ("arrow.up.heart",    "Support the project", "https://github.com/sponsors/fabriziosalmi"),
    ]

    var body: some View {
        // Icon-only footer: labels are in the tooltips and accessibility
        // labels. Quit sits at the far right on every tab.
        Divider()
        HStack(spacing: 2) {
            ForEach(links, id: \.label) { link in
                Button {
                    if let u = URL(string: link.url) { openURL(u) }
                } label: {
                    Image(systemName: link.icon)
                        .font(.system(size: 13))
                        .frame(width: 30, height: 24)
                        .foregroundStyle(.secondary)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(link.label)
                .accessibilityLabel(link.label)
            }
            Spacer()
            Button(action: onQuit) {
                Image(systemName: "power")
                    .font(.system(size: 13, weight: .medium))
                    .frame(width: 30, height: 24)
                    .foregroundStyle(.secondary)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("Quit Proxymate  ⌘Q")
            .accessibilityLabel("Quit Proxymate")
        }
        .padding(.vertical, 3)
        .padding(.horizontal, 8)
    }
}

// MARK: - Stats tab

/// One period for every number: since the last Enable. Totals come from the
/// proxy's single blocked-response event, so they include every reason.
struct StatsView: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                summary
                if state.stats.enabledSince != nil {
                    activityChart
                    blockedByReason
                    TopHostsList()
                    details
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(12)
        }
    }

    @ViewBuilder private var summary: some View {
        if let since = state.stats.enabledSince {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 0) {
                    Text("Since ")
                    Text(since, style: .time)
                    Text(" · ")
                    Text(since, style: .relative)
                }
                .font(.caption).foregroundStyle(.secondary)
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(verbatim: state.stats.totalRequests.formatted())
                        .font(.title2.weight(.semibold)).monospacedDigit()
                        .contentTransition(.numericText())
                    Text("requests").foregroundStyle(.secondary)
                    Text(verbatim: "·").foregroundStyle(.tertiary)
                    Text(verbatim: state.stats.requestsDenied.formatted())
                        .font(.title2.weight(.semibold)).monospacedDigit()
                        .foregroundStyle(state.stats.requestsDenied > 0 ? Color.red : Color.primary)
                        .contentTransition(.numericText())
                    Text("blocked").foregroundStyle(.secondary)
                }
                .help("HTTP requests plus HTTPS connections. Without TLS interception an HTTPS connection counts once, however many requests it carries.")
            }
            .accessibilityElement(children: .combine)
        } else {
            Label("Proxymate is off. Numbers start at the next Enable.", systemImage: "pause.circle")
                .font(.callout).foregroundStyle(.secondary)
        }
    }

    private var activityChart: some View {
        let points = Array(state.timeSeries.points.enumerated())
        let last = max(points.count - 1, 1)
        return VStack(alignment: .leading, spacing: 4) {
            sectionTitle("LAST 10 MINUTES")
            Chart {
                ForEach(points, id: \.element.id) { index, point in
                    BarMark(x: .value("Time", index), y: .value("Requests", point.allowed))
                        .foregroundStyle(by: .value("Kind", "Allowed"))
                    BarMark(x: .value("Time", index), y: .value("Requests", point.blocked))
                        .foregroundStyle(by: .value("Kind", "Blocked"))
                }
            }
            .chartForegroundStyleScale(["Allowed": Color.blue.opacity(0.7), "Blocked": Color.red])
            .chartLegend(.hidden)
            .chartXScale(domain: -0.5...(Double(last) + 0.5))
            .chartXAxis {
                AxisMarks(values: [0, last / 2, last]) { value in
                    AxisValueLabel {
                        switch value.as(Int.self) {
                        case 0: Text("-10 min")
                        case last: Text("now")
                        default: Text("-5 min")
                        }
                    }
                    .font(.caption2)
                }
            }
            .chartYAxis {
                AxisMarks(position: .leading, values: .automatic(desiredCount: 3)) { value in
                    AxisGridLine()
                    AxisValueLabel {
                        if let v = value.as(Int.self) { Text(verbatim: "\(v)").font(.caption2) }
                    }
                }
            }
            .frame(height: 90)
            .help("Requests per 10 seconds")
            HStack(spacing: 12) {
                Label("Allowed", systemImage: "square.fill").foregroundStyle(.blue.opacity(0.7))
                Label("Blocked", systemImage: "square.fill").foregroundStyle(.red)
            }
            .font(.caption2)
        }
    }

    private struct Reason: Identifiable {
        let id: String
        let symbol: String
        let count: Int
        let help: String
    }

    private var blockReasons: [Reason] {
        let s = state.stats
        return [
            Reason(id: "Rules and agent policies", symbol: "shield", count: s.requestsBlocked,
                   help: "WAF rules, mock rules and AI agent policies set to Block"),
            Reason(id: "Blacklists", symbol: "list.bullet", count: s.blacklistBlocked,
                   help: "Hosts and addresses on an enabled blacklist"),
            Reason(id: "Secrets leaving", symbol: "key", count: s.exfiltrationBlocked,
                   help: "Requests carrying a secret that matched an exfiltration pattern"),
        ].filter { $0.count > 0 }
    }

    private var alerts: [Reason] {
        let s = state.stats
        return [
            Reason(id: "C2 indicators", symbol: "antenna.radiowaves.left.and.right", count: s.c2Detections,
                   help: "Requests matching a command-and-control fingerprint. Blocked only if C2 is set to Block."),
            Reason(id: "Beaconing", symbol: "metronome", count: s.beaconingAlerts,
                   help: "Requests repeated at a fixed interval. Blocked only if beaconing is set to Block."),
        ].filter { $0.count > 0 }
    }

    @ViewBuilder private var blockedByReason: some View {
        VStack(alignment: .leading, spacing: 6) {
            sectionTitle("BLOCKED BY REASON")
            if blockReasons.isEmpty {
                Text("Nothing blocked in this period.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            ForEach(blockReasons) { reasonRow($0) }
            if !alerts.isEmpty {
                sectionTitle("ALERTS").padding(.top, 4)
                ForEach(alerts) { reasonRow($0) }
            }
        }
    }

    private func reasonRow(_ r: Reason) -> some View {
        HStack(spacing: 8) {
            Image(systemName: r.symbol).frame(width: 16).foregroundStyle(.secondary)
            Text(r.id).font(.callout)
            Spacer()
            Text(verbatim: r.count.formatted()).font(.callout.weight(.medium)).monospacedDigit()
        }
        .help(r.help)
        .accessibilityElement(children: .combine)
    }

    private var details: some View {
        let s = state.stats
        let cacheTotal = s.cacheHits + s.cacheMisses
        return VStack(alignment: .leading, spacing: 6) {
            sectionTitle("DETAILS")
            detailRow("Cache hit rate",
                      cacheTotal > 0 ? "\(s.cacheHits * 100 / cacheTotal)% of \(cacheTotal.formatted())" : "no cache activity",
                      help: "Share of cacheable requests answered from the cache")
            detailRow("Privacy changes", s.privacyActions.formatted(),
                      help: "Headers removed or rewritten on plain HTTP requests")
            detailRow("Decrypted connections", s.mitmIntercepted.formatted(),
                      help: "HTTPS connections passed to TLS interception (observation only)")
        }
    }

    private func detailRow(_ title: String, _ value: String, help: String) -> some View {
        HStack {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Spacer()
            Text(verbatim: value).font(.caption).monospacedDigit()
        }
        .help(help)
        .accessibilityElement(children: .combine)
    }

    private func sectionTitle(_ text: String) -> some View {
        Text(text).font(.caption2.weight(.medium)).foregroundStyle(.secondary)
    }
}

private struct TopHostsList: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        let _ = state.statsTick  // 1 Hz tick, confined here
        let topHosts = HostMemory.shared.topHosts(limit: 5)
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text("TOP HOSTS").font(.caption2.weight(.medium)).foregroundStyle(.secondary)
                Spacer()
                Text(verbatim: "\(HostMemory.shared.totalHosts) hosts")
                    .font(.caption2).foregroundStyle(.tertiary)
            }
            .help("Allowed requests per host in this period")
            if topHosts.isEmpty {
                Text("No requests yet.").font(.caption).foregroundStyle(.secondary)
            }
            ForEach(topHosts, id: \.host) { item in
                HStack(spacing: 6) {
                    Text(item.host)
                        .font(.system(.caption, design: .monospaced))
                        .lineLimit(1).truncationMode(.middle)
                        .copyable(item.host, label: "Copy host")
                    Spacer()
                    Text(verbatim: item.profile.requestCount.formatted())
                        .font(.caption).monospacedDigit()
                }
            }
        }
    }
}

struct StatCard: View {
    let title: String
    let value: String
    let color: Color
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(value)
                .font(.title3.weight(.medium))
                .foregroundStyle(color)
                .lineLimit(1)
                .minimumScaleFactor(0.7)
                .contentTransition(.numericText())
                .animation(.easeInOut(duration: 0.3), value: value)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(.quaternary.opacity(0.4),
                    in: RoundedRectangle(cornerRadius: 8))
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(title): \(value)")
    }
}

// MARK: - Rules tab (segmented: WAF / Blacklists / Exfiltration)

struct RulesView: View {
    @EnvironmentObject var state: AppState
    @State private var section: RulesSection = .waf

    enum RulesSection: String, CaseIterable, Identifiable {
        case waf          = "WAF"
        case allowlist    = "Allow"
        case blacklists   = "Lists"
        case exfiltration = "Secrets"
        case threats      = "Threats"
        var id: String { rawValue }
    }

    var body: some View {
        VStack(spacing: 0) {
            Picker("Section", selection: $section) {
                ForEach(RulesSection.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .controlSize(.small)
            .padding(8)

            Divider()

            switch section {
            case .waf:          WAFRulesSection()
            case .allowlist:    AllowlistSection()
            case .blacklists:   BlacklistsSection()
            case .exfiltration: ExfiltrationSection()
            case .threats:      ThreatsSection()
            }
        }
    }
}

// MARK: WAF sub-section

struct WAFRulesSection: View {
    @EnvironmentObject var state: AppState
    @State private var showingAdd = false
    @State private var showingImport = false
    @State private var pendingRuleDelete: WAFRule?

    private var grouped: [(category: String, rules: [WAFRule])] {
        let dict = Dictionary(grouping: state.rules) { $0.category.isEmpty ? "Custom" : $0.category }
        return dict.keys.sorted().map { ($0, dict[$0]!) }
    }

    var body: some View {
        VStack(spacing: 0) {
            if state.rules.isEmpty {
                VStack(spacing: 8) {
                    Spacer()
                    Image(systemName: "shield.lefthalf.filled")
                        .font(.title2).foregroundStyle(.quaternary)
                    Text("No rules yet").font(.caption).foregroundStyle(.secondary)
                    Text("Rules control what gets blocked, allowed, or inspected")
                        .font(.caption2).foregroundStyle(.tertiary)
                    Button("Load examples") { state.loadExampleRules() }
                        .buttonStyle(.bordered).controlSize(.small)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
            } else {
                List {
                    ForEach(state.rules) { rule in
                        HStack(spacing: 0) {
                            RuleRow(rule: rule)
                            Spacer()
                            Toggle(rule.name, isOn: Binding(
                                get: { rule.enabled },
                                set: { _ in state.toggleRule(rule.id) }
                            ))
                            .toggleStyle(.switch)
                            .controlSize(.mini)
                            .labelsHidden()
                        }
                        .contextMenu {
                            Button(rule.enabled ? "Disable" : "Enable") {
                                state.toggleRule(rule.id)
                            }
                            Divider()
                            Button("Delete", role: .destructive) {
                                pendingRuleDelete = rule
                            }
                        }
                        .listRowInsets(EdgeInsets(top: 1, leading: 4, bottom: 1, trailing: 8))
                    }
                    .onMove { state.moveRule(from: $0, to: $1) }
                    .onDelete { state.deleteRules(at: $0) }
                }
                .listStyle(.plain)
            }
            Divider()
            HStack {
                Button { showingAdd = true } label: {
                    Label("Add", systemImage: "plus")
                }.buttonStyle(.borderless)
                Button("Examples") { state.loadExampleRules() }
                    .buttonStyle(.borderless).foregroundStyle(.secondary)
                    .help("Load example rules")
                Button("Import") { showingImport = true }
                    .buttonStyle(.borderless).foregroundStyle(.secondary)
                Spacer()
                Toggle(isOn: Binding(
                    get: { state.wafShadowMode },
                    set: { state.wafShadowMode = $0; state.syncShadowMode() }
                )) {
                    HStack(spacing: 3) {
                        Text("Shadow").lineLimit(1).fixedSize()
                        // Inline `(?)` so the meaning is discoverable at
                        // a glance — the prior `.help` tooltip was the
                        // only explanation, and most users never hover.
                        Image(systemName: "questionmark.circle")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                }
                .toggleStyle(.switch).controlSize(.mini)
                .help("Shadow mode: log what would be blocked without actually blocking it (dry run for tuning new rules).")
                Text(verbatim: "\(state.rules.filter(\.enabled).count) of \(state.rules.count) active")
                    .font(.caption).foregroundStyle(.secondary)
                    .lineLimit(1).fixedSize()
                    .help("Enabled rules / total rules")
            }
            .padding(8)
        }
        .sheet(isPresented: $showingAdd) {
            AddRuleSheet { state.addRule($0) }
        }
        .sheet(isPresented: $showingImport) {
            ImportRulesSheet()
        }
        .confirmationDialog("Delete WAF rule?",
                            isPresented: Binding(
                                get: { pendingRuleDelete != nil },
                                set: { if !$0 { pendingRuleDelete = nil } }),
                            titleVisibility: .visible,
                            presenting: pendingRuleDelete) { rule in
            Button("Delete", role: .destructive) {
                state.removeRule(rule.id)
                pendingRuleDelete = nil
            }
            Button("Cancel", role: .cancel) { pendingRuleDelete = nil }
        } message: { rule in
            Text("\(rule.kind.rawValue): \(rule.pattern)")
        }
    }
}

struct RuleRow: View {
    let rule: WAFRule
    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "shield.lefthalf.filled")
                .foregroundStyle(rule.enabled ? .red : .secondary)
            VStack(alignment: .leading, spacing: 1) {
                Text(rule.name.isEmpty ? rule.pattern : rule.name)
                    .font(.callout)
                Text("\(rule.kind.rawValue) • \(rule.pattern)")
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    .copyable(rule.pattern, label: "Copy pattern")
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 12).padding(.vertical, 6)
    }
}

struct AddRuleSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var kind: WAFRule.Kind = .blockDomain
    @State private var pattern = ""
    @State private var category = "Custom"
    let onAdd: (WAFRule) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Add Rule").font(.headline)

            VStack(alignment: .leading, spacing: 6) {
                Text("Name (optional)").font(.caption).foregroundStyle(.secondary)
                TextField("My Rule", text: $name)
                    .textFieldStyle(.roundedBorder)

                Text("Type").font(.caption).foregroundStyle(.secondary)
                Picker("Rule type", selection: $kind) {
                    ForEach(WAFRule.Kind.allCases) { Text($0.rawValue).tag($0) }
                }
                .labelsHidden()

                Text("Pattern").font(.caption).foregroundStyle(.secondary)
                TextField(placeholder, text: $pattern)
                    .textFieldStyle(.roundedBorder)
                if kind == .blockContent || kind == .blockRegex {
                    Text("Matched against the URL and headers of plain HTTP requests. For HTTPS only the host is visible, so this rule does not see those requests.")
                        .font(.caption2).foregroundStyle(.tertiary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Text("Category").font(.caption).foregroundStyle(.secondary)
                TextField("Custom", text: $category)
                    .textFieldStyle(.roundedBorder)
            }

            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Add") {
                    onAdd(WAFRule(name: name, kind: kind, pattern: pattern,
                                  category: category.isEmpty ? "Custom" : category))
                    dismiss()
                }
                .keyboardShortcut(.defaultAction).disabled(!isPatternValid)
            }
            if kind == .blockRegex && !pattern.isEmpty && !InputValidator.isValidRegex(pattern) {
                // Compile failure surfaces HERE rather than at first match,
                // where it would have crashed the proxy on a real request.
                Label("This regex doesn't compile. Check the pattern syntax.",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.caption2).foregroundStyle(.orange)
            }
        }
        .padding(16).frame(width: 340)    }

    /// Pattern is valid if non-empty and, for regex-kind rules, actually
    /// compiles with NSRegularExpression. Other rule kinds (domain / IP /
    /// content substring) accept any non-empty string.
    private var isPatternValid: Bool {
        guard !pattern.isEmpty else { return false }
        if kind == .blockRegex { return InputValidator.isValidRegex(pattern) }
        return true
    }

    private var placeholder: String {
        switch kind {
        case .allowDomain:  return "example.com"
        case .blockIP:      return "1.2.3.4"
        case .blockDomain:  return "example.com"
        case .blockContent: return "substring"
        case .blockRegex:   return "(?i)union\\s+select"
        case .mockDomain:   return "tracker.example.com"
        }
    }
}

// MARK: Import sheet

struct ImportRulesSheet: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var source: ImportSource = .url
    @State private var urlText = ""
    @State private var pasteText = ""
    @State private var format: RuleImporter.ImportFormat = .autoDetect
    @State private var category = "Imported"

    enum ImportSource: String, CaseIterable { case url = "URL", paste = "Paste" }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Import Rules").font(.headline)
            Picker("Source", selection: $source) {
                ForEach(ImportSource.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }.pickerStyle(.segmented)

            if source == .url {
                TextField("https://example.com/hosts.txt", text: $urlText)
                    .textFieldStyle(.roundedBorder).font(.caption)
            } else {
                TextEditor(text: $pasteText)
                    .font(.system(.caption, design: .monospaced))
                    .frame(height: 100)
                    .border(Color.secondary.opacity(0.3))
            }

            HStack {
                Picker("Format", selection: $format) {
                    ForEach(RuleImporter.ImportFormat.allCases) { Text($0.rawValue).tag($0) }
                }.frame(width: 160)
                TextField("Category", text: $category)
                    .textFieldStyle(.roundedBorder).frame(width: 100)
            }.font(.caption)

            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Import") {
                    if source == .url {
                        state.importRulesFromURL(urlText, format: format, category: category)
                    } else {
                        state.importRulesFromText(pasteText, format: format, category: category)
                    }
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(source == .url ? urlText.isEmpty : pasteText.isEmpty)
            }
        }
        .padding(16).frame(width: 400)    }
}

// MARK: Allowlist sub-section

struct AllowlistSection: View {
    /// "3 entries", or "2 of 3 active" when some are disabled.
    static func countLabel(active: Int, total: Int) -> String {
        active == total ? "\(total) \(total == 1 ? "entry" : "entries")" : "\(active) of \(total) active"
    }

    @EnvironmentObject var state: AppState
    @State private var showingAdd = false
    @State private var pendingDelete: AllowEntry?

    var body: some View {
        VStack(spacing: 0) {
            if state.allowlist.isEmpty {
                VStack(spacing: 8) {
                    Spacer()
                    Image(systemName: "checkmark.shield")
                        .font(.title2).foregroundStyle(.quaternary)
                    Text("No allowlist entries").font(.caption).foregroundStyle(.secondary)
                    Text("Allowed hosts skip block rules and blacklists. Secret scanning and C2 detection still apply. Supports IPs, CIDR ranges and domains.")
                        .font(.caption2).foregroundStyle(.tertiary)
                        .multilineTextAlignment(.center).padding(.horizontal, 16)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
            } else {
                List {
                    ForEach(state.allowlist) { entry in
                        HStack(spacing: 0) {
                            AllowEntryRow(entry: entry)
                            Toggle(entry.pattern, isOn: Binding(
                                get: { entry.enabled },
                                set: { _ in state.toggleAllowEntry(entry.id) }
                            ))
                            .toggleStyle(.switch).controlSize(.mini).labelsHidden()
                        }
                            .contextMenu {
                                Button(entry.enabled ? "Disable" : "Enable") {
                                    state.toggleAllowEntry(entry.id)
                                }
                                Divider()
                                Button("Delete", role: .destructive) {
                                    pendingDelete = entry
                                }
                            }
                            .listRowInsets(EdgeInsets(top: 1, leading: 4, bottom: 1, trailing: 4))
                    }
                    .onMove { state.moveAllowEntries(from: $0, to: $1) }
                    .onDelete { state.deleteAllowEntries(at: $0) }
                }
                .listStyle(.plain)
            }
            Divider()
            HStack {
                Button { showingAdd = true } label: {
                    Label("Add", systemImage: "plus")
                }.buttonStyle(.borderless)
                Spacer()
                Text(verbatim: Self.countLabel(active: state.allowlist.filter(\.enabled).count, total: state.allowlist.count))
                    .font(.caption).foregroundStyle(.secondary)
            }
            .padding(8)
        }
        .sheet(isPresented: $showingAdd) {
            AddAllowEntrySheet { state.addAllowEntry($0) }
        }
        .confirmationDialog("Delete allow entry?",
                            isPresented: Binding(get: { pendingDelete != nil },
                                                 set: { if !$0 { pendingDelete = nil } }),
                            presenting: pendingDelete) { entry in
            Button("Delete \(entry.pattern)", role: .destructive) {
                state.removeAllowEntry(entry.id)
                pendingDelete = nil
            }
            Button("Cancel", role: .cancel) { pendingDelete = nil }
        } message: { _ in
            Text("Requests to this host are checked by block rules and blacklists again.")
        }
    }
}

struct AllowEntryRow: View {
    let entry: AllowEntry
    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "checkmark.shield")
                .foregroundStyle(entry.enabled ? .green : .secondary)
            VStack(alignment: .leading, spacing: 1) {
                Text(entry.pattern)
                    .font(.system(.callout, design: .monospaced))
                    .copyable(entry.pattern, label: "Copy pattern")
                if !entry.note.isEmpty {
                    Text(entry.note).font(.caption2).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if !entry.enabled {
                Text("OFF").font(.caption2.weight(.medium)).foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, 12).padding(.vertical, 6)
    }
}

struct AddAllowEntrySheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var pattern = ""
    @State private var note = ""
    let onAdd: (AllowEntry) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Add Allow Entry").font(.headline)
            VStack(alignment: .leading, spacing: 6) {
                Text("Pattern").font(.caption).foregroundStyle(.secondary)
                TextField("IP, CIDR (10.0.0.0/8), or domain", text: $pattern)
                    .textFieldStyle(.roundedBorder)
                if let reason = hint {
                    Text(reason).font(.caption2).foregroundStyle(.orange)
                }
                Text("An entry allows the host on every port and protocol.")
                    .font(.caption2).foregroundStyle(.tertiary)
                Text("Note (optional)").font(.caption).foregroundStyle(.secondary)
                TextField("Why is this allowed?", text: $note)
                    .textFieldStyle(.roundedBorder)
            }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Add") {
                    onAdd(AllowEntry(pattern: pattern, note: note))
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(pattern.trimmingCharacters(in: .whitespaces).isEmpty || hint != nil)
                .help(hint ?? "Add this entry")
            }
        }
        .padding(16).frame(width: 380)    }

    private var hint: String? {
        let t = pattern.trimmingCharacters(in: .whitespaces)
        return t.isEmpty ? nil : AllowlistMatcher.validationError(t)
    }
}

// MARK: Threats sub-section (C2, Beaconing, Agent policies)

struct ThreatsSection: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                // C2 Detection
                sectionHeader("C2 FRAMEWORK DETECTION")
                HStack {
                    Text("Enable C2 detection").font(.caption)
                    Spacer()
                    Toggle("Enable C2 detection", isOn: c2Binding(\.enabled))
                        .labelsHidden().toggleStyle(.switch).controlSize(.mini)
                }
                if state.c2Settings.enabled {
                    Picker("Action", selection: c2Binding(\.action)) {
                        ForEach(C2Settings.Action.allCases) { Text($0.rawValue).tag($0) }
                    }.font(.caption).pickerStyle(.segmented)
                    Text("Detects Cobalt Strike, Sliver, Mythic, Empire, Havoc, Metasploit default signatures in the URL and headers of plain HTTP requests. HTTPS requests are not visible to it.")
                        .font(.caption2).foregroundStyle(.tertiary)
                    if state.stats.c2Detections > 0 {
                        HStack {
                            Image(systemName: "exclamationmark.shield")
                                .foregroundStyle(.red)
                            Text(verbatim: "\(state.stats.c2Detections) C2 detections since Enable")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }

                Divider()

                // Beaconing
                sectionHeader("BEACONING DETECTION")
                HStack {
                    Text("Enable beaconing detection").font(.caption)
                    Spacer()
                    Toggle("Enable beaconing detection", isOn: beaconBinding(\.enabled))
                        .labelsHidden().toggleStyle(.switch).controlSize(.mini)
                }
                if state.beaconingSettings.enabled {
                    Picker("Action", selection: beaconBinding(\.action)) {
                        ForEach(BeaconingSettings.Action.allCases) { Text($0.rawValue).tag($0) }
                    }.font(.caption).pickerStyle(.segmented)
                    HStack {
                        Text("Threshold").font(.caption)
                        Spacer()
                        TextField("Threshold", value: beaconBinding(\.minConsecutive), format: .number)
                            .textFieldStyle(.roundedBorder).frame(width: 40).font(.caption)
                        Text("intervals").font(.caption2).foregroundStyle(.secondary)
                    }
                    HStack {
                        Text("Jitter tolerance").font(.caption)
                        Spacer()
                        TextField("Jitter tolerance", value: beaconBinding(\.jitterTolerancePercent), format: .number)
                            .textFieldStyle(.roundedBorder).frame(width: 40).font(.caption)
                        Text("%").font(.caption2).foregroundStyle(.secondary)
                    }
                    Text("Detects same host+path requested at fixed intervals. Typical of malware check-ins and C2 implants.")
                        .font(.caption2).foregroundStyle(.tertiary)
                }

                Divider()

                // Agent policies
                sectionHeader("AI AGENT POLICIES")
                ForEach(state.aiAgentSettings.policies) { policy in
                    HStack {
                        Text(policy.name).font(.caption)
                        Spacer()
                        Picker("Policy for \(policy.name)", selection: agentPolicyBinding(policy.agentId)) {
                            ForEach(AIAgentPolicy.Action.allCases) { Text($0.rawValue).tag($0) }
                        }
                        .labelsHidden().pickerStyle(.menu).frame(width: 100).font(.caption)
                    }
                }
                Text("Controls how each AI coding agent is handled. Agents are detected by host on any connection, and by User-Agent on plain HTTP only.")
                    .font(.caption2).foregroundStyle(.tertiary)
            }
            .padding(12)
        }
    }

    private func sectionHeader(_ title: String) -> some View {
        Text(title).font(.caption2.weight(.medium)).foregroundStyle(.secondary)
    }

    private func c2Binding<T>(_ kp: WritableKeyPath<C2Settings, T>) -> Binding<T> {
        Binding(get: { state.c2Settings[keyPath: kp] },
                set: { var s = state.c2Settings; s[keyPath: kp] = $0; state.updateC2(s) })
    }

    private func beaconBinding<T>(_ kp: WritableKeyPath<BeaconingSettings, T>) -> Binding<T> {
        Binding(get: { state.beaconingSettings[keyPath: kp] },
                set: { var s = state.beaconingSettings; s[keyPath: kp] = $0
                       state.updateBeaconing(s) })
    }

    private func agentPolicyBinding(_ agentId: String) -> Binding<AIAgentPolicy.Action> {
        Binding(
            get: {
                state.aiAgentSettings.policies.first { $0.agentId == agentId }?.action ?? .audit
            },
            set: { newAction in
                var s = state.aiAgentSettings
                if let i = s.policies.firstIndex(where: { $0.agentId == agentId }) {
                    s.policies[i].action = newAction
                    state.updateAIAgentSettings(s)
                }
            }
        )
    }
}

// MARK: Blacklists sub-section

struct BlacklistsSection: View {
    @EnvironmentObject var state: AppState
    @State private var showingAddCustom = false
    @State private var pendingRemove: BlacklistSource?

    var body: some View {
        VStack(spacing: 0) {
            if state.blacklistSources.isEmpty {
                VStack(spacing: 8) {
                    Spacer()
                    Image(systemName: "list.bullet.rectangle")
                        .font(.title2).foregroundStyle(.secondary)
                    Text("No blacklists configured").foregroundStyle(.secondary)
                    Button("Add Built-in Lists") { state.loadBuiltInBlacklists() }
                        .buttonStyle(.bordered).controlSize(.small)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 2) {
                        ForEach(state.blacklistSources) { source in
                            HStack(spacing: 0) {
                                BlacklistRow(source: source)
                                Toggle(source.name, isOn: Binding(
                                    get: { source.enabled },
                                    set: { _ in state.toggleBlacklistSource(source.id) }
                                ))
                                .toggleStyle(.switch).controlSize(.mini).labelsHidden()
                                .padding(.trailing, 12)
                            }
                                .contextMenu {
                                    Button(source.enabled ? "Disable" : "Enable") {
                                        state.toggleBlacklistSource(source.id)
                                    }
                                    Button("Refresh Now") {
                                        state.refreshBlacklist(source.id)
                                    }
                                    Divider()
                                    Button("Delete", role: .destructive) {
                                        pendingRemove = source
                                    }
                                }
                        }
                    }
                    .padding(.vertical, 4)
                }
            }
            Divider()
            HStack {
                Button("Built-in") { state.loadBuiltInBlacklists() }
                    .buttonStyle(.borderless)
                Button("Custom") { showingAddCustom = true }
                    .buttonStyle(.borderless)
                Spacer()
                Button {
                    state.refreshAllBlacklists()
                } label: {
                    if state.refreshingBlacklistsCount > 0 {
                        ProgressView().controlSize(.small)
                    } else {
                        Label("Refresh", systemImage: "arrow.clockwise")
                    }
                }
                .disabled(state.refreshingBlacklistsCount > 0)
                .buttonStyle(.borderless)
            }
            .padding(8)

            // Aggregate stats — pulled into its own View so the 1 Hz
            // `statsTick` observation invalidates ONLY this 30 px footer
            // strip, not the parent VStack (which contains a LazyVStack
            // + ForEach over up to ~20 source rows). With statsTick read
            // inline above, the whole tab body re-evaluated every second
            // and scrolling 1 M+ entry lists stuttered visibly.
            if !state.blacklistSources.isEmpty {
                Divider()
                BlacklistsAggregateFooter()
            }
        }
        .sheet(isPresented: $showingAddCustom) {
            // addBlacklistSource downloads an enabled list right away.
            AddCustomBlacklistSheet { state.addBlacklistSource($0) }
        }
        .confirmationDialog("Delete blacklist?",
                            isPresented: Binding(get: { pendingRemove != nil },
                                                 set: { if !$0 { pendingRemove = nil } }),
                            presenting: pendingRemove) { source in
            Button("Delete \(source.name)", role: .destructive) {
                state.removeBlacklistSource(source.id)
                pendingRemove = nil
            }
            Button("Cancel", role: .cancel) { pendingRemove = nil }
        } message: { _ in
            Text("Its entries stop blocking now. Built-in lists can be added again with Built-in.")
        }
    }
}

private struct BlacklistsAggregateFooter: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        let _ = state.statsTick  // 1 Hz tick — confined to this view
        HStack(spacing: 12) {
            VStack(alignment: .leading) {
                Text("Total").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: "\(BlacklistManager.shared.totalEntries)")
                    .font(.caption2.weight(.medium)).monospacedDigit()
            }
            VStack(alignment: .leading) {
                Text("Unique").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: "\(BlacklistManager.shared.uniqueEntries)")
                    .font(.caption2.weight(.medium)).monospacedDigit()
            }
            VStack(alignment: .leading) {
                Text("Sources").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: "\(state.blacklistSources.filter(\.enabled).count)")
                    .font(.caption2.weight(.medium)).monospacedDigit()
            }
            Spacer()
        }
        .padding(.horizontal, 12).padding(.bottom, 4)
    }
}

struct AddCustomBlacklistSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var url = ""
    @State private var category: BlacklistSource.BlacklistCategory = .custom
    @State private var format: BlacklistSource.ListFormat = .hosts
    let onAdd: (BlacklistSource) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Add Custom Blacklist").font(.headline)
            VStack(alignment: .leading, spacing: 6) {
                Text("Name").font(.caption).foregroundStyle(.secondary)
                TextField("My List", text: $name)
                    .textFieldStyle(.roundedBorder)
                Text("URL").font(.caption).foregroundStyle(.secondary)
                TextField("https://example.com/blocklist.txt", text: $url)
                    .textFieldStyle(.roundedBorder)
                Text("Category").font(.caption).foregroundStyle(.secondary)
                Picker("Category", selection: $category) {
                    ForEach(BlacklistSource.BlacklistCategory.allCases) { Text($0.rawValue).tag($0) }
                }
                .labelsHidden()
                Text("Format").font(.caption).foregroundStyle(.secondary)
                Picker("Format", selection: $format) {
                    ForEach(BlacklistSource.ListFormat.allCases) { Text($0.rawValue).tag($0) }
                }
                .labelsHidden()
            }
            Text("Lists auto-refresh every 6 hours when enabled.")
                .font(.caption2).foregroundStyle(.tertiary)
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Add & Refresh") {
                    onAdd(BlacklistSource(name: name.isEmpty ? "Custom" : name,
                                          url: url.trimmingCharacters(in: .whitespaces),
                                          category: category, format: format))
                    dismiss()
                }
                .keyboardShortcut(.defaultAction).disabled(!feedURLValid)
            }
            if !url.isEmpty && !feedURLValid {
                Text("Enter an https:// URL. Lists are not downloaded over plain HTTP.")
                    .font(.caption2).foregroundStyle(.orange)
            }
        }
        .padding(16).frame(width: 380)    }

    /// The downloader's own rule, so the sheet never accepts a URL that
    /// would then fail to download.
    private var feedURLValid: Bool {
        guard InputValidator.isValidHTTPURL(url),
              let u = URL(string: url.trimmingCharacters(in: .whitespaces)) else { return false }
        return BlacklistManager.isAllowedFeedURL(u)
    }
}

struct BlacklistRow: View {
    let source: BlacklistSource
    private static let dateFormatter: RelativeDateTimeFormatter = {
        let f = RelativeDateTimeFormatter()
        f.unitsStyle = .abbreviated
        return f
    }()

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "list.bullet.rectangle")
                .foregroundStyle(source.enabled ? categoryColor : .secondary)
            VStack(alignment: .leading, spacing: 1) {
                Text(source.name)
                    .font(.callout)
                HStack(spacing: 4) {
                    Text(source.category.rawValue)
                    if let err = source.lastError {
                        Label("Download failed", systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.orange)
                            .help(err)
                    } else if source.lastUpdated == nil {
                        Text(verbatim: "• not downloaded yet")
                    } else {
                        Text(verbatim: "• \(source.entryCount) entries")
                    }
                    if let date = source.lastUpdated {
                        Text(verbatim: "• \(Self.dateFormatter.localizedString(for: date, relativeTo: Date()))")
                    }
                }
                .font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
        }
        .padding(.horizontal, 12).padding(.vertical, 6)
    }

    private var categoryColor: Color {
        switch source.category {
        case .torExits: return .purple
        case .ads: return .orange
        case .malware: return .red
        case .phishing: return .pink
        case .cryptoMiner: return .yellow
        case .telemetry: return .indigo
        case .adult: return .gray
        case .custom: return .blue
        }
    }
}

// MARK: Exfiltration sub-section

struct ExfiltrationSection: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                Text("SECRET DETECTION")
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 12)

                Text("Scans the URL and headers of plain HTTP requests for leaked credentials, API keys and tokens; HTTPS requests are not visible to it. High and critical matches are held open with no answer (tarpit); other matches get a 403.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 12)

                ForEach(state.exfiltrationPacks) { pack in
                    ExfiltrationPackRow(pack: pack) {
                        state.toggleExfiltrationPack(pack.id)
                    }
                }

                if state.stats.exfiltrationBlocked > 0 {
                    HStack {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                        Text(verbatim: "\(state.stats.exfiltrationBlocked) exfiltration attempts blocked since Enable")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 12)
                }
            }
            .padding(.vertical, 8)
        }
    }
}

struct ExfiltrationPackRow: View {
    let pack: ExfiltrationPack
    let onToggle: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(pack.name)
                    .font(.callout)
                Text(verbatim: "\(pack.description) (\(pack.patterns.count) patterns)")
                    .font(.caption).foregroundStyle(.secondary).lineLimit(2)
            }
            Spacer()
            Toggle(pack.name, isOn: Binding(
                get: { pack.enabled },
                set: { _ in onToggle() }
            ))
            .toggleStyle(.switch)
            .controlSize(.mini)
            .labelsHidden()
        }
        .padding(.horizontal, 12).padding(.vertical, 4)
    }
}

// MARK: - AI tab

struct AIView: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                let mitmEnabled = state.mitmSettings.enabled

                // Agent detection (works without MITM — from CONNECT host)
                sectionHeader("AI AGENT DETECTION")
                HStack(spacing: 8) {
                    StatCard(title: "AI Requests", value: "\(state.stats.aiRequests)", color: .blue)
                    // Red is reserved for "something is wrong" — when nothing
                    // has been blocked yet, the value is informational and
                    // shouldn't trigger alarm-color recognition.
                    StatCard(title: "AI Blocked",
                             value: "\(state.stats.aiBlocked)",
                             color: state.stats.aiBlocked > 0 ? .red : .secondary)
                }
                Text("Detected from CONNECT tunnel hostnames. Works without MITM.")
                    .font(.caption2).foregroundStyle(.tertiary)

                Divider()

                // Cost tracking — only show if MITM is on
                if mitmEnabled {
                    AISpendSummary()
                    Divider()

                    let activeProviders = AIProvider.builtIn.filter { state.aiProviderStats[$0.id] != nil }
                    if !activeProviders.isEmpty {
                        sectionHeader("PROVIDERS")
                        LazyVStack(spacing: 4) {
                            ForEach(activeProviders) { provider in
                                AIProviderRow(
                                    provider: provider,
                                    stats: state.aiProviderStats[provider.id]
                                )
                            }
                        }
                        Divider()
                    }

                    sectionHeader("BUDGET CAPS")
                    budgetSection
                    Divider()

                    sectionHeader("MODEL CONTROLS")
                    modelSection
                    Divider()

                    HStack {
                        Button("Reset Stats") { confirmingAIReset = true }
                            .buttonStyle(.bordered).controlSize(.small)
                            .confirmationDialog("Reset AI usage figures?",
                                                isPresented: $confirmingAIReset,
                                                titleVisibility: .visible) {
                                Button("Reset", role: .destructive) { state.resetAIStats() }
                                Button("Cancel", role: .cancel) {}
                            } message: {
                                Text("Clears the per-provider tokens and costs and the request count. Today's and this month's spend keep counting for the budgets.")
                            }
                        Spacer()
                        Text(verbatim: "\(state.stats.aiRequests) AI connections")
                            .font(.caption).foregroundStyle(.secondary)
                            .help("Connections to AI providers since launch or the last Reset Stats")
                    }
                    Divider()
                } else {
                    VStack(spacing: 8) {
                        Image(systemName: "lock.shield")
                            .font(.title2).foregroundStyle(.tertiary)
                        Text("Token counting, cost tracking, and budget caps require MITM inspection.")
                            .font(.caption).foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                        Text("Enable TLS Interception in the Privacy tab to unlock full AI monitoring.")
                            .font(.caption2).foregroundStyle(.tertiary)
                            .multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 16)
                    Divider()
                }

                // Loop Breaker: host counting works without TLS interception
                sectionHeader("LOOP BREAKER")
                loopBreakerSection
            }
            .padding(12)
        }
    }


    private var budgetSection: some View {
        VStack(spacing: 8) {
            HStack {
                Text("Daily limit (0 = none)").font(.caption)
                Spacer()
                // Locale pinned to en_US so the field renders "$0.00"
                // regardless of the system locale. The rest of the UI is
                // English-only; without this, `.currency(code: "USD")`
                // produced "0,00 US$" on Italian/French/German systems —
                // a localized island inside an otherwise English panel.
                TextField("0 = no limit",
                          value: aiBinding(\.dailyBudgetUSD, nonNegative: true),
                          format: .currency(code: "USD").locale(Locale(identifier: "en_US")))
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 100)
                    .font(.caption)
            }
            HStack {
                Text("Monthly limit (0 = none)").font(.caption)
                Spacer()
                TextField("0 = no limit",
                          value: aiBinding(\.monthlyBudgetUSD, nonNegative: true),
                          format: .currency(code: "USD").locale(Locale(identifier: "en_US")))
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 100)
                    .font(.caption)
            }
            if state.stats.aiBlocked > 0 {
                HStack {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text(verbatim: "\(state.stats.aiBlocked) requests blocked by budget or model rules")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
    }

    @State private var newAllowModel = ""
    @State private var confirmingAIReset = false
    @State private var newBlockModel = ""

    private var modelSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Model rules read the model from plain HTTP request bodies only, so calls to HTTPS APIs are not checked. An entry matches every model name that contains it: gpt-4 also matches gpt-4o.")
                .font(.caption2).foregroundStyle(.tertiary)
                .fixedSize(horizontal: false, vertical: true)
            Text("Allowlist (empty = allow all)").font(.caption2).foregroundStyle(.secondary)
            HStack(spacing: 4) {
                TextField("e.g. gpt-4o-mini", text: $newAllowModel)
                    .textFieldStyle(.roundedBorder).font(.caption).frame(maxWidth: .infinity)
                Button("Add") {
                    guard !newAllowModel.isEmpty else { return }
                    var s = state.aiSettings
                    s.modelAllowlist.append(newAllowModel)
                    state.updateAISettings(s)
                    newAllowModel = ""
                }.controlSize(.small)
            }
            FlowTags(items: state.aiSettings.modelAllowlist, color: .green) { model in
                var s = state.aiSettings
                s.modelAllowlist.removeAll { $0 == model }
                state.updateAISettings(s)
            }

            Text("Blocklist (always block)").font(.caption2).foregroundStyle(.secondary)
            HStack(spacing: 4) {
                TextField("e.g. gpt-4-turbo", text: $newBlockModel)
                    .textFieldStyle(.roundedBorder).font(.caption).frame(maxWidth: .infinity)
                Button("Add") {
                    guard !newBlockModel.isEmpty else { return }
                    var s = state.aiSettings
                    s.modelBlocklist.append(newBlockModel)
                    state.updateAISettings(s)
                    newBlockModel = ""
                }.controlSize(.small)
            }
            FlowTags(items: state.aiSettings.modelBlocklist, color: .red) { model in
                var s = state.aiSettings
                s.modelBlocklist.removeAll { $0 == model }
                state.updateAISettings(s)
            }
        }
    }

    private var loopBreakerSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Enable Loop Breaker").font(.caption)
                Spacer()
                Toggle("Enable Loop Breaker", isOn: lbBinding(\.enabled))
                    .labelsHidden().toggleStyle(.switch).controlSize(.mini)
            }

            if state.loopBreakerSettings.enabled {
                Text("Detects stuck AI agents and runaway loops. Requests to one AI host are counted on any connection; identical bodies and MCP calls only on plain HTTP. Warnings go to the log; past a block threshold or the cost cap, requests get 429 until the cooldown ends.")
                    .font(.caption2).foregroundStyle(.tertiary)

                Group {
                    lbRow("Identical body WARN after", value: lbBinding(\.identicalThreshold), unit: "repeats")
                    lbRow("Identical body BLOCK after", value: lbBinding(\.identicalBlockThreshold), unit: "repeats")
                    lbRow("Identical window", value: lbBinding(\.identicalWindowSeconds), unit: "seconds")
                }
                Group {
                    lbRow("Rapid-fire WARN after", value: lbBinding(\.rapidFireThreshold), unit: "req")
                    lbRow("Rapid-fire BLOCK after", value: lbBinding(\.rapidFireBlockThreshold), unit: "req")
                    lbRow("Rapid-fire window", value: lbBinding(\.rapidFireWindowSeconds), unit: "seconds")
                }
                Group {
                    lbRow("MCP loop WARN after", value: lbBinding(\.mcpRepeatThreshold), unit: "repeats")
                    lbRow("MCP loop BLOCK after", value: lbBinding(\.mcpBlockThreshold), unit: "repeats")
                }
                HStack {
                    Text("Cost hard cap").font(.caption)
                    Spacer()
                    TextField("$/min", value: lbBinding(\.maxCostPerMinuteUSD), format: .number)
                        .textFieldStyle(.roundedBorder).frame(width: 60).font(.caption)
                    Text("$/min").font(.caption2).foregroundStyle(.secondary)
                }
                lbRow("Cooldown after block", value: lbBinding(\.cooldownSeconds), unit: "seconds")
            }
        }
    }

    private func lbRow(_ label: String, value: Binding<Int>, unit: String) -> some View {
        HStack {
            Text(label).font(.caption)
            Spacer()
            TextField(label, value: value, format: .number)
                .textFieldStyle(.roundedBorder).frame(width: 50).font(.caption)
            Text(unit).font(.caption2).foregroundStyle(.secondary).frame(width: 50, alignment: .leading)
        }
    }

    private func lbBinding<T>(_ keyPath: WritableKeyPath<LoopBreakerSettings, T>) -> Binding<T> {
        Binding(
            get: { state.loopBreakerSettings[keyPath: keyPath] },
            set: { newVal in
                var s = state.loopBreakerSettings
                s[keyPath: keyPath] = newVal
                state.updateLoopBreaker(s)
            }
        )
    }

    private func aiBinding<T>(_ keyPath: WritableKeyPath<AISettings, T>) -> Binding<T> {
        Binding(
            get: { state.aiSettings[keyPath: keyPath] },
            set: { newVal in
                var s = state.aiSettings
                s[keyPath: keyPath] = newVal
                state.updateAISettings(s)
            }
        )
    }

    /// Overload that clamps numeric budget values to non-negative. Without
    /// this, a user pasting "-50" as a budget would persist a negative
    /// number that the "> 0" gate in AITracker silently treats as "no
    /// limit" — visually the field shows -$50, semantically the cap is
    /// off. Clamping on write makes the two agree.
    private func aiBinding(_ keyPath: WritableKeyPath<AISettings, Double>,
                           nonNegative: Bool) -> Binding<Double> {
        Binding(
            get: { state.aiSettings[keyPath: keyPath] },
            set: { newVal in
                var s = state.aiSettings
                s[keyPath: keyPath] = nonNegative ? max(0, newVal) : newVal
                state.updateAISettings(s)
            }
        )
    }

    private func sectionHeader(_ title: String) -> some View {
        Text(title).font(.caption2.weight(.medium)).foregroundStyle(.secondary)
    }

    /// Translate spend/cap into a foreground color: primary when the cap
    /// is unset (`cap == 0`) or we're well under, orange at ≥75 %, red
    /// at ≥100 %. Centralized so the three timeframe values stay
    /// visually consistent.
    fileprivate static func budgetColor(spent: Double, cap: Double) -> Color {
        guard cap > 0 else { return .primary }
        let ratio = spent / cap
        if ratio >= 1.0 { return .red }
        if ratio >= 0.75 { return .orange }
        return .primary
    }
}

/// Spend summary, in its own View so the 1 Hz `statsTick` dependency
/// doesn't invalidate the rest of the AI tab body (which contains a
/// LazyVStack ForEach over per-provider rows).
private struct AISpendSummary: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        let _ = state.statsTick
        let (daily, monthly) = AITracker.shared.getTotalSpend()
        let dailyCap = state.aiSettings.dailyBudgetUSD
        let monthlyCap = state.aiSettings.monthlyBudgetUSD
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Today").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: "$\(String(format: "%.2f", daily))")
                    .font(.title3.weight(.medium))
                    .foregroundStyle(AIView.budgetColor(spent: daily, cap: dailyCap))
            }
            VStack(alignment: .leading, spacing: 2) {
                Text("This Month").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: "$\(String(format: "%.2f", monthly))")
                    .font(.title3.weight(.medium))
                    .foregroundStyle(AIView.budgetColor(spent: monthly, cap: monthlyCap))
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 2) {
                Text("Session").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: "$\(String(format: "%.4f", state.stats.aiTotalCostUSD))")
                    .font(.title3.weight(.medium))
                    .foregroundStyle(.primary)
            }
        }
    }
}

struct FlowTags: View {
    let items: [String]
    let color: Color
    let onDelete: (String) -> Void
    var body: some View {
        if items.isEmpty {
            EmptyView()
        } else {
            HStack(spacing: 4) {
                ForEach(items, id: \.self) { item in
                    HStack(spacing: 2) {
                        Text(item).font(.caption2)
                        Button { onDelete(item) } label: {
                            Image(systemName: "xmark").font(.caption2.weight(.medium))
                                .frame(width: 14, height: 14)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .help("Remove \(item)")
                        .accessibilityLabel("Remove \(item)")
                    }
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .background(color.opacity(0.15), in: RoundedRectangle(cornerRadius: 4))
                    .foregroundStyle(color)
                }
            }
        }
    }
}

struct AIProviderRow: View {
    let provider: AIProvider
    let stats: AIProviderStats?

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: provider.icon)
                .frame(width: 20)
                .foregroundStyle(stats != nil ? .blue : .secondary)
            VStack(alignment: .leading, spacing: 1) {
                Text(provider.name)
                    .font(.caption)
                if let s = stats {
                    HStack(spacing: 8) {
                        Text(verbatim: "\(s.requests) req")
                        Text(verbatim: "\(formatTokens(s.promptTokens + s.completionTokens)) tok")
                        Text(verbatim: "$\(String(format: "%.3f", s.estimatedCostUSD))")
                    }
                    .font(.caption2).foregroundStyle(.secondary)
                } else {
                    Text("No activity").font(.caption2).foregroundStyle(.tertiary)
                }
            }
            Spacer()
            if let s = stats, s.requests > 0 {
                Text(verbatim: "$\(String(format: "%.2f", s.estimatedCostUSD))")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.blue)
            }
        }
        .padding(.horizontal, 8).padding(.vertical, 4)
    }

    private func formatTokens(_ count: Int) -> String {
        if count >= 1_000_000 { return "\(count / 1_000_000)M" }
        if count >= 1_000 { return "\(count / 1_000)K" }
        return "\(count)"
    }
}

// MARK: - Cache tab

struct CacheView: View {
    @EnvironmentObject var state: AppState
    @State private var showPurgeConfirm = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                privacySection("HTTP Response Cache") {
                    HStack {
                        Text("Enable L1 RAM Cache").font(.caption)
                        Spacer()
                        Toggle("Enable L1 RAM Cache", isOn: cacheBinding(\.enabled))
                            .labelsHidden().toggleStyle(.switch).controlSize(.mini)
                    }
                    Text("Caches GET responses to plain HTTP requests. HTTPS traffic is never cached.")
                        .font(.caption2).foregroundStyle(.tertiary)
                }

                if state.cacheSettings.enabled {
                    privacySection("Limits") {
                        HStack {
                            Text("Max size").font(.caption)
                            Spacer()
                            Picker("Max size", selection: cacheBinding(\.maxSizeMB)) {
                                Text("32 MB").tag(32)
                                Text("64 MB").tag(64)
                                Text("128 MB").tag(128)
                                Text("256 MB").tag(256)
                            }
                            .labelsHidden().pickerStyle(.menu)
                            .frame(width: 100)
                        }
                        HStack {
                            Text("Max entries").font(.caption)
                            Spacer()
                            Picker("Max entries", selection: cacheBinding(\.maxEntries)) {
                                Text("5,000").tag(5_000)
                                Text("10,000").tag(10_000)
                                Text("50,000").tag(50_000)
                            }
                            .labelsHidden().pickerStyle(.menu)
                            .frame(width: 100)
                        }
                        HStack {
                            Text("Default TTL").font(.caption)
                            Spacer()
                            Picker("Default TTL", selection: cacheBinding(\.defaultTTL)) {
                                Text("60s").tag(60)
                                Text("5m").tag(300)
                                Text("30m").tag(1800)
                                Text("1h").tag(3600)
                            }
                            .labelsHidden().pickerStyle(.menu)
                            .frame(width: 100)
                        }
                    }

                    privacySection("Behavior") {
                        HStack {
                            Text("Honor Cache-Control: no-store").font(.caption)
                            Spacer()
                            Toggle("Honor Cache-Control: no-store", isOn: cacheBinding(\.honorNoStore))
                                .labelsHidden().toggleStyle(.switch).controlSize(.mini)
                                .help("When enabled, responses with no-store are never cached. Disable for aggressive caching.")
                        }
                        HStack {
                            Text("Strip tracking params from cache key (utm_*, fbclid)").font(.caption)
                            Spacer()
                            Toggle("Strip tracking params from cache key (utm_*, fbclid)", isOn: cacheBinding(\.stripTrackingParams))
                                .labelsHidden().toggleStyle(.switch).controlSize(.mini)
                                .help("Removes utm_source, fbclid, gclid etc. from cache keys for better hit rate")
                        }
                    }

                    privacySection("Statistics") { CacheL1StatsRow() }
                }

                Divider()

                // L2 Disk Cache
                privacySection("L2 DISK CACHE") {
                    HStack {
                        Text("Enable L2 disk cache").font(.caption)
                        Spacer()
                        Toggle("Enable L2 disk cache", isOn: diskBinding(\.enabled))
                            .labelsHidden().toggleStyle(.switch).controlSize(.mini)
                            .help("Persists cached responses to disk. Survives app restart.")
                            .disabled(!state.cacheSettings.enabled)
                    }
                    if !state.cacheSettings.enabled {
                        Text("The disk cache works behind the RAM cache: turn on L1 to use it.")
                            .font(.caption2).foregroundStyle(.tertiary)
                    }

                    if state.diskCacheSettings.enabled {
                        HStack {
                            Text("Max size").font(.caption)
                            Spacer()
                            Picker("Disk cache max size", selection: diskBinding(\.maxSizeMB)) {
                                Text("128 MB").tag(128)
                                Text("256 MB").tag(256)
                                Text("512 MB").tag(512)
                                Text("1 GB").tag(1024)
                            }.labelsHidden().pickerStyle(.menu).frame(width: 100)
                        }

                        CacheL2StatsRow()
                    }
                }

                Button("Purge cache", role: .destructive) { showPurgeConfirm = true }
                    .buttonStyle(.bordered).controlSize(.small)
                    .confirmationDialog("Purge all cached responses?", isPresented: $showPurgeConfirm,
                                        titleVisibility: .visible) {
                        Button("Purge L1 + L2", role: .destructive) {
                            state.purgeCache()
                            DiskCache.shared.purgeAll()
                            ToastState.shared.show("L1 + L2 cache purged", icon: "trash")
                        }
                        Button("Cancel", role: .cancel) {}
                    } message: {
                        Text("Deletes every cached response in RAM and on disk and resets the cache statistics.")
                    }
            }
            .padding(12)
        }
    }

    private func cacheBinding<T>(_ keyPath: WritableKeyPath<CacheSettings, T>) -> Binding<T> {
        Binding(
            get: { state.cacheSettings[keyPath: keyPath] },
            set: { var s = state.cacheSettings; s[keyPath: keyPath] = $0; state.updateCache(s) }
        )
    }

    private func diskBinding<T>(_ keyPath: WritableKeyPath<DiskCacheSettings, T>) -> Binding<T> {
        Binding(
            get: { state.diskCacheSettings[keyPath: keyPath] },
            set: { var s = state.diskCacheSettings; s[keyPath: keyPath] = $0; state.updateDiskCache(s) }
        )
    }

    private func privacySection<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title.uppercased())
                .font(.caption2.weight(.medium))
                .foregroundStyle(.secondary)
            content()
        }
    }
}

/// L1 RAM-cache statistics row, isolated so the 1 Hz tick doesn't
/// invalidate the rest of the Cache tab body each second.
private struct CacheL1StatsRow: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        let _ = state.statsTick
        let s = CacheManager.shared.stats
        // `—` for zero so an empty cache reads as "nothing yet" instead
        // of a row of four "0"s that look like flat-line errors.
        let dash = "—"
        HStack(spacing: 16) {
            VStack(alignment: .leading) {
                Text("Hits").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: s.hits == 0 ? dash : "\(s.hits)")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(s.hits == 0 ? Color.secondary : Color.teal)
            }
            VStack(alignment: .leading) {
                Text("Misses").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: s.misses == 0 ? dash : "\(s.misses)")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(s.misses == 0 ? .secondary : .primary)
            }
            VStack(alignment: .leading) {
                Text("Size").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: s.currentSizeMB == 0
                     ? dash
                     : String(format: "%.1f MB", s.currentSizeMB))
                    .font(.caption.weight(.medium))
                    .foregroundStyle(s.currentSizeMB == 0 ? .secondary : .primary)
            }
            VStack(alignment: .leading) {
                Text("Entries").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: s.currentEntries == 0 ? dash : "\(s.currentEntries)")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(s.currentEntries == 0 ? .secondary : .primary)
            }
        }
    }
}

/// DNS-over-HTTPS statistics row, isolated for the same reason —
/// 1 Hz tick should re-render only the four stat cells, not the
/// whole Privacy tab body.
private struct DNSStatsRow: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        let _ = state.statsTick
        let s = DNSResolver.shared.stats
        HStack(spacing: 12) {
            VStack(alignment: .leading) {
                Text("Queries").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: "\(s.queries)").font(.caption.weight(.medium))
            }
            VStack(alignment: .leading) {
                Text("Hits").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: "\(s.cacheHits)").font(.caption.weight(.medium))
            }
            VStack(alignment: .leading) {
                Text("Misses").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: "\(s.cacheMisses)").font(.caption.weight(.medium))
            }
            VStack(alignment: .leading) {
                Text("Errors").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: "\(s.errors)")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(s.errors > 0 ? .red : .secondary)
            }
        }
    }
}

/// L2 disk-cache statistics row, same isolation rationale as L1.
private struct CacheL2StatsRow: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        let _ = state.statsTick
        let s = DiskCache.shared.stats
        HStack(spacing: 16) {
            VStack(alignment: .leading) {
                Text("L2 Hits").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: "\(s.hits)").font(.caption.weight(.medium)).foregroundStyle(.teal)
            }
            VStack(alignment: .leading) {
                Text("L2 Writes").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: "\(s.writes)").font(.caption.weight(.medium))
            }
            VStack(alignment: .leading) {
                Text("Size").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: String(format: "%.1f MB", Double(s.sizeBytes) / 1_048_576)).font(.caption.weight(.medium))
            }
            VStack(alignment: .leading) {
                Text("Evictions").font(.caption2).foregroundStyle(.secondary)
                Text(verbatim: "\(s.evictions)").font(.caption.weight(.medium))
            }
        }
    }
}

// MARK: - Privacy tab

struct PrivacyView: View {
    @EnvironmentObject var state: AppState
    @State private var showWizard = false
    @State private var confirmingRemoveCA = false
    // Heavy "set up once" sections start expanded; users can collapse
    // them after the initial setup so the daily-toggled signals/headers
    // sections are reachable without scrolling. Session-only state —
    // persistence here would be more code than it's worth.
    @State private var tlsExpanded = true
    @State private var dnsExpanded = true

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                // The header options below rewrite plain HTTP requests only:
                // HTTPS goes through an opaque tunnel, and the TLS
                // interception sidecar does not rewrite request headers.
                Label("These options change plain HTTP requests only. HTTPS requests are sent unchanged, with or without TLS interception.",
                      systemImage: "info.circle")
                    .font(.caption2).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                // Section: Signals
                privacySection("Signals") {
                    privacyToggle("Send Do Not Track (DNT: 1)",
                                  isOn: binding(\.forceDNT))
                        .help("Adds DNT: 1 to plain HTTP requests, signaling opt-out from tracking")
                    privacyToggle("Send Global Privacy Control (Sec-GPC: 1)",
                                  isOn: binding(\.forceGPC))
                }

                // Section: Headers
                privacySection("Headers") {
                    privacyToggle("Replace User-Agent",
                                  isOn: binding(\.stripUserAgent))
                        .help("Replaces your browser fingerprint with a generic User-Agent string")
                    if state.privacy.stripUserAgent {
                        TextField("Custom UA", text: binding(\.customUserAgent))
                            .textFieldStyle(.roundedBorder)
                            .font(.caption)
                    }

                    privacyToggle("Strip/reduce Referer",
                                  isOn: binding(\.stripReferer))
                    if state.privacy.stripReferer {
                        Picker("Policy", selection: binding(\.refererPolicy)) {
                            ForEach(PrivacySettings.RefererPolicy.allCases) {
                                Text($0.rawValue).tag($0)
                            }
                        }
                        .pickerStyle(.segmented)
                    }

                    privacyToggle("Strip ETag / If-None-Match (anti-supercookie)",
                                  isOn: binding(\.stripETag))
                }

                // Section: Cookies
                privacySection("Cookies") {
                    privacyToggle("Strip tracking cookies (_ga, _fbp, etc.)",
                                  isOn: binding(\.stripTrackingCookies))
                }

                // Section: Response
                privacySection("Response Cleaning") {
                    privacyToggle("Strip Server / X-Powered-By from responses",
                                  isOn: binding(\.stripServerHeaders))
                        .disabled(true)
                    Text("Not available yet: Proxymate does not change responses, with or without TLS interception.")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }

                if state.stats.privacyActions > 0 {
                    HStack {
                        Image(systemName: "checkmark.shield")
                            .foregroundStyle(.purple)
                        Text(verbatim: "\(state.stats.privacyActions) requests changed for privacy since Enable")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                // MITM section — heavy, set up once, collapsible.
                DisclosureGroup(isExpanded: $tlsExpanded) {
                    tlsContent
                } label: {
                    Text("TLS INTERCEPTION (MITM)")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
                }

                // DNS section — collapsible, defaults to expanded.
                DisclosureGroup(isExpanded: $dnsExpanded) {
                    dnsContent
                } label: {
                    Text("DNS-OVER-HTTPS")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
                }

                // Setup wizard
                Divider()
                Button("Run Setup Wizard Again") {
                    UserDefaults.standard.set(false, forKey: "proxymate.onboarded")
                    showWizard = true
                }
                .buttonStyle(.bordered).controlSize(.small)
                .font(.caption)
            }
            .padding(12)
        }
        .sheet(isPresented: $showWizard) {
            // Same rule as the first-launch wizard: don't flip onboarded
            // on dismissal. The wizard persists the flag itself when the
            // user finishes. (Fixed asymmetrically in bcf7095 — this
            // duplicate site was missed in that pass.)
            OnboardingView(isPresented: $showWizard)
                .environmentObject(state)
        }
        .confirmationDialog("Remove Proxymate Root CA?",
                            isPresented: $confirmingRemoveCA,
                            titleVisibility: .visible) {
            Button("Remove", role: .destructive) { state.removeMITMCA() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("If macOS trusts the CA, it asks you to confirm removing that trust first. TLS interception stops until you generate a new CA, and cached leaf certificates are deleted.")
        }
    }

    // The two large privacy sub-views are factored out so the body stays
    // scannable and so each can live inside a DisclosureGroup. The vertical
    // spacing matches the privacySection helper used elsewhere.
    @ViewBuilder
    private var tlsContent: some View {
        VStack(alignment: .leading, spacing: 6) {
            if state.mitmSettings.caInstalled {
                HStack {
                    Image(systemName: state.caTrusted ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(state.caTrusted ? .green : .orange)
                    Text(state.caTrusted ? "Root CA trusted" : "Root CA not trusted").font(.caption)
                        .help(state.caTrusted
                              ? "macOS trusts the Root CA for your user."
                              : "Browsers reject decrypted HTTPS until macOS trusts the Root CA. Trust shows a macOS dialog.")
                    Spacer()
                    if state.caTrustBusy {
                        ProgressView().controlSize(.mini)
                    } else if !state.caTrusted {
                        Button("Trust") { state.trustMITMCA() }
                            .buttonStyle(.bordered).controlSize(.mini)
                    }
                    Button("Export") { state.exportMITMCA() }
                        .buttonStyle(.bordered).controlSize(.mini)
                        .help("Save the CA to ~/Downloads for Firefox import")
                    Button("Remove") { confirmingRemoveCA = true }
                        .buttonStyle(.bordered).controlSize(.mini)
                        .foregroundStyle(.red)
                        .disabled(state.caTrustBusy)
                }
                HStack {
                    Text("Enable TLS Interception").font(.caption)
                    Spacer()
                    Toggle("Enable TLS Interception", isOn: mitmBinding(\.enabled))
                        .labelsHidden().toggleStyle(.switch).controlSize(.mini)
                }

                if state.mitmSettings.enabled {
                    Text("HTTPS decryption is on, for observation only: AI token counts and costs, and response lines in the log. Rules, blacklists and exfiltration scanning do not apply to decrypted traffic yet. Some Apple, Google, Mozilla, WhatsApp and banking hosts are excluded by default.")
                        .font(.caption2).foregroundStyle(.secondary)

                    // Exclude host input
                    MITMExcludeSection()
                }
            } else {
                Text("Generate a root CA to decrypt HTTPS for observation: AI token counts and costs. Rules, blacklists and exfiltration scanning do not apply to decrypted traffic yet.")
                    .font(.caption2).foregroundStyle(.secondary)
                Button {
                    state.generateMITMCA()
                } label: {
                    if state.generatingMITMCA {
                        HStack(spacing: 6) {
                            ProgressView().controlSize(.small)
                            Text("Generating…")
                        }
                    } else {
                        Text("Generate Root CA")
                    }
                }
                .buttonStyle(.bordered).controlSize(.small)
                .disabled(state.generatingMITMCA)
            }
        }
    }

    @ViewBuilder
    private var dnsContent: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Enable DoH resolver").font(.caption)
                Spacer()
                Toggle("Enable DoH resolver", isOn: dnsBinding(\.enabled))
                    .labelsHidden().toggleStyle(.switch).controlSize(.mini)
            }
            if state.dnsSettings.enabled {
                Picker("Provider", selection: dnsBinding(\.provider)) {
                    ForEach(DNSSettings.DoHProvider.allCases) {
                        Text($0.rawValue).tag($0)
                    }
                }.font(.caption)
                if state.dnsSettings.provider == .custom {
                    TextField("DoH URL", text: dnsBinding(\.customURL))
                        .textFieldStyle(.roundedBorder).font(.caption)
                }
                DNSStatsRow()
            }
            Text("When enabled, Proxymate resolves hosts over DNS-over-HTTPS to check their IP addresses against IP blacklists. It does not change how your apps resolve DNS, and a host is checked from its second request on, once its address is cached.")
                .font(.caption2).foregroundStyle(.tertiary)
        }
    }

    // MARK: - Helpers

    private func binding<T>(_ keyPath: WritableKeyPath<PrivacySettings, T>) -> Binding<T> {
        Binding(
            get: { state.privacy[keyPath: keyPath] },
            set: { newVal in
                var p = state.privacy
                p[keyPath: keyPath] = newVal
                state.updatePrivacy(p)
            }
        )
    }

    private func dnsBinding<T>(_ keyPath: WritableKeyPath<DNSSettings, T>) -> Binding<T> {
        Binding(
            get: { state.dnsSettings[keyPath: keyPath] },
            set: { newVal in
                var s = state.dnsSettings
                s[keyPath: keyPath] = newVal
                state.updateDNS(s)
            }
        )
    }

    private func mitmBinding<T>(_ keyPath: WritableKeyPath<MITMSettings, T>) -> Binding<T> {
        Binding(
            get: { state.mitmSettings[keyPath: keyPath] },
            set: { newVal in
                var s = state.mitmSettings
                s[keyPath: keyPath] = newVal
                state.updateMITM(s)
            }
        )
    }

    private func privacySection<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title.uppercased())
                .font(.caption2.weight(.medium))
                .foregroundStyle(.secondary)
            content()
        }
    }

    /// Single layout for every settings-style toggle in the popover:
    /// label hugs the leading edge, switch sits in a consistent column
    /// on the right. Without the explicit Spacer, `Toggle("Label", …)`
    /// renders label-then-switch adjacently — labels of varying length
    /// then form a ragged column of switches that's noisy to scan.
    private func privacyToggle(_ label: String, isOn: Binding<Bool>) -> some View {
        HStack(spacing: 8) {
            Text(label).font(.caption)
            Spacer(minLength: 8)
            Toggle(label, isOn: isOn)
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.mini)
        }
    }
}

// MARK: - MITM Exclude Section

struct MITMExcludeSection: View {
    @EnvironmentObject var state: AppState
    @State private var newExclude = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Divider().padding(.vertical, 4)
            Text("BYPASS (skip MITM)").font(.caption2.weight(.medium)).foregroundStyle(.secondary)

            // Add new exclude
            HStack(spacing: 4) {
                TextField("domain.com or *.domain.com", text: $newExclude)
                    .textFieldStyle(.roundedBorder)
                    .font(.caption)
                Button("Add") {
                    let host = newExclude.trimmingCharacters(in: .whitespaces).lowercased()
                    guard !host.isEmpty else { return }
                    var s = state.mitmSettings
                    if !s.excludeHosts.contains(host) {
                        s.excludeHosts.append(host)
                        state.updateMITM(s)
                    }
                    newExclude = ""
                }
                .buttonStyle(.bordered).controlSize(.mini)
                .disabled(newExclude.trimmingCharacters(in: .whitespaces).isEmpty)
            }

            // User excludes (removable)
            let defaultExcludes = MITMSettings().excludeHosts
            let userExcludes = state.mitmSettings.excludeHosts.filter { !defaultExcludes.contains($0) }
            if !userExcludes.isEmpty {
                Text("User excludes:").font(.caption2).foregroundStyle(.secondary)
                ForEach(userExcludes, id: \.self) { host in
                    HStack(spacing: 4) {
                        Button {
                            var s = state.mitmSettings
                            s.excludeHosts.removeAll { $0 == host }
                            state.updateMITM(s)
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(.red)
                                .font(.caption2)
                        }
                        .buttonStyle(.plain)
                        .help("Remove \(host) from the exclusions")
                        .accessibilityLabel("Remove \(host)")
                        Text(host).font(.system(.caption, design: .monospaced))
                    }
                }
            }

            // Default excludes (info only)
            DisclosureGroup {
                Text(defaultExcludes.joined(separator: ", "))
                    .font(.system(.caption2, design: .monospaced))
                    .foregroundStyle(.tertiary)
            } label: {
                Text("Default excludes (\(defaultExcludes.count))").font(.caption2).foregroundStyle(.secondary)
            }
        }
    }
}

extension LogEntry.Level {
    var displayName: String {
        switch self {
        case .info:  return "Info"
        case .warn:  return "Warning"
        case .error: return "Error"
        }
    }
    var symbol: String {
        switch self {
        case .info:  return "info.circle"
        case .warn:  return "exclamationmark.triangle"
        case .error: return "xmark.octagon"
        }
    }
}
