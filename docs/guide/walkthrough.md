# Walkthrough

This walkthrough covers the complete first day with Proxymate: installation, the onboarding wizard, and a tab-by-tab reference of every control in the menu bar panel. Every claim made here corresponds to behavior in the current release. If something doesn't match, it's a bug.

## 1. Requirements

| | |
| --- | --- |
| macOS | 26 (Tahoe) or newer. The binary declares `minos 26.1` in `LC_BUILD_VERSION`; older versions refuse to launch. |
| Architecture | Apple Silicon only (`arm64`). The DMG is single-architecture. |
| Privileges | A standard user account, with the ability to enter an admin password for `networksetup` proxy configuration. Trusting the root CA shows a macOS dialog for your own password or Touch ID. |
| Disk | ~150 MB installed. The bundled `mitmproxy.app` nested bundle accounts for 88 MB of that (Python 3.14 runtime + OpenSSL). |

Verify your environment before installing:

```bash
sw_vers -productVersion     # expect 26.x or higher
uname -m                    # expect arm64
```

## 2. Installing

Two paths. Either works; Homebrew is easier to upgrade.

### Homebrew tap

```bash
brew tap fabriziosalmi/proxymate
brew install --cask proxymate
```

The tap lives at [github.com/fabriziosalmi/homebrew-proxymate](https://github.com/fabriziosalmi/homebrew-proxymate) and pulls the DMG from GitHub Releases. Upgrades: `brew upgrade --cask proxymate`. Uninstall with `brew uninstall --cask --zap proxymate`. The `--zap` removes `~/Library/Application Support/Proxymate` and the caches along with the app.

### Direct DMG

```bash
VERSION=0.9.60   # the release tag without the leading "v"
BASE="https://github.com/fabriziosalmi/proxymate/releases/download/v${VERSION}"
curl -LO "${BASE}/Proxymate-${VERSION}.dmg"
curl -LO "${BASE}/Proxymate.dmg.sha256"
test "$(shasum -a 256 "Proxymate-${VERSION}.dmg" | cut -d' ' -f1)" = "$(cut -d' ' -f1 Proxymate.dmg.sha256)" \
  && echo "checksum OK" || echo "checksum MISMATCH"
```

Verify the SHA before mounting. Each release publishes the expected hash as the `Proxymate.dmg.sha256` asset, so there is no hash to copy by hand. The DMG carries a stapled notarization ticket but is not code-signed itself, so check the app once the DMG is mounted:

```bash
hdiutil attach -nobrowse -readonly "Proxymate-${VERSION}.dmg"
spctl -a -vv /Volumes/Proxymate/proxymate.app
# /Volumes/Proxymate/proxymate.app: accepted
# source=Notarized Developer ID
```

Drag `proxymate.app` to `/Applications` and eject. The app is notarized, so there is no "unidentified developer" warning and no right-click-then-Open workaround.

## 3. The menu bar icon

Proxymate runs as a menu-bar app with no Dock icon. The only persistent UI surface is a shield glyph next to the system clock.

**Clicking it** opens the main panel (an `NSPanel`, not a popover, so focus and keyboard input work normally). The panel contains:

- Header with status text and the enable/disable toggle
- Seven tabs: Proxies, Logs, Stats, Rules, AI, Cache, Privacy
- Footer with a Quit button

**Status line** states:

- `Off`: the listener is not running; the system proxy is unchanged from whatever macOS had before
- `On`: the local HTTP listener is bound and the system proxy points at it

Confirm from a terminal while the app is On:

```bash
scutil --proxy | grep -E 'HTTPProxy|HTTPPort|HTTPEnable'
#   HTTPEnable : 1
#   HTTPPort : 52486
#   HTTPProxy : 127.0.0.1

lsof -nP -p "$(pgrep proxymate)" | grep LISTEN
# proxymate ... TCP *:52486 (LISTEN)
```

**Quit** (footer button, ⌘Q, or menu-bar right-click) disables the proxy, clears PAC settings, stops the MITM and Squid sidecars, flushes the persistent log buffer, and removes the lock file under `/tmp/proxymate-$USER.lock` before the process exits. The cleanup is bounded at 8 seconds, enough for `networksetup` over `osascript` on a cold wake.

**Force-quit** (⌥⌘⎋, or SIGKILL) skips the cleanup path. The consequence: your system proxy remains configured to point at `127.0.0.1:<dead port>`, and you'll lose internet access until you either re-launch Proxymate and toggle off, or manually clear the setting from **System Settings → Network → Details → Proxies**.

## 4. The onboarding wizard

On the first launch after install, a wizard sheet opens over the main panel. It has six steps tracked by a progress bar at the top and navigation buttons at the bottom.

The wizard persists completion status under the UserDefaults key `proxymate.onboarded`. The flag flips to `true` only from `applyAndDismiss()`, when you reach the final step and click **Finish** (or **Finish & Enable**). Any other dismissal path (ESC, click outside the sheet, window close, the **Skip for now** button on step 1) leaves the flag at `false`, and the wizard reappears on the next launch. This is intentional: an accidental dismissal should never trap a user with an unconfigured app.

### Step 1: Profile

Five profile presets. Selecting one determines which blacklist feeds, privacy defaults, and allowlist entries are applied at the end.

| Profile | Blacklists applied | Privacy | Extras |
| --- | --- | --- | --- |
| **Privacy** (default) | Ads, Telemetry, CryptoMiner, Malware, Phishing | inherits slider | DoH on |
| **Developer** | Malware, CryptoMiner | inherits slider | Cache on |
| **Enterprise** | Malware, Phishing, Ads, CryptoMiner, TorExits | inherits slider | Allowlist seeded with `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` |
| **Family Safety** | Malware, Phishing, Ads, CryptoMiner, Telemetry, Adult | inherits slider | none |
| **Minimal** | _none_ | none: no DNT, GPC or stripping | no example rules |

An inline note appears under **Minimal** (`"No blacklists, no privacy actions, no cache. You configure everything yourself."`) so the "Ready to Go" summary later doesn't feel like a lie.

### Step 2: Upstream proxy

Single toggle: **I have an upstream proxy**.

- **Off**: Proxymate will use its bundled Local Squid sidecar (127.0.0.1:3128) as the upstream. Traffic flow: `client → Proxymate listener → bundled Squid → internet`.
- **On**: fill in `host` and `port` (defaults to `8080`). The Next button is disabled until both validate. Rules:
  - Host: 1–253 characters, must match `[A-Za-z0-9.-:]`. Shell metacharacters rejected to prevent injection into the privileged `networksetup` call downstream.
  - Port: integer in `1...65535`.

Validation failure surfaces inline in orange: `"Host cannot be empty"`, `"Host contains invalid characters"`, or `"Port must be 1–65535"`.

There is no "no upstream / direct forwarding" mode in the current architecture. Either the bundled Squid is used, or a configured remote proxy is used. Any selected upstream is reachable from Proxymate's listener. If it isn't, every request returns 502.

### Step 3: Privacy level

A three-position slider (`Minimal` / `Moderate` / `Maximum`) controls the `PrivacySettings` struct:

| Slider position | Fields set to `true` |
| --- | --- |
| Minimal | `forceDNT`, `forceGPC` |
| Moderate | above + `stripTrackingCookies` |
| Maximum | above + `stripUserAgent`, `stripReferer` (policy: `originOnly`), `stripETag` |

A separate toggle below the slider enables DNS-over-HTTPS through Cloudflare (`one.one.one.one`, RFC 8484 JSON API). Proxymate uses it only to check hosts' IP addresses against IP blacklists; connections are made as before.

You can verify header injection by probing an echo service while the proxy is on:

```bash
curl -s -x http://127.0.0.1:$(scutil --proxy | awk '/HTTPPort/{print $3}') \
    http://httpbin.org/headers | grep -iE 'Dnt|Sec-Gpc|User-Agent'
#   "Dnt": "1",
#   "Sec-Gpc": "1",
#   "User-Agent": "Mozilla/5.0 ... "
```

### Step 4: AI observability

Single toggle. When on:

- Outbound requests to the 11 built-in providers (OpenAI, Anthropic, Google, Mistral, Cohere, Together, Groq, DeepSeek, Perplexity, xAI, Ollama) are tagged as AI traffic.
- Token usage is parsed from response bodies (including SSE streams and gzipped responses, where the `Content-Encoding: gzip` branch was fixed in 0.9.49).
- Cost is estimated using a built-in pricing table covering 17 models.
- User-Agent and request headers are scanned for agent fingerprints (Claude Code, Cursor, Windsurf, Aider, Copilot, Codex CLI).
- The loop breaker watches for rapid-fire identical requests (stuck agents).

The toggle has no side effect on non-AI traffic. Budget caps and model allowlists are configured later in the AI tab; the onboarding step only chooses whether the pipeline runs at all.

### Step 5: TLS interception

Generates a local root CA and asks macOS to trust it for your user. Required for MITM; optional otherwise.

Clicking **Install Certificate** runs this state machine:

1. **Generating**: openssl runs on a detached task; UI shows a spinner labeled `Generating…`. Duration: ~3 seconds.
2. **Waiting for trust**: `security add-trusted-cert -r trustRoot` runs as your user and adds the CA to your login keychain. macOS shows its own dialog (password or Touch ID). If you cancel it, the wizard shows the error from `security`.
3. **Installed & trusted**: the app polls `SecTrustEvaluate` every 500 ms for up to 15 seconds. As soon as the OS reports the CA as trusted, the UI flips to green: `Certificate installed & trusted`.
4. **Error**: if you cancel the macOS dialog or the poll times out, the UI shows an orange error instead of a false green checkmark. The CA file exists on disk but isn't trusted; you can retry from this step or later from **Privacy → MITM**.

The CA private key lives at `~/Library/Application Support/Proxymate/ca/ca.key` as an AES-256 encrypted PEM (`-----BEGIN ENCRYPTED PRIVATE KEY-----`). The 32-byte symmetric passphrase is stored in your login Keychain under service `fabriziosalmi.proxymate.tls`, account `ca-key-passphrase-v1`, accessibility `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (not iCloud-syncable).

### Step 6: Summary & finish

A summary card lists your choices, followed by a final toggle **Enable the proxy now** (defaults on). The button label tracks the toggle:

- Toggle on → button reads **Finish & Enable**; clicking it persists settings, marks you onboarded, and immediately calls `AppState.enable()`.
- Toggle off → button reads **Finish**; clicking it persists settings and closes the wizard without enabling.

The admin prompt for `networksetup` appears at this step only if **Enable the proxy now** is on. Cancelling it logs `System proxy apply failed` and leaves the app disabled; settings are still saved and you can retry from the header toggle whenever.

## 5. Enabling the proxy

The enable flow is a deterministic seven-stage chain. Knowing the order helps when something doesn't look right: each stage logs its own entry so the Logs tab gives you a trace of where the sequence stopped.

1. **Validate selection.** The selected `ProxyConfig` must exist and have a port in `1...65535`. Otherwise the log shows `warn: No proxy selected` or `error: Invalid upstream port` and nothing else runs.
2. **Check current system state.** `SCDynamicStoreCopyProxies` reads the live config. If it already matches the target host:port, the privileged call is skipped. This is why wake-from-sleep and network interface changes (Wi-Fi ↔ Ethernet, VPN up/down) no longer trigger admin prompts. The app recognizes when nothing needs doing.
3. **Ensure local sidecar.** If the selected upstream is `127.0.0.1:3128` (the bundled Local Squid), `SquidSidecar.start()` is called before forwarding. If another process already holds port 3128, the foreign process is reused; no port collision, no error.
4. **Bind local listener.** `NWListener` on `127.0.0.1` with an OS-assigned ephemeral port (typically 5 digits, e.g. 52486). The port is published to `localPort` on success.
5. **Apply system proxy.** `networksetup -setwebproxy` + `-setsecurewebproxy` for every active network service, plus `-setproxybypassdomains` for the default bypass list (`localhost`, `::1`, `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `*.local`, `*.ts.net`, `*.netbird.cloud`). With PAC off, Enable skips this step when host, port and bypass list already match. Executed via `osascript do shell script with administrator privileges`. The admin prompt appears here, unless macOS reuses an authorization you gave in the last few minutes.
6. **Verify apply took effect.** `SCDynamicStore` is read back; if `host` or `port` don't match expectations, `ProxyManagerError.verificationFailed(expected: ..., actual: ...)` is thrown. This guard exists because the macOS 26 `AuthorizationExecuteWithPrivileges` API could return success while doing nothing. This was the first major bug that triggered the v0.9.48 audit.
7. **Start optional listeners.** PAC server, SOCKS5 listener, and Prometheus metrics endpoint each try to bind if enabled. Bind failures are logged explicitly, never silent:
   - `[PACServer] bind on :9280 failed: Address already in use`
   - `[MetricsServer] bind on :9199 failed: ...`
   - `SOCKS5 bind on :1080 failed: ...`

When the chain completes, the header toggle turns blue, the status line reads `On`, and the Logs tab begins filling as applications open their first TLS connections through the proxy.

## 6. Tab: Proxies

**Where:** Menu bar → Proxies tab. Three sub-sections selectable by a segmented control: **Quick**, **Pools**, **PAC**.

### Quick (single upstream)

A flat list of saved upstream proxies. The selected one (marked with a blue dot) is the current forwarding target for new connections.

**What it shows:** each row is `name · host · port · applyToHTTPS`. The two default entries present after install are `Local Squid` (`127.0.0.1:3128`, HTTPS on) and `Local mitmproxy` (`127.0.0.1:8080`, HTTPS on).

**Controls:**

- **Tap** a row to select it as the active upstream. If the proxy is currently enabled, `LocalProxy.updateUpstream()` is called immediately. No disable/re-enable cycle needed.
- **Right-click → Use this proxy / Create Pool from this / Delete.** The Delete action opens a confirmation dialog naming the proxy and showing its `host:port`. A right-click misfire cannot destroy data silently.
- **+ Add** (bottom-left): opens a sheet with Name, Host, Port. A quick proxy carries both HTTP and HTTPS traffic. The Add button disables until host and port validate; host follows the same rules as Step 2 of the wizard.
- **Quit** (bottom-right): duplicate of the footer Quit.

**Expected behavior:** switching the selection while enabled triggers `Switched upstream to <name>` in the Logs tab. If the new upstream is a bundled sidecar (Local Squid), `SquidSidecar.start()` is called alongside the updateUpstream so there's no 502 while the switch settles. This gap was a P1 lifecycle bug closed in 0.9.49.

**Gotchas:**

- Deleting the currently-selected proxy sets `selectedProxyID` to `nil`; the next enable will fail with `No proxy selected` until you pick another.
- You cannot add a duplicate `host:port` pair: the add sheet accepts the click but the second entry is a separate row pointing at the same target. No merging.

### Pools

Multi-member upstreams with a load-balancing strategy and health checks. Used by users running several upstream proxies (redundant corporate gateways, multi-region exits, etc.).

**What it shows:** each row is `pool name · member count · strategy · default flag`. Strategies available: Round Robin, Weighted, Failover, Lowest Latency, Least Connections, Random.

**Controls:**

- **Right-click → Set as Default / Delete.** While any pool exists, it carries the traffic instead of the quick proxy: the default pool, or the first pool if none is marked default. The header reads `Active • Pool <name>` and that pool is marked **IN USE**. Other pools are reached through routing overrides. Deleting a pool deletes its overrides.
- **+ Add**: sheet with Name, First Member Host, First Member Port, Strategy picker. The app has no control to add more members in this release, so a pool created here has one member and no failover.
- **Route**: appears when at least one pool exists. Opens the add-override sheet to map a host pattern (`*.github.com`) to a specific pool.

**Expected behavior:** the pool members table below each row shows per-member status (`healthy / unhealthy / degraded`) and active connection counts. Health checks run every 30 seconds per pool; failures count against a circuit breaker (3 consecutive fails → member removed from rotation; first success → reinstated).

**Gotchas:**

- Creating a pool with zero members is allowed but the router treats it as empty and falls back to the Quick-selected proxy. A log warning helps here but the behavior is easy to mistake for "routing is broken."
- Deleting a pool that has overrides pointing at it leaves the overrides orphaned; the confirmation dialog names the member count so you get a hint about impact.

### PAC

The Proxy Auto-Configuration server. Generates a dynamic `proxy.pac` reflecting the current upstream + bypass list + direct domains. Applied to the system via `networksetup -setautoproxyurl`.

**What it shows:** toggle, port input (default 9280), and the current PAC URL (`http://127.0.0.1:9280/proxy.pac`) that your browsers / applications would fetch.

**Controls:**

- **Enabled toggle**: starts `PACServer`, applies the system autoproxy URL, and configures browsers that respect system PAC to fetch it.
- **Port**: numeric input. Changes rebind the listener and re-apply system config.

**Gotchas:**

- Port bind failures now log to Console.app (`[PACServer] bind on :9280 failed: ...`); before 0.9.49 the toggle stayed on with no server listening.
- The app does not debounce port input, so typing `1809` then `5` issues one rebind per keystroke. Pre-plan the value before tweaking the field.

## 7. Tab: Logs

**Where:** Menu bar → Logs tab.

**What it shows:** a live feed of structured log entries. Each entry has a level (`debug`/`info`/`warn`/`error`), a message, an optional host field, and a timestamp. New entries appear at the top.

**Controls:**

- **Search field**: debounced at 300 ms, case-insensitive substring match against message + host.
- **Level filter**: monospace toggles `All / I / W / E`. Click one to filter to that level only; click the active one to clear the filter.
- **Right-click on a row**: quick actions per host: `Block <host>`, `Allow <host>` (adds an Allowlist entry, shown in Rules → Allow), `Search: <host>`, `Copy`, `Copy as JSON`.
- **Clear** (bottom-right): confirmation dialog shows the count. Clearing drops only in-memory entries; the persistent JSONL files on disk are untouched. Clear also resets the per-event dedupe set, so after clearing you'll see the same class of event log again (before 0.9.49 it stayed suppressed).

**Expected behavior:** in-memory buffer is capped at 500 entries (oldest dropped). Persistent log is at `~/Library/Application Support/Proxymate/logs/proxymate.log`, rotated at 2 MB, 5-file retention. Format is JSON Lines:

```json
{"timestamp":"2026-04-14T10:22:13Z","level":"warn","message":"BLOCKED doubleclick.net (Block Domain: doubleclick.net)","host":"doubleclick.net","id":"..."}
```

**Gotchas:**

- Noise suppression: repeat events within a session are logged once by default (BLOCKED, BLACKLIST, AGENT detection, AI detection). The first occurrence passes; subsequent occurrences of the same `(event, host, rule)` key are muted until the dedupe set is cleared (on disable or on Clear Logs).
- Allowed requests are intentionally not logged individually: they would dominate everything else. The Stats tab carries the count.

## 8. Tab: Stats

**Where:** Menu bar → Stats tab.

**What it shows:** every number covers one period, from the last Enable to now. The counters, the chart and the host list start again at every Enable; while Proxymate is off the tab says so and shows nothing else.

- **Summary**: `Since 04:30 · 12 minutes`, then the total of requests and how many were blocked. A request is an HTTP request or an HTTPS connection: without TLS interception an HTTPS connection counts once, however many requests it carries.
- **Last 10 minutes**: bars of allowed (blue) and blocked (red) requests per 10 seconds.
- **Blocked by reason**: only the reasons with at least one block. Rules and agent policies, blacklists, secrets leaving (exfiltration). The total can be larger than these rows, because C2, beaconing and AI limits can also block.
- **Alerts**: C2 indicators and beaconing detections, shown when there are any. They block only if their action is set to Block.
- **Top hosts**: the five hosts with the most allowed requests in this period, and how many hosts were seen.
- **Details**: cache hit rate, privacy changes on plain HTTP requests, and connections passed to TLS interception.

**Controls:** none. The tab is read-only.

## 9. Tab: Rules

**Where:** Menu bar → Rules tab. Three sub-sections: **WAF**, **Blacklists**, **Exfiltration**.

### WAF

Hand-authored rules grouped by category. Supported kinds: `Block Domain`, `Block IP`, `Block Content` (literal substring), `Block Regex`, `Allow Domain`, `Mock Domain` (stealth 200 OK instead of 403).

**Controls:**

- **Row tap**: toggles enabled.
- **Right-click → Delete**: confirmation shows rule kind and pattern.
- **+ Add**: sheet with Name, Kind picker, Pattern, Category. For `Block Regex`, the pattern is compiled with `NSRegularExpression` at input time; invalid regexes disable the Add button and show an orange hint (`"This regex doesn't compile. Check the pattern syntax."`). This prevents the crash-at-first-match that pre-0.9.49 builds had.
- **Import**: parses hosts files, Adblock Plus filters, plain domain lists, or plain IP lists (auto-detected or chosen). Duplicate patterns are skipped.

### Blacklists

Feed-backed denylists. Two sections: built-in (Steven Black, URLhaus, EasyList, etc.) and custom URL sources the user adds.

**Controls:**

- **Refresh**: kicks off a concurrent refresh of all enabled sources. The spinner runs as long as `state.refreshingBlacklistsCount > 0`; before 0.9.49 it was a hardcoded 2-second fake.
- **+ Add Custom**: sheet requires a valid `http(s)` URL (validated via `URL(string:)` + scheme + host check). Empty or non-URL input disables the Add button.

**Aggregate row** at the bottom of the list: `Total · Unique · Sources`. All three numbers depend on the 1 Hz `statsTick` to refresh: `BlacklistManager` is not an `ObservableObject`.

### Exfiltration

Pre-built pattern packs that scan outbound request headers and URLs for AWS access keys, GitHub PATs, Stripe secrets, Slack tokens, GCP keys, generic secrets, IBAN/credit-card/SSN shapes, and common PII patterns. Checkboxes to enable/disable each pack.

A match on a critical or high severity pattern gets a tarpit response: the connection is held open and fed one space every 30 seconds, so the client does not see a block. A match on a lower severity pattern gets a 403.

## 10. Tab: AI

**Where:** Menu bar → AI tab.

**What it shows:** three sections: Providers, Spend Summary, Budget + Model controls, and Loop Breaker.

**Providers grid:** the 11 built-in providers. Each card shows request count and cumulative tokens (`input + output`). Cards only appear for providers that have observed at least one request; non-detected providers are hidden.

**Spend Summary:** `Today` and `This Month` cumulative cost in USD, computed via `AITracker.getTotalSpend()`. Depends on `statsTick` for live updates.

**Budget controls:**

- **Daily limit** / **Monthly limit**: currency inputs, 0 means none. Values are clamped to `max(0, value)` on write. When the spend reaches a limit, requests to AI providers get a 403 with `AI Budget: Daily budget exceeded ($X)` or the monthly equivalent. The spend counts usage read from plain HTTP responses and through TLS interception, is saved with its day and month so a relaunch keeps it, and **Reset Stats** (which asks first) does not clear it.
- **Model allowlist / blocklist**: two lists of model names, added one at a time. An entry matches every model name that contains it (`gpt-4` also matches `gpt-4o`). The model is read from plain HTTP request bodies only, so calls to HTTPS APIs are not checked.

**Loop Breaker settings:**

- **Rapid-fire threshold**: N identical requests within M seconds triggers a warn log; beyond a higher threshold triggers a block with a 15-second cooldown.
- **Cooldown seconds**: how long a blocked loop stays blocked.
- **Cost runaway cap**: $/minute. The cost of each AI response counts for 60 seconds; once the sum reaches the cap, the next request to that host gets a 429 until the cooldown ends, regardless of the daily and monthly budgets.

**Gotchas:**

- The budget cap operates on the cost estimate, not actual invoice figures. Pricing is approximate; treat it as a warning signal, not a billing truth.
- Blocked requests still count against the rate-limit counters of the remote provider. A blocked request at Proxymate is a rejected request from your app's perspective, not a suppressed one at Anthropic.

## 11. Tab: Cache

**Where:** Menu bar → Cache tab. Two sub-sections: **HTTP Response Cache** (L1 RAM) and **Disk Cache** (L2 SQLite).

### L1 RAM cache

**Toggle:** enable/disable L1 caching entirely.

**Controls:**

- **Max size (MB)**: LRU eviction when exceeded.
- **TTL (seconds)**: upper bound on cache entry lifetime, in addition to the `Cache-Control` / `Expires` headers of the response itself.
- **Strip tracking params**: removes `utm_*`, `fbclid`, `gclid`, etc. from the cache key. Two URLs differing only in `utm_source` hit the same cache entry.

**Statistics row:** `Hits · Misses · Size`. All three depend on `statsTick` because `CacheManager` is not an `ObservableObject`.

### L2 Disk cache

**Toggle:** enable/disable L2 caching. The disk cache works behind the RAM cache, so the toggle is disabled while L1 is off. A request served from disk counts as an L1 miss and an L2 hit.

**Controls:**

- **Max size (MB)**: SQLite metadata + a sharded filesystem of body files under `~/Library/Caches/Proxymate/http/bodies/` (default location, configurable).
- **Purge cache** (below both sections, always visible): confirmation dialog before deleting. Clears L1 and L2, both the SQLite rows and the body files, and resets the cache statistics.

**Expected behavior:** Full HTTP semantics: `Cache-Control: no-store` skips caching; `Vary` spawns per-header-set entries; conditional revalidation uses `ETag` / `Last-Modified`. Only GET responses are stored; POST/PUT/DELETE never cache.

**Gotchas:**

- The L2 cache is per-user, not system-wide. `sudo` tools and your user share no cache.
- Purge acts on both L1 and L2 if you click it from the L2 section; the L1 section has its own separate (non-confirmed) clear.

## 12. Tab: Privacy

**Where:** Menu bar → Privacy tab. Everything not covered by the other tabs: privacy headers, MITM settings, DoH, webhooks, metrics.

### Privacy headers

Four toggles + a picker:

- **Force DNT**: `DNT: 1`
- **Force GPC**: `Sec-GPC: 1`
- **Strip User-Agent**: replaces with `customUserAgent` (configurable text field)
- **Strip Referer**: picker for policy: `strip` (remove entirely) or `originOnly` (reduce to scheme + host).
- **Strip tracking cookies**: removes cookies named in `PrivacySettings.trackingCookiePrefixes`. Entries starting with an underscore are prefixes (`_ga` also removes `_ga_ABC123`): `_ga`, `_gid`, `_gat`, `_gcl`, `__utm`, `_fbp`, `_fbc`, `_pin_unauth`, `_tt_`, `_uet`. `fr` is matched as a whole name, so `frontend_session` is kept.
- **Strip ETag**: removes the conditional request headers `If-None-Match` and `If-Match`.

These settings are global, not per host. They apply to plain HTTP requests only: HTTPS tunnels are not rewritten, with or without MITM.

Changes apply immediately to new connections (no reload required). Privacy actions are counted in `stats.privacyActions`.

### TLS interception (MITM)

**Toggle**: on only if the CA is installed and trusted. When the toggle is on, HTTPS CONNECTs chain through the bundled `mitmproxy` sidecar on `127.0.0.1:18080`, which decrypts the stream and re-encrypts toward upstream. mitmproxy reports request and response events to Proxymate, which uses them for logging and AI usage accounting. Block rules, content rules and exfiltration scanning do not run on the decrypted traffic; for HTTPS they see only the `CONNECT` request.

**Exclude hosts field**: text input below the toggle for per-host MITM opt-out. Wildcard patterns supported (`*.banking.com`). The default exclude list covers Apple services, iCloud, banking, Signal, WhatsApp, Telegram, and Mozilla services.

**Controls:**

- **Generate Root CA** / **Remove**: both run off the main thread. Generating does not trust the CA; use **Trust** afterwards. Remove is behind a confirmation dialog; if macOS trusts the CA, Remove first asks macOS to drop that trust (macOS dialog) and deletes nothing if the trust stays.
- **Trust**: only visible if the CA file exists but macOS does not trust it yet; the row then reads **Root CA not trusted**. Runs `security add-trusted-cert` as your user, and a failure shows as an error toast.

### DNS-over-HTTPS

Toggle + provider picker (`Cloudflare`, `Quad9`, `Google`, `Custom`). Queries go to the provider's RFC 8484 JSON API. When on, Proxymate resolves each host over DoH to check its IP addresses against IP blacklists. It does not change how connections are made or how your apps resolve DNS. The check uses cached answers only, so a host is checked from its second request on.

### Webhooks

List of URLs to POST event payloads to. Three event types, each with its own toggle: `block`, `exfiltration` and `budget_exceeded`. The payload is `application/json`; the fields depend on the event. A block event looks like:

```json
{
  "event": "block",
  "host": "tracker.example.com",
  "rule": "Block Domain: tracker.example.com",
  "timestamp": "2026-04-14T10:22:13Z"
}
```

An `exfiltration` event carries `host`, `pattern`, `severity`, `preview` and `timestamp`; a `budget_exceeded` event carries `provider`, `reason` and `timestamp`.

Debounced at 5 seconds by default (configurable) per event key (rule name, pattern name or provider) to prevent flooding. Delivery failures are logged to Console.app as `[Webhook] POST <url> failed: ...`. Before 0.9.49 they were silent.

### Metrics

Toggle + port (default 9199). Exposes Prometheus text-format metrics at `http://127.0.0.1:<port>/metrics` (abridged example, the full list is in the [configuration reference](/reference/configuration#prometheus-metrics)):

```
# HELP proxymate_requests_allowed_total Total allowed requests
# TYPE proxymate_requests_allowed_total counter
proxymate_requests_allowed_total 1284
proxymate_requests_blocked_total 47
proxymate_cache_l1_hits_total 310
proxymate_cache_l2_hits_total 42
proxymate_dns_queries_total 96
```

### SOCKS5 listener

There is no switch for it in the app in this release. It is off unless the `proxymate.socks5.v1` preference is set by hand (for example `{"enabled":true,"port":1080}`), and it starts at the next Enable. When on, a SOCKS5 server listens on loopback. It supports the CONNECT command with no authentication. For each connection it applies the allowlist, the enabled block rules matched against the destination host only, and the enabled blacklist sources. It then connects directly to the destination, not through the upstream proxy. Privacy rewriting, content scanning, exfiltration, C2, beaconing, AI checks and shadow mode do not apply to SOCKS5 traffic. Useful for CLIs that prefer SOCKS (e.g. `ssh -D`).

Port bind failures log through the app's event bus: `SOCKS5 bind on :1080 failed: ...`.

## 13. When things go wrong

Common failure signatures and where to look.

**Every request returns 502.** The selected upstream is unreachable. Check the Logs tab for `Upstream failed: Failed to connect`. If the upstream is `Local Squid` (127.0.0.1:3128), verify the sidecar started: `lsof -nP -iTCP:3128 -sTCP:LISTEN`. If nothing listens, force a fresh toggle off/on. The ensure-sidecar bootstrap runs on every enable.

**Browser says "Cannot verify developer".** You launched the DMG without mounting it, or the DMG is not the notarized release. Re-download from the official release page and re-verify the SHA.

**CA step ends with "The CA was not trusted"**. You cancelled the macOS dialog, or macOS refused the change; the message includes the error from `security`. Retry from the Privacy tab.

**HTTPS sites break for one specific app.** It is probably cert-pinned. Add the host to the MITM exclude list in the Privacy tab.

**System proxy won't turn off after quit.** Force-quit skipped the cleanup path. Open System Settings → Network → Details → Proxies, toggle off `Web Proxy` and `Secure Web Proxy`. Or relaunch Proxymate and toggle the header off. The idempotent apply will clear correctly.

**Stats counters don't move but traffic is flowing.** You're on a build older than 0.9.49. The singleton-read publisher wasn't wired up. Upgrade.

**"No proxy selected" warning on enable.** The previously-selected proxy was deleted. Open Proxies → Quick and tap a row to select.

**Admin password asked repeatedly.** This happens if the system proxy state drifted (external config tool, sleep/wake race) and the idempotent short-circuit can't match the target. Typically one prompt per intentional toggle is expected; more than that is worth reporting.
