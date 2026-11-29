# Features overview

A one-page tour of every capability. Grouped by layer; each section links to deeper docs when relevant.

## Traffic layer

- **HTTP/HTTPS forward proxy** on a random loopback port, bound to 127.0.0.1 only
- **SOCKS5 listener** (RFC 1928, CONNECT only) on a separate port for apps that prefer SOCKS. Off by default, with no switch in the app; it applies fewer checks than the HTTP proxy (see the [walkthrough](/guide/walkthrough#socks5-listener))
- **CONNECT tunnels** for TLS, with optional MITM interception per-host
- **Chunked Transfer-Encoding**, keep-alive, pipelining
- **IPv6** end-to-end (address literals, CIDR in allowlist, NWConnection IPv6)

## Filtering layer

- **Block Domain** rules: a domain and all its subdomains
- **Block IP** rules: exact match of an IP literal against the request host (no CIDR, no DNS resolution)
- **Block Content** rules using Aho-Corasick multi-pattern search (URL, headers, and the start of the body for plain HTTP)
- **Block Regex** rules over the same text
- **Mock action**: stealth 200 OK so trackers don't retry
- **Shadow mode**: one global switch. Matches by Block Domain, Block IP, Block Content, Block Regex and Mock rules, by blacklist feeds and by the resolved-IP blacklist check are logged as warnings and the request is forwarded
- **Allowlist** with domain, IP and CIDR entries. An allowed host skips mock rules, block rules, blacklists and the DNS-to-IP check. Exfiltration scanning, C2 detection, beaconing detection, the loop breaker and AI policy still apply. See [WAF rules](/reference/rules.md)

## Blacklist feeds

18 built-in feeds across 7 categories (an 8th category, Custom, holds the URL sources you add), refreshable in background:

| Source | Category |
|---|---|
| TOR Exit Nodes | TOR Exits |
| URLhaus Malware | Malware & C2 |
| ThreatFox C2/IOC | Malware & C2 |
| DShield Suspicious | Malware & C2 |
| HaGeZi Threat Intel | Malware & C2 |
| Phishing Army Extended | Phishing |
| OpenPhish Community | Phishing |
| StopForumSpam Toxic | Phishing |
| Steven Black Unified | Ads & Tracking |
| AdGuard DNS Filter | Ads & Tracking |
| EasyList | Ads & Tracking |
| EasyPrivacy | Ads & Tracking |
| HaGeZi Multi PRO | Ads & Tracking |
| NoCoin Filter | Crypto Miners |
| Apple Telemetry | Telemetry |
| Microsoft Telemetry | Telemetry |
| TikTok Telemetry | Telemetry |
| Steven Black Adult | Adult Content |

## Privacy layer

These options are global settings, not per-host policy. They rewrite plain HTTP requests only. HTTPS tunnels are not rewritten, with or without MITM. Every option is a checkbox.

- Strip `User-Agent` (rewrite to a configurable stock value)
- Strip `Referer` (fully, origin-only, or keep)
- Inject `DNT: 1` and `Sec-GPC: 1`
- Filter tracking cookies by name: the underscore entries are prefixes (`_ga`, `_gid`, `_gat`, `_gcl`, `__utm`, `_fbp`, `_fbc`, `_pin_unauth`, `_tt_`, `_uet`), and `fr` is matched as a whole name
- Strip ETag: removes the conditional request headers `If-None-Match` and `If-Match`

## TLS interception (MITM)

- Per-installation root CA, generated on first enable
- AES-256 encrypted at rest; passphrase in Keychain
- Leaf certs forged on demand per hostname, with SAN
- Bundled `mitmproxy` sidecar (88 MB, Python 3.14, OpenSSL 3.5) handles the TLS dance
- Default exclude list for hosts that pin certificates or break under interception (`*.apple.com`, banking wildcards, `*.signal.org`, etc.), editable in Preferences
- A built-in list of 63 domains that are never intercepted (see [Everything else](#everything-else))
- Curated streaming-media exclude list (RAI, Mediaset, La7, Netflix, Spotify, Twitch, YouTube media CDN, Disney+, DAZN, Brightcove, Akamai media subdomains)
- Runtime auto-exclude on streaming-media `Content-Type` (`audio/*`, `video/*`, HLS `m3u8`, DASH `mpd`): catches webradio, podcasts, independent broadcasters, any stream the hand-curated list misses. 0.9.58 hardens the signal with magic-byte corroboration (HTML/JSON tagged as audio is refused) and a 2-response / 60 s threshold so a one-off notification MP3 doesn't disable MITM for the whole host
- With MITM enabled, mitmproxy decrypts the traffic and reports request and response events to Proxymate. They are used for logging and AI usage accounting. Block rules, content rules and exfiltration scanning see only the CONNECT request for HTTPS
- **Browser compatibility hardening** (0.9.54 – 0.9.58): `Alt-Svc` stripped to keep browsers on HTTP/2 inside the tunnel, HTTP/2 disabled on the downstream leg to prevent connection coalescing across hosts, one-click **Export Root CA** for Firefox import
- **Export** button in Preferences → TLS Interception writes `~/Downloads/proxymate-ca.pem` and reveals it in Finder, ready to drag-drop into Firefox's Certificate Authorities

See [security model](/guide/security.md) for the full CA lifecycle and [MITM & browser trust](/guide/mitm-browser-trust.md) for the Firefox / HSTS / HTTP/3 / coalescing writeup.

## AI / agent controls

- Detects Claude Code, Cursor, Codex, Continue.dev, Aider, MCP clients
- Tracks OpenAI, Anthropic, Google, Mistral, Groq, Together, Deepseek, …
- Per-token + per-request cost estimation (configurable per-provider pricing)
- Agent loop breaker: identical-request rapid-fire threshold
- Budget caps with block action when exceeded
- Model allowlist/blocklist per provider

## Observability

- **Persistent logger** (JSONL + OSLog), rotates at 2 MB, keeps 5 files
- **Prometheus metrics** server on a configurable local port
- **Webhook events**: `block` (rule, blacklist and beaconing hits), `exfiltration` (exfiltration and C2 hits) and `budget_exceeded` (AI budget or model blocks)
- **macOS notifications** for high-severity events
- **Stats tab** with real-time counters, per-host memory, latency histograms

## Threat detection

- **Beaconing detector**: periodic callback patterns (interval + jitter)
- **C2 framework fingerprints**: Cobalt Strike, Sliver, Mythic, Havoc, Empire
- **Exfiltration scanner**: 7 pattern packs, 22 patterns (AWS, GitHub, Stripe, Slack and GCP keys, generic secrets, card numbers, PII)

## Caching

- **L1 RAM cache** with TTL
- **L2 SQLite disk cache**, configurable size
- Respects `Cache-Control`, `Vary`, `ETag`, `Last-Modified`

## Routing

Multi-upstream pools with 6 load-balancing strategies:

- Round Robin
- Weighted (weighted random choice)
- Failover (first healthy member in order)
- Lowest Latency (health-probe driven)
- Least Connections
- Random

Per-pool health checks with configurable failure and recovery thresholds: a member is marked down after consecutive failures and returns after consecutive successes.

The app creates pools with one member and has no control to add more in this release, so strategies and failover only matter for pools with several members. While any pool exists, it carries the traffic instead of the quick proxy.

## Everything else

- PAC server (dynamic `proxy.pac` with smart bypass for LAN + VPN endpoints)
- DNS-over-HTTPS (RFC 8484 JSON API, configurable resolver)
- MITM exclusion list: 63 hand-picked domains (the code calls it the HSTS preload list) that are never intercepted. It is not an enforcement of browser HSTS preload
- iCloud sync of rule sets and allowlist (NSUbiquitousKeyValueStore)
- Process resolver: maps active port → app name in logs
- Request fingerprinting (SHA256 of header order): detect suspicious clients
- Rule importer: hosts files, Adblock Plus, plain domains, plain IPs
