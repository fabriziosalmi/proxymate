# First run

Proxymate shows an onboarding wizard on first launch. It has six steps. Closing it early (**Skip for now**, ESC, clicking outside the sheet) applies nothing, and the wizard appears again on the next launch. Only **Finish** or **Finish & Enable** on the last step saves your choices.

## 1. Choose a profile

Five profiles. Each one selects which built-in blacklist feeds are added, plus a few extras. The privacy level and DNS-over-HTTPS come from the later steps; the AI step only describes what is detected, since AI detection is always on.

- **Privacy** (default): Ads, Telemetry, CryptoMiner, Malware and Phishing feeds
- **Developer**: Malware and CryptoMiner feeds, and the HTTP cache is turned on
- **Enterprise**: Malware, Phishing, Ads, CryptoMiner and TorExits feeds, and allowlist entries for `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`
- **Family Safety**: Malware, Phishing, Ads, CryptoMiner, Telemetry and Adult feeds
- **Minimal**: no feeds, no privacy rewriting and no example rules; you configure everything yourself

Finishing the wizard also loads the example rules.

## 2. Upstream proxy

Turn on **I have an upstream proxy** to enter its host and port. Without it, Proxymate keeps its default proxy list, where the entries are `Local Squid` (`127.0.0.1:3128`) and `Local mitmproxy` (`127.0.0.1:8080`). See the [walkthrough](/guide/walkthrough.md) for the details.

## 3. Privacy level

A slider with three positions (Minimal, Moderate, Maximum) and a **DNS-over-HTTPS** toggle (Cloudflare when on).

- Minimal: `DNT: 1` and `Sec-GPC: 1`
- Moderate: the above, plus tracking cookie filtering
- Maximum: the above, plus User-Agent replacement, Referer reduced to the origin, and ETag stripping

These options rewrite plain HTTP requests only. HTTPS tunnels are not rewritten.

## 4. AI observability

One toggle for AI usage tracking: provider detection, token counting and cost estimation, coding agent detection, MCP traffic monitoring and the loop breaker.

## 5. TLS interception

Optional. Generates a local root CA (`Proxymate Root CA`) and asks macOS to trust it for your user. macOS shows its own dialog (password or Touch ID) and adds the CA to your login keychain. The CA is needed only for MITM.

See the [security model](/guide/security.md#ca-lifecycle) for what this does and does not mean.

## 6. Summary

A summary of your choices and the toggle **Enable the proxy now**. With it on, the button reads **Finish & Enable**: Proxymate configures the system proxy (admin prompt) and starts the listener. With it off, the button reads **Finish** and the proxy stays off until you turn it on from the menu bar.

Once enabled, HTTP and HTTPS requests from apps that follow the macOS system proxy settings pass through Proxymate first. The SOCKS5 listener is separate and optional: point an app at it explicitly.

## Watch the logs

The **Logs** tab lists events with a color for each level:

- **Blue**: information, such as AI provider or agent detection
- **Orange**: warnings, such as blocked requests, blacklist hits and beaconing
- **Red**: errors, such as exfiltration and C2 matches

When [shadow mode](/reference/rules.md#shadow-mode) is on, a request that a block rule or blacklist would have stopped is logged as an orange `SHADOW` warning and forwarded. Allowed requests are not logged one by one; they are counted in the Stats tab.
