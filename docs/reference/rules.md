# WAF rules

Proxymate's rule engine evaluates every request against an ordered pipeline. You define rules in the UI (**Rules** tab); this page documents what each rule type does and how they interact.

## Rule types

### Block Domain

Matches the request host exactly, or any subdomain of it. The value is a plain domain name. A leading `*.` is not interpreted, so do not write one.

```
Type:  Block Domain
Value: doubleclick.net
```

This blocks `doubleclick.net` and every subdomain such as `ad.doubleclick.net`.

### Block IP

Exact string match of an IP literal against the request host. It applies only when the client asks for the address itself, for example `http://203.0.113.7/` or `CONNECT 203.0.113.7:443`. There is no CIDR matching and no DNS resolution: a request for a name that resolves to that address is not matched. CIDR ranges are supported in the allowlist only.

```
Type:  Block IP
Value: 203.0.113.7
```

### Block Content

Case-insensitive substring search across the URL, the request headers and the first 8192 bytes of body data that arrived with the headers (plain HTTP). The patterns of all Block Content rules are compiled into one Aho-Corasick automaton, and any one pattern match blocks. Each rule holds one pattern.

```
Type:  Block Content
Value: api_key=
```

Content checks are skipped for local development hosts (`localhost`, `*.local`, and IPv4 literals in 127/8, 10/8 and 192.168/16).

::: warning Scope
Block rules and content scanning see only what the proxy can read. For plain HTTP that is the request line, headers and the start of the body. For HTTPS they see only the `CONNECT host:port` request, so only the host and the CONNECT headers are checked. With MITM enabled, mitmproxy decrypts the traffic and reports request and response events to Proxymate (used for logging and AI usage accounting). Block rules, content rules and exfiltration scanning do not run on the decrypted requests or responses.
:::

### Block Regex

A regular expression (`NSRegularExpression`) matched against the same text as Block Content: URL, headers and the start of the body. The same scope limits apply.

### Mock Domain

Same host matching as Block Domain. A matching request gets a stealth `200 OK` response instead of a 403. See [Mock action](#mock-action).

### Allow Domain and the allowlist

A host is treated as allowed when it matches an **Allow Domain** rule or an entry in the **Allowlist**.

```
Type:  Allow Domain
Value: your-employer.com
```

Domain values match the host itself and its subdomains. In an Allow Domain rule the value is used literally, so `*.your-employer.com` does not match anything: write `your-employer.com`. The Allowlist also accepts exact IPs and CIDR ranges (IPv4 and IPv6); only the Allowlist supports CIDR.

An allowed host skips these checks:

- Mock rules
- Block Domain, Block IP, Block Content and Block Regex rules
- Blacklist feeds
- The DNS-to-IP blacklist check

An allowed host is still subject to:

- Exfiltration scanning
- C2 detection
- Beaconing detection
- The loop breaker
- AI budget and model policy

This is useful when a noisy feed has a false positive on a domain you need to reach.

## Evaluation order

For every request that reaches the listener:

```
1.  URL length check           -> 414 if longer than 8192 bytes
2.  Allowed host?              -> Allow Domain rule or Allowlist entry (see above)
3.  Mock rules                 -> stealth 200, logged as "blocked" (skipped if allowed)
4.  Block Domain / Block IP    -> 403 (skipped if allowed)
5.  Block Content / Regex      -> 403 (skipped if allowed)
6.  Blacklist feeds            -> 403 (skipped if allowed)
7.  DNS-to-IP blacklist check  -> 403, cached DNS answers only (skipped if allowed)
8.  Exfiltration scanner       -> tarpit for critical and high severity, 403 for lower
9.  C2 detection               -> 403 or log only, per setting
10. Loop breaker               -> 429, only for AI or agent traffic
11. Beaconing detection        -> 403 or log only, per setting
12. Privacy header rewriting   -> plain HTTP requests only
13. MITM hand-off              -> CONNECT requests to hosts that are intercepted
14. Cache lookup               -> plain HTTP GET
15. AI budget and model policy -> 403 (not reached for CONNECT requests handed to mitmproxy)
16. Forward to the upstream
```

The exfiltration scanner reads the URL and headers only, not the body.

## Shadow mode

Shadow mode is one global switch (the **Shadow** toggle in the Rules tab), not a per-rule flag. While it is on, a match by a Block Domain, Block IP, Block Content, Block Regex or Mock rule, by a blacklist feed, or by the resolved-IP blacklist check, is logged as a `SHADOW` warning and the request is forwarded. Exfiltration, C2, beaconing, the loop breaker and AI policy keep their normal behaviour.

Use it to try new rules on real traffic: turn it on, watch the logs for false positives, refine the rules, then turn it off to enforce.

## Mock action

A Mock Domain rule returns a `200 OK` with `Access-Control-Allow-Origin: *` and a minimal body, instead of a 403. The body depends on the host name:

- Host contains `analytics`, `collect` or `pixel`: a 1x1 transparent GIF (`image/gif`).
- Otherwise, host contains `tag`, `gtm` or `js`: `/* */` as `application/javascript`.
- Otherwise: `{}` as `application/json`.

The request is counted and logged as blocked.

## Importing rule lists

**Rules → Import** accepts these formats, or detects one automatically:

- **Hosts file**: lines such as `0.0.0.0 tracker.example.com` or `127.0.0.1 tracker.example.com`. Each becomes a Block Domain rule.
- **Adblock Plus**: lines such as `||example.com^`. Each becomes a Block Domain rule.
- **Plain Domains**: one domain per line, each a Block Domain rule.
- **Plain IPs**: one IPv4 address per line, each a Block IP rule.

Entries already present, and repeated lines within the same file, are skipped.

## Implementation notes

Rules are compiled when they change. Allow, Block Domain, Block IP and Mock values are held in hash sets for the exact-host check, and subdomain matching scans a list of suffixes. Content patterns are compiled into one Aho-Corasick automaton. No latency figures are published for the rule engine. `scripts/benchmark.sh` in the repository measures request overhead through the proxy if you need a number for your own setup.
