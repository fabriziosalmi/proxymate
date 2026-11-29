---
layout: home
title: "Proxymate: Privacy-first macOS proxy"

hero:
  name: "Proxymate"
  text: "Your Mac. Your traffic. Your rules."
  tagline: "A local HTTP/HTTPS proxy with a built-in WAF, MITM interception, AI agent controls, and zero telemetry. Native to macOS, notarized for distribution."
  image:
    src: /hero.svg
    alt: Proxymate menu bar app with traffic logs
  actions:
    - theme: brand
      text: Install
      link: /guide/installation
    - theme: alt
      text: What it does
      link: /guide/features
    - theme: alt
      text: View on GitHub
      link: https://github.com/fabriziosalmi/proxymate

features:
  - icon:
      src: /icons/shield.svg
      alt: Shield
    title: Web Application Firewall
    details: Block domains, IPs, and content patterns. Ships with curated lists (Steven Black, NoCoin, URLhaus, TOR exits) from 18 built-in feeds.
  - icon:
      src: /icons/lock.svg
      alt: Lock
    title: Transparent TLS Interception
    details: Per-installation root CA stored AES-encrypted, Keychain-bound. Forges leaf certs on demand via an embedded mitmproxy sidecar. Ships with a default exclude list for hosts that pin certificates.
  - icon:
      src: /icons/brain.svg
      alt: AI brain
    title: AI Agent Controls
    details: Detects Claude Code, Cursor, Codex and every major model API. Tracks tokens, estimates cost, blocks loops and model budget overruns.
  - icon:
      src: /icons/eye.svg
      alt: Privacy
    title: Privacy Header Rewriting
    details: Strip trackers, inject DNT + GPC, rewrite User-Agent, filter tracking cookies. Global settings that apply to plain HTTP requests.
  - icon:
      src: /icons/bolt.svg
      alt: Fast
    title: Matching and Caching
    details: Aho-Corasick for content matching, an in-memory L1 cache and a SQLite L2 disk cache.
  - icon:
      src: /icons/target.svg
      alt: Threat detection
    title: Threat Detection
    details: Beaconing heuristic (periodic callback patterns), C2 framework fingerprints (Cobalt Strike, Sliver, Mythic), exfiltration pattern packs for PII and credentials.
  - icon:
      src: /icons/compass.svg
      alt: Routing
    title: Multi-Upstream Pool
    details: Upstream pools with per-host routing overrides. The router supports round-robin, weighted, failover, lowest-latency, least-connections and random strategies with health checks; the app creates one-member pools in this release.
  - icon:
      src: /icons/waves.svg
      alt: Protocols
    title: Everything Else You'd Expect
    details: SOCKS5 listener, PAC server with smart bypass, DNS-over-HTTPS, Prometheus metrics, webhooks, iCloud sync of your rule sets.
---
