# FAQ

## Will this slow down my Mac?

Proxymate runs locally on your Mac, so the extra hop does not cross your network. Content matching uses Aho-Corasick, and cache hits are served from RAM or local disk. No latency figure is claimed here. The repository includes `scripts/benchmark.sh`, which sends requests through the running proxy and measures latency, if you want a number for your own setup.

## Does it break any apps?

Cert-pinned apps (Signal, WhatsApp, banking apps, mitmproxy itself) will fail TLS if you enable MITM blanket. Proxymate ships with a default exclude list. Add other pinned hosts to the exclude list yourself in Preferences.

For everything else (browsers, CLIs, Electron apps, system services), traffic flows transparently.

## Why does Firefox show a cert error even after I installed the CA?

Firefox doesn't read the macOS keychain. It keeps its own trust store in `cert9.db` per profile. Safari, Chrome, Edge, Brave, Arc all honor the macOS trust settings automatically. Firefox is the one exception.

Import the CA into Firefox explicitly: Preferences → Privacy → TLS Interception → **Export** (writes `~/Downloads/proxymate-ca.pem`), then in Firefox: Preferences → Privacy and Security → Certificates → **View Certificates → Authorities tab → Import** → pick the file → tick "Trust this CA to identify websites".

Full step-by-step with screenshots in [MITM & browser trust](/guide/mitm-browser-trust.md).

## What about Apple services?

`*.apple.com`, `*.icloud.com`, `*.apple-cloudkit.com`, `push.apple.com` are pre-excluded from MITM by default. These use Apple's own pinning and would refuse to connect through a MITM proxy anyway.

## Is my Mac "opened up" by trusting the CA?

Only to Proxymate. The CA private key sits on your disk, encrypted by a passphrase known only to your local Keychain. It cannot sign certificates for anyone else. A remote attacker would need the key file **and** the Keychain passphrase (which itself requires your login).

If you're ever unsure, **remove the CA from Keychain Access and uninstall**. System trust returns to default immediately.

## Do I need Developer Tools enabled?

No. Proxymate is a plain macOS application. You do not need to install Xcode, the Command Line Tools, Homebrew, or Python. Everything required is bundled in the `.app`.

## Can I use it with my corporate VPN?

Yes. Configure the upstream as `http://corporate.proxy:8080` (or whatever your IT gave you). Proxymate listens locally, forwards through the VPN proxy, applies your rules on top. The bypass list covers `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and `*.local` by default (full list in the configuration reference).

## Does it work with Cloudflare Warp / Tailscale?

Yes. Both run as system network extensions, below Proxymate in the stack: app → Proxymate → OS routing → Warp/Tailscale → upstream.

Tailnet destinations skip the proxy: `100.64.0.0/10`, Tailscale's IPv6 range, `*.ts.net` and `*.netbird.cloud` are in the default bypass list. MagicDNS names resolve only through Tailscale's DNS, which the bundled Squid cannot use, so sending them through the proxy would fail. For a tailnet with a custom domain (Headscale, self-hosted NetBird), add the domain under **Proxies → Direct**.

## What happens on sleep / wake?

- On sleep: the MITM sidecar is stopped to release ports.
- On wake: Proxymate detects if the system proxy drifted during sleep and re-applies it **only if needed** (no spurious password prompts).
- Network interface changes (Wi-Fi ↔ Ethernet, VPN up/down): same idempotent check.

## Does it work offline?

The proxy itself doesn't need internet to start. Blacklist refresh needs internet (obviously); AI tracking API calls pass through regardless. CA generation is local (uses `openssl` bundled on macOS).

## How do I uninstall cleanly?

```bash
rm -rf /Applications/Proxymate.app
rm -rf ~/Library/Application\ Support/Proxymate
rm -rf ~/Library/Caches/com.fabriziosalmi.proxymate
security delete-certificate -c "Proxymate Root CA" ~/Library/Keychains/login.keychain-db
```

System-proxy settings are cleared automatically when you quit Proxymate before uninstalling.

## Can I contribute / review the code?

Yes. The source is public on [GitHub](https://github.com/fabriziosalmi/proxymate) under the MIT License, and contributions follow CONTRIBUTING.md. Every release is built from a tagged commit and the app is signed and notarized. Report vulnerabilities privately as described in SECURITY.md.

## Why menu-bar only, no Dock icon?

Proxymate is a daemon with a UI. It runs continuously when enabled; having a Dock icon would be clutter. The menu-bar lives with the system-level tools (Bluetooth, Wi-Fi, Input Sources), which is where it belongs conceptually.

Press ⌘-space and type "Proxymate" if you need to bring the main window to focus.
