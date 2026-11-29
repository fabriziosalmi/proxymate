//
//  TLSManager.swift
//  proxymate
//
//  Manages a per-installation root CA for TLS MITM interception.
//
//  CA private key is stored on disk encrypted with AES-256 (openssl
//  -aes256 PEM envelope). The symmetric passphrase is a 32-byte random
//  blob kept in the user's login Keychain (kSecClassGenericPassword,
//  this-device-only). Result: reading ca.key from backup/malware is
//  useless without Keychain access, and Keychain access requires the
//  user's login password (or TouchID) on modern macOS.
//
//  Leaf P12 bundles use a separate Keychain-stored random passphrase.
//
//  CA cert (public half) goes to the Keychain as a certificate so the
//  user can manage trust via Keychain Access.app. Leaf certs are forged
//  on-the-fly via openssl, signed by the disk-encrypted CA key.
//

import Foundation
import CryptoKit
import Security
import AppKit

nonisolated struct MITMSettings: Codable, Hashable, Sendable {
    var enabled: Bool = false
    var interceptHosts: [String] = []
    var excludeHosts: [String] = [
        // Apple ecosystem (heavy app-level pinning, MITM breaks Software Update,
        // iCloud sync, Push, Maps, etc.)
        "*.apple.com", "*.icloud.com", "*.apple-cloudkit.com",
        "*.mzstatic.com",
        // Google services that pin
        "*.googleapis.com", "*.gstatic.com", "*.googleusercontent.com",
        // Wildcard banking/finance
        "*.banking.*", "*.bank.*",
        // Mozilla / Firefox sync
        "*.firefox.com", "*.mozilla.com", "*.mozilla.org",
        // Cert-pinned messaging apps
        "*.whatsapp.net", "*.whatsapp.com",
        "*.signal.org", "*.signal.com",
        "*.telegram.org",
        // Analytics / observability that cert-pin
        "*.datadoghq.com",
        // ── Streaming media CDNs (audio/video) ────────────────────────
        // These are media-only hosts where MITM breaks HLS/DASH segments
        // and player handshakes. NOT included on purpose: generic
        // multi-tenant CDNs like *.cloudflare.com, *.cloudfront.net,
        // *.akamai.net — those host millions of non-media sites where
        // MITM works fine and is wanted.
        "*.akamaihd.net", "*.akamaized.net",      // Akamai media-edge subdomains
        "*.googlevideo.com", "*.ytimg.com",       // YouTube
        "*.vimeocdn.com",                         // Vimeo
        "*.ttvnw.net", "*.jtvnw.net", "*.live-video.net",  // Twitch
        "*.scdn.co", "*.spotifycdn.com",          // Spotify (audio CDN)
        "*.nflxvideo.net", "*.nflximg.net",       // Netflix
        "*.disneystreaming.com", "*.bamgrid.com", // Disney+ / Hulu
        "*.dazn.com", "*.dazn-pi.com",            // DAZN
        "*.bcvp.it", "*.brightcove.com",          // Brightcove
        // Italian broadcasters (state-pinned for legitimate reasons)
        "*.rai.it", "*.raiplay.it", "*.raiplaysound.it",
        "*.mediasetplay.mediaset.it", "*.mediaset.it",
        "*.la7.it",
    ]
    var caInstalled: Bool = false
}

nonisolated final class TLSManager: @unchecked Sendable {

    static let shared = TLSManager()

    private let queue = DispatchQueue(label: "proxymate.tls", qos: .userInitiated)
    private let caLabel = "Proxymate Root CA"

    // Keychain account names for the random passphrases. Service is the app
    // bundle id so items are scoped to this installation.
    private let keychainService = "fabriziosalmi.proxymate.tls"
    private let caPassphraseAccount = "ca-key-passphrase-v1"
    private let leafPassphraseAccount = "leaf-p12-passphrase-v1"

    // Disk paths for CA key + cert
    private let caDir: URL = {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return appSupport.appendingPathComponent("Proxymate/ca", isDirectory: true)
    }()
    private var caKeyPath: String { caDir.appendingPathComponent("ca.key").path }
    private var caCertPath: String { caDir.appendingPathComponent("ca.pem").path }

    // Cached leaf identities (capped to prevent unbounded memory growth)
    private var leafCache: [String: SecIdentity] = [:]
    private let leafCacheMaxSize = 500

    // MARK: - CA Lifecycle

    /// Thread-safe: filesystem check is inherently racy, but synchronized
    /// with queue to prevent reading mid-generate/delete.
    var isCAInstalled: Bool {
        queue.sync {
            FileManager.default.fileExists(atPath: caKeyPath) &&
            FileManager.default.fileExists(atPath: caCertPath)
        }
    }

    /// Check CA cert expiry. Returns days until expiration, or nil if cert not found.
    func caExpiryDays() -> Int? {
        guard isCAInstalled else { return nil }
        let pipe = Pipe()
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        p.arguments = ["x509", "-enddate", "-noout", "-in", caCertPath]
        p.standardOutput = pipe
        p.standardError = Pipe()
        do { try p.run() } catch { return nil }
        p.waitUntilExit()
        let output = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        // Format: notAfter=Mar 15 12:00:00 2035 GMT
        guard let dateStr = output.split(separator: "=").last?.trimmingCharacters(in: .whitespacesAndNewlines) else { return nil }
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX")
        fmt.dateFormat = "MMM dd HH:mm:ss yyyy 'GMT'"
        fmt.timeZone = TimeZone(identifier: "GMT")
        guard let expiry = fmt.date(from: dateStr) ?? fmt.date(from: String(dateStr)) else { return nil }
        return Calendar.current.dateComponents([.day], from: Date(), to: expiry).day
    }

    /// Generate a new root CA. Key is written to disk encrypted with AES-256;
    /// the symmetric passphrase is stored in Keychain. Cert goes to Keychain
    /// as a certificate item for trust management.
    func generateCA() throws -> SecCertificate {
        try queue.sync {
            try? FileManager.default.createDirectory(at: caDir, withIntermediateDirectories: true)

            // Remove old files and stale Keychain passphrases.
            try? FileManager.default.removeItem(atPath: caKeyPath)
            try? FileManager.default.removeItem(atPath: caCertPath)
            deletePassphrase(account: caPassphraseAccount)
            deletePassphrase(account: leafPassphraseAccount)

            // Fresh random passphrase for the new CA key.
            let caPass = try getOrCreatePassphrase(account: caPassphraseAccount)

            // 1. Generate AES-256-encrypted CA key + self-signed cert via openssl.
            //    Split into two steps (genpkey then req -x509 -key) because
            //    neither LibreSSL nor OpenSSL 3.x accepts `-aes256` as an
            //    inline flag to `req -newkey` — it was removed/renamed.
            //    genpkey + -aes-256-cbc is the portable form that works
            //    against /usr/bin/openssl (LibreSSL on macOS) and brew
            //    OpenSSL 3.x alike.
            //    -pass/-passout env:VAR reads the passphrase from the env
            //    we pass to Process; it never hits argv or the filesystem.
            guard shellWithEnv("/usr/bin/openssl", args: [
                "genpkey", "-algorithm", "RSA",
                "-pkeyopt", "rsa_keygen_bits:2048",
                "-aes-256-cbc", "-pass", "env:PROXYMATE_CA_PASS",
                "-out", caKeyPath
            ], env: ["PROXYMATE_CA_PASS": caPass]) == 0 else {
                throw TLSError.keyGenFailed("openssl genpkey failed")
            }
            guard shellWithEnv("/usr/bin/openssl", args: [
                "req", "-x509", "-new",
                "-key", caKeyPath, "-passin", "env:PROXYMATE_CA_PASS",
                "-out", caCertPath, "-days", "3650",
                "-subj", "/CN=\(caLabel)/O=Proxymate/C=US"
            ], env: ["PROXYMATE_CA_PASS": caPass]) == 0 else {
                throw TLSError.keyGenFailed("openssl req -x509 failed")
            }

            // Tighten permissions on the (already-encrypted) key file.
            try? FileManager.default.setAttributes(
                [.posixPermissions: 0o600], ofItemAtPath: caKeyPath)

            // 2. Load cert as SecCertificate
            let derPath = caDir.appendingPathComponent("ca.der").path
            guard shell("/usr/bin/openssl", args: [
                "x509", "-in", caCertPath, "-outform", "DER", "-out", derPath
            ]) == 0 else {
                throw TLSError.certCreationFailed
            }
            guard let derData = try? Data(contentsOf: URL(fileURLWithPath: derPath)),
                  let cert = SecCertificateCreateWithData(nil, derData as CFData) else {
                throw TLSError.certCreationFailed
            }

            // 3. Add cert to Keychain (for trust management only, NOT the key)
            let addQuery: [String: Any] = [
                kSecClass as String: kSecClassCertificate,
                kSecValueRef as String: cert,
                kSecAttrLabel as String: caLabel,
            ]
            SecItemDelete(addQuery as CFDictionary)
            SecItemAdd(addQuery as CFDictionary, nil)

            // Cleanup temp DER
            try? FileManager.default.removeItem(atPath: derPath)

            leafCache.removeAll()
            return cert
        }
    }

    /// Remove CA from disk, Keychain (cert + passphrases), and memory cache.
    /// Existing leaf P12 files on disk become unreadable once the leaf
    /// passphrase is deleted; that's the desired behavior (revocation).
    func removeCA() {
        queue.sync {
            // Delete exactly this CA's certificate from the login keychain.
            // A query by label alone also matches older Proxymate CAs in the
            // System keychain and removed at most one of them, so the
            // current certificate could stay behind (measured 2026-11-29).
            let fingerprint = exportCACertDER().map(Self.sha1Hex)
            try? FileManager.default.removeItem(at: caDir)
            if let fingerprint {
                // The same certificate can be stored more than once.
                for _ in 0..<3 where Self.runSecurity(Self.deleteCertificateArguments(sha1: fingerprint)) == nil {}
            }
            deletePassphrase(account: caPassphraseAccount)
            deletePassphrase(account: leafPassphraseAccount)
            leafCache.removeAll()
        }
    }

    /// Export CA cert as DER data.
    func exportCACertDER() -> Data? {
        guard FileManager.default.fileExists(atPath: caCertPath) else { return nil }
        let derPath = caDir.appendingPathComponent("ca_export.der").path
        guard shell("/usr/bin/openssl", args: [
            "x509", "-in", caCertPath, "-outform", "DER", "-out", derPath
        ]) == 0 else { return nil }
        let data = try? Data(contentsOf: URL(fileURLWithPath: derPath))
        try? FileManager.default.removeItem(atPath: derPath)
        return data
    }

    /// The CA is trusted in the user's own trust domain and stored in the
    /// login keychain. The admin domain with the System keychain cannot work
    /// from the app: as root, macOS refuses the trust change ("no user
    /// interaction was possible"), and as the user the System keychain is not
    /// writable. Measured on 2026-11-29. Run as the user, `security` shows the
    /// macOS authorization dialog itself (password or Touch ID).
    static var loginKeychainPath: String {
        NSHomeDirectory() + "/Library/Keychains/login.keychain-db"
    }

    static func trustArguments(caPath: String) -> [String] {
        ["add-trusted-cert", "-r", "trustRoot", "-k", loginKeychainPath, caPath]
    }

    static func untrustArguments(caPath: String) -> [String] {
        ["remove-trusted-cert", caPath]
    }

    static func deleteCertificateArguments(sha1: String) -> [String] {
        ["delete-certificate", "-Z", sha1, loginKeychainPath]
    }

    static func sha1Hex(_ data: Data) -> String {
        Insecure.SHA1.hash(data: data).map { String(format: "%02X", $0) }.joined()
    }

    /// Asks macOS to trust the CA for this user. Blocks until the user
    /// answers the dialog. Returns nil on success, otherwise what went wrong.
    func trustCA() -> String? {
        guard FileManager.default.fileExists(atPath: caCertPath) else {
            return "the CA file does not exist"
        }
        return Self.runSecurity(Self.trustArguments(caPath: caCertPath))
    }

    /// Removes this user's trust setting for the CA. Blocks until the user
    /// answers the dialog. Returns nil on success, otherwise what went wrong.
    func untrustCA() -> String? {
        guard FileManager.default.fileExists(atPath: caCertPath) else {
            return "the CA file does not exist"
        }
        return Self.runSecurity(Self.untrustArguments(caPath: caCertPath))
    }

    /// Runs /usr/bin/security with an argument array, no shell. Returns nil
    /// on exit status 0, otherwise its error output.
    private static func runSecurity(_ args: [String]) -> String? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/security")
        p.arguments = args
        p.standardOutput = FileHandle.nullDevice
        let errPipe = Pipe()
        p.standardError = errPipe
        do { try p.run() } catch { return error.localizedDescription }
        let err = errPipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        if p.terminationStatus == 0 { return nil }
        let text = String(decoding: err, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return text.isEmpty ? "security exited with status \(p.terminationStatus)" : text
    }

    /// Check if CA is trusted by the system.
    func isCATrusted() -> Bool {
        guard let derData = exportCACertDER(),
              let cert = SecCertificateCreateWithData(nil, derData as CFData) else { return false }
        var trust: SecTrust?
        let policy = SecPolicyCreateSSL(true, nil)
        guard SecTrustCreateWithCertificates(cert, policy, &trust) == errSecSuccess,
              let trust else { return false }
        var error: CFError?
        return SecTrustEvaluateWithError(trust, &error)
    }

    // MARK: - Leaf Cert Forging

    /// Persistent leaf cert cache directory.
    private var leafCacheDir: URL {
        caDir.appendingPathComponent("leaves", isDirectory: true)
    }

    /// Returns a SecIdentity for the given hostname. Uses disk-cached P12 if available.
    ///
    /// The shared `queue` is held only for cache lookups and a brief secret
    /// fetch — the openssl shell pipeline runs without any lock so unrelated
    /// TLSManager calls (`shouldIntercept`, …)
    /// don't queue behind 200–500 ms of cert
    /// forging. Concurrent calls for the same first-seen host may produce
    /// equivalent certs once; the disk write is atomic so the last one wins.
    func identityForHost(_ hostname: String) throws -> SecIdentity {
        let host = try Self.validateHostname(hostname)

        // 1. Memory cache — fast path under lock
        if let cached = queue.sync(execute: { leafCache[host] }) { return cached }

        // 2. Disk cache — file ops, no lock needed
        let diskP12 = leafCacheDir.appendingPathComponent("\(host).p12")
        if let p12Data = try? Data(contentsOf: diskP12),
           let identity = importP12(p12Data) {
            cacheLeaf(identity, for: host)
            return identity
        }

        // 3. Generate new leaf cert (slow path, no lock held during openssl)
        guard isCAInstalled else { throw TLSError.noCA }

        let (caPass, leafPass) = try queue.sync { () -> (String, String) in
            try ensureCAKeyEncrypted()
            let cp = try getOrCreatePassphrase(account: caPassphraseAccount)
            let lp = try getOrCreatePassphrase(account: leafPassphraseAccount)
            return (cp, lp)
        }

        let identity = try forgeLeafIdentity(host: host, diskP12: diskP12,
                                             caPass: caPass, leafPass: leafPass)
        cacheLeaf(identity, for: host)
        return identity
    }

    /// Writes the Root CA, private key decrypted and followed by the
    /// certificate, to `path` for the mitmproxy sidecar (`mitmproxy-ca.pem`
    /// in its confdir). The file is created owner-only before anything is
    /// written to it. The caller deletes it as soon as mitmdump has loaded
    /// it, so the decrypted key stays on disk only while mitmdump starts.
    func writeSidecarCA(to path: String) throws {
        guard isCAInstalled else { throw TLSError.noCA }
        let caPass = try queue.sync { () -> String in
            try ensureCAKeyEncrypted()
            return try getOrCreatePassphrase(account: caPassphraseAccount)
        }
        let fm = FileManager.default
        try? fm.removeItem(atPath: path)
        guard fm.createFile(atPath: path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
            throw TLSError.keyGenFailed("could not create \(path)")
        }
        // openssl truncates the existing file, which keeps its 0600 mode.
        guard shellWithEnv("/usr/bin/openssl", args: [
            "pkey", "-in", caKeyPath, "-passin", "env:PROXYMATE_CA_PASS", "-out", path
        ], env: ["PROXYMATE_CA_PASS": caPass]) == 0 else {
            try? fm.removeItem(atPath: path)
            throw TLSError.keyGenFailed("could not decrypt the CA key for the sidecar")
        }
        guard let cert = fm.contents(atPath: caCertPath),
              let handle = FileHandle(forWritingAtPath: path) else {
            try? fm.removeItem(atPath: path)
            throw TLSError.keyGenFailed("could not read the CA certificate")
        }
        defer { try? handle.close() }
        handle.seekToEndOfFile()
        handle.write(cert)
    }

    private func cacheLeaf(_ identity: SecIdentity, for host: String) {
        queue.sync {
            if leafCache.count >= leafCacheMaxSize { leafCache.removeAll() }
            leafCache[host] = identity
        }
    }

    /// Forge a leaf cert for `host`, sign it with the CA, package as P12,
    /// import to SecIdentity. Runs the openssl pipeline WITHOUT holding
    /// `queue` — pre-fetched passphrases are passed in by the caller.
    /// `host` MUST already be validated by `validateHostname`.
    private func forgeLeafIdentity(host: String, diskP12: URL,
                                   caPass: String, leafPass: String) throws -> SecIdentity {
        try? FileManager.default.createDirectory(at: leafCacheDir, withIntermediateDirectories: true)

        let leafDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("proxymate-leaf-\(host.hashValue)-\(UUID().uuidString)",
                                    isDirectory: true)
        try? FileManager.default.createDirectory(at: leafDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: leafDir) }

        let leafKeyPath = leafDir.appendingPathComponent("leaf.key").path
        let leafCSRPath = leafDir.appendingPathComponent("leaf.csr").path
        let leafCertPath = leafDir.appendingPathComponent("leaf.pem").path
        let leafP12Path = leafDir.appendingPathComponent("leaf.p12").path
        let extPath = leafDir.appendingPathComponent("ext.cnf").path

        let extCnf = """
        [v3_leaf]
        subjectAltName = DNS:\(host)
        basicConstraints = CA:FALSE
        keyUsage = digitalSignature, keyEncipherment
        extendedKeyUsage = serverAuth
        """
        try extCnf.write(toFile: extPath, atomically: true, encoding: .utf8)

        guard shell("/usr/bin/openssl", args: [
            "genrsa", "-out", leafKeyPath, "2048"
        ]) == 0 else {
            throw TLSError.keyGenFailed("Leaf key generation failed")
        }

        guard shell("/usr/bin/openssl", args: [
            "req", "-new", "-key", leafKeyPath, "-out", leafCSRPath,
            "-subj", "/CN=\(host)/O=Proxymate MITM"
        ]) == 0 else {
            throw TLSError.certCreationFailed
        }

        guard shellWithEnv("/usr/bin/openssl", args: [
            "x509", "-req", "-in", leafCSRPath,
            "-CA", caCertPath, "-CAkey", caKeyPath,
            "-passin", "env:PROXYMATE_CA_PASS",
            "-CAcreateserial", "-out", leafCertPath, "-days", "365",
            "-extensions", "v3_leaf", "-extfile", extPath
        ], env: ["PROXYMATE_CA_PASS": caPass]) == 0 else {
            throw TLSError.certCreationFailed
        }

        guard shellWithEnv("/usr/bin/openssl", args: [
            "pkcs12", "-export", "-des3",
            "-inkey", leafKeyPath, "-in", leafCertPath,
            "-certfile", caCertPath, "-out", leafP12Path,
            "-passout", "env:PROXYMATE_LEAF_PASS"
        ], env: ["PROXYMATE_LEAF_PASS": leafPass]) == 0 else {
            throw TLSError.certCreationFailed
        }

        guard let p12Data = try? Data(contentsOf: URL(fileURLWithPath: leafP12Path)) else {
            throw TLSError.certCreationFailed
        }

        try? p12Data.write(to: diskP12, options: .atomic)
        try? FileManager.default.setAttributes(
            [.posixPermissions: 0o600], ofItemAtPath: diskP12.path)

        guard let identity = importP12(p12Data, passphrase: leafPass) else {
            throw TLSError.identityNotFound
        }
        return identity
    }

    /// Import a PKCS12 blob using the Keychain-stored leaf passphrase.
    /// Acquires `queue` to fetch the passphrase, so callers MUST NOT hold
    /// it (DispatchQueue serial queues are not reentrant — would deadlock).
    private func importP12(_ data: Data) -> SecIdentity? {
        guard let leafPass = try? queue.sync(execute: {
            try getOrCreatePassphrase(account: leafPassphraseAccount)
        }) else { return nil }
        return importP12(data, passphrase: leafPass)
    }

    /// Variant for callers that already hold or have just released `queue`
    /// and have the passphrase in hand — avoids re-entering the queue.
    /// Uses a defensive type-id check before the bridged cast: returns nil
    /// instead of trapping if the Keychain hands back something other than
    /// a SecIdentity (corruption, low-memory, future API changes).
    private func importP12(_ data: Data, passphrase: String) -> SecIdentity? {
        var items: CFArray?
        let opts: [String: Any] = [kSecImportExportPassphrase as String: passphrase]
        guard SecPKCS12Import(data as CFData, opts as CFDictionary, &items) == errSecSuccess,
              let arr = items as? [[String: Any]],
              let first = arr.first,
              let ref = first[kSecImportItemIdentity as String] else {
            return nil
        }
        let cf = ref as CFTypeRef
        guard CFGetTypeID(cf) == SecIdentityGetTypeID() else { return nil }
        return (cf as! SecIdentity)
    }

    // MARK: - Interception Decision

    func shouldIntercept(host: String, settings: MITMSettings) -> Bool {
        guard settings.enabled else { return false }
        let h = host.lowercased()

        // HSTS preload
        if HSTSPreload.isPreloaded(h) { return false }

        // User excludes
        for pattern in settings.excludeHosts {
            if matchesWildcard(host: h, pattern: pattern.lowercased()) { return false }
        }

        // If interceptHosts is empty, intercept everything not excluded
        if settings.interceptHosts.isEmpty { return true }

        // Explicit includes
        for pattern in settings.interceptHosts {
            if matchesWildcard(host: h, pattern: pattern.lowercased()) { return true }
        }
        return false
    }

    // MARK: - Helpers

    private func matchesWildcard(host: String, pattern: String) -> Bool {
        if pattern == host { return true }
        if pattern.hasPrefix("*.") {
            let suffix = String(pattern.dropFirst(2))
            return host == suffix || host.hasSuffix("." + suffix)
        }
        if pattern.contains("*") {
            let escaped = NSRegularExpression.escapedPattern(for: pattern)
                .replacingOccurrences(of: "\\*", with: ".*")
            return (try? NSRegularExpression(pattern: "^\(escaped)$"))
                .flatMap { $0.firstMatch(in: host, range: NSRange(host.startIndex..., in: host)) } != nil
        }
        return false
    }

    private func shell(_ command: String, args: [String]) -> Int32 {
        shellWithEnv(command, args: args, env: nil)
    }

    /// Run a subprocess with an explicit environment overlay. Env vars are
    /// added on top of the parent process env (not replacing it), so /usr/bin
    /// PATH and locale stay intact. Used to pass secrets (passphrases) to
    /// openssl without putting them on argv or on disk.
    private func shellWithEnv(_ command: String, args: [String], env: [String: String]?) -> Int32 {
        let p = Process()
        p.launchPath = command
        p.arguments = args
        p.standardOutput = Pipe()
        let errPipe = Pipe()
        p.standardError = errPipe
        if let env {
            var merged = ProcessInfo.processInfo.environment
            for (k, v) in env { merged[k] = v }
            p.environment = merged
        }
        do { try p.run() } catch {
            NSLog("[TLSManager] shell failed to launch \(command): \(error)")
            return -1
        }
        p.waitUntilExit()
        if p.terminationStatus != 0 {
            let stderr = String(data: errPipe.fileHandleForReading.availableData, encoding: .utf8) ?? ""
            NSLog("[TLSManager] shell \(command) exited \(p.terminationStatus): \(stderr)")
        }
        return p.terminationStatus
    }

    // MARK: - Keychain-backed passphrase helpers

    /// Returns the passphrase stored for `account`, generating and storing a
    /// fresh 32-byte random one if none exists. Thread safety: callers hold
    /// `queue`. Keychain itself is thread-safe.
    private func getOrCreatePassphrase(account: String) throws -> String {
        if let existing = readPassphrase(account: account) { return existing }

        var bytes = [UInt8](repeating: 0, count: 32)
        let rc = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard rc == errSecSuccess else {
            throw TLSError.keyGenFailed("SecRandomCopyBytes failed (\(rc))")
        }
        let pass = Data(bytes).base64EncodedString()
        try storePassphrase(pass, account: account)
        return pass
    }

    private func readPassphrase(account: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data,
              let s = String(data: data, encoding: .utf8) else {
            return nil
        }
        return s
    }

    private func storePassphrase(_ passphrase: String, account: String) throws {
        guard let data = passphrase.data(using: .utf8) else {
            throw TLSError.keyGenFailed("passphrase encoding failed")
        }
        let delete: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(delete as CFDictionary)

        let add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: account,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw TLSError.keychainError(status)
        }
    }

    private func deletePassphrase(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
    }

    /// Detect an unencrypted CA key from a pre-fix install and re-encrypt it
    /// in place with a fresh Keychain-stored passphrase. No-op once the key
    /// is already encrypted. All leaf caches are invalidated on migration
    /// (leaves were signed without a passphrase — still valid cryptographically
    /// but cached P12s were encrypted under the hardcoded leaf passphrase
    /// and won't import with the new random one).
    /// Public entry point so the migration can be triggered proactively at
    /// app launch (AppState.init), not lazily on first leaf signing. Without
    /// this, a user whose leaf-cert cache is warm from previous sessions
    /// never hits identityForHost's slow path and the plaintext CA stays
    /// plaintext indefinitely. Idempotent — early-returns when the file is
    /// already encrypted, so calling on every launch costs essentially zero.
    func migrateCAEncryptionIfNeeded() {
        queue.sync {
            do { try ensureCAKeyEncrypted() }
            catch { NSLog("[TLSManager] CA encryption migration failed: \(error)") }
        }
    }

    private func ensureCAKeyEncrypted() throws {
        guard FileManager.default.fileExists(atPath: caKeyPath) else { return }
        let head: String
        do {
            let fh = try FileHandle(forReadingFrom: URL(fileURLWithPath: caKeyPath))
            defer { try? fh.close() }
            let snippet = try fh.read(upToCount: 256) ?? Data()
            head = String(data: snippet, encoding: .utf8) ?? ""
        } catch {
            return // unreadable — leave it; caller will fail on use
        }
        // Encrypted PEM envelopes start with either:
        //   -----BEGIN ENCRYPTED PRIVATE KEY-----   (PKCS#8 encrypted)
        //   -----BEGIN RSA PRIVATE KEY-----
        //   Proc-Type: 4,ENCRYPTED                  (traditional OpenSSL)
        if head.contains("ENCRYPTED") { return }

        // Migrate: re-encrypt the plaintext key under a fresh passphrase.
        let pass = try getOrCreatePassphrase(account: caPassphraseAccount)
        let tmp = caKeyPath + ".migrating"
        try? FileManager.default.removeItem(atPath: tmp)
        let rc = shellWithEnv("/usr/bin/openssl", args: [
            "rsa", "-in", caKeyPath, "-out", tmp, "-aes256",
            "-passout", "env:PROXYMATE_CA_PASS"
        ], env: ["PROXYMATE_CA_PASS": pass])
        guard rc == 0, FileManager.default.fileExists(atPath: tmp) else {
            try? FileManager.default.removeItem(atPath: tmp)
            throw TLSError.keyGenFailed("CA key migration failed")
        }
        _ = try? FileManager.default.replaceItemAt(
            URL(fileURLWithPath: caKeyPath), withItemAt: URL(fileURLWithPath: tmp))
        try? FileManager.default.setAttributes(
            [.posixPermissions: 0o600], ofItemAtPath: caKeyPath)
        // Drop caches: old leaf P12s (if any) were encrypted with the legacy
        // hardcoded passphrase and won't import under the new leaf passphrase.
        try? FileManager.default.removeItem(at: leafCacheDir)
        leafCache.removeAll()
        // Also delete any stale leaf passphrase so a fresh one is generated
        // on next signing (old cached files, if any escaped the dir wipe, are
        // useless without the matching passphrase).
        deletePassphrase(account: leafPassphraseAccount)
    }

    enum TLSError: LocalizedError {
        case keyGenFailed(String)
        case certCreationFailed
        case keychainError(OSStatus)
        case noCA
        case identityNotFound
        case invalidHostname(String)

        var errorDescription: String? {
            switch self {
            case .keyGenFailed(let m): return "Key generation failed: \(m)"
            case .certCreationFailed: return "Certificate creation failed"
            case .keychainError(let s): return "Keychain error (OSStatus \(s))"
            case .noCA: return "No root CA installed"
            case .identityNotFound: return "Identity not found"
            case .invalidHostname(let h): return "Invalid hostname for cert forging: \(h)"
            }
        }
    }

    // MARK: - Hostname validation

    /// Strict allowlist for hostnames that get interpolated into openssl
    /// flags (-subj /CN=...) and config files (subjectAltName = DNS:...).
    /// Rejecting anything outside this set defeats SAN/CN injection — a
    /// malicious SNI containing `\n` could otherwise inject arbitrary SAN
    /// entries into the leaf cert and forge identities for other hosts.
    private static let hostnameAllowedChars: CharacterSet = CharacterSet(charactersIn:
        "abcdefghijklmnopqrstuvwxyz0123456789.-")

    /// Returns the canonical (lowercased) hostname if it is safe to
    /// interpolate into openssl args/config. Throws otherwise.
    /// Accepts: ASCII letters, digits, dot, hyphen. 1–253 chars. No
    /// leading/trailing dot, no consecutive dots, no wildcards.
    static func validateHostname(_ host: String) throws -> String {
        let trimmed = host.lowercased()
        guard !trimmed.isEmpty, trimmed.count <= 253,
              trimmed.unicodeScalars.allSatisfy({ hostnameAllowedChars.contains($0) }),
              !trimmed.hasPrefix("."), !trimmed.hasSuffix("."),
              !trimmed.contains("..")
        else {
            throw TLSError.invalidHostname(host)
        }
        return trimmed
    }
}
