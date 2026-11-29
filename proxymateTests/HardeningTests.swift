import XCTest
@testable import proxymate

final class HardeningTests: XCTestCase {

    // MARK: - WebhookManager.isAcceptable

    func testWebhookAcceptsPlainHTTPS() {
        XCTAssertTrue(WebhookManager.isAcceptable("https://hooks.example.com/abc"))
        XCTAssertTrue(WebhookManager.isAcceptable("http://localhost:8080/wh"))
        XCTAssertTrue(WebhookManager.isAcceptable("https://example.com:9443/p?x=1"))
    }

    func testWebhookRejectsUserinfo() {
        // The whole point of #6: secrets in user:pass@ end up in
        // UserDefaults plaintext. Must be filtered out.
        XCTAssertFalse(WebhookManager.isAcceptable("https://api:secret@hooks.example.com/abc"))
        XCTAssertFalse(WebhookManager.isAcceptable("http://user@example.com/wh"))
        XCTAssertFalse(WebhookManager.isAcceptable("https://:token@hooks.example.com/wh"))
    }

    func testWebhookRejectsForeignSchemes() {
        XCTAssertFalse(WebhookManager.isAcceptable("file:///etc/passwd"))
        XCTAssertFalse(WebhookManager.isAcceptable("ftp://example.com/wh"))
        XCTAssertFalse(WebhookManager.isAcceptable("javascript:alert(1)"))
        XCTAssertFalse(WebhookManager.isAcceptable("data:application/json,{}"))
    }

    func testWebhookRejectsMissingHost() {
        XCTAssertFalse(WebhookManager.isAcceptable(""))
        XCTAssertFalse(WebhookManager.isAcceptable("https://"))
        XCTAssertFalse(WebhookManager.isAcceptable("not a url"))
    }

    // MARK: - MetricsServer browser-request gate

    func testMetricsAcceptsCurlPrometheusStyle() {
        // A typical Prometheus / curl scrape — no Origin, no Sec-Fetch-*.
        let raw = """
        GET /metrics HTTP/1.1\r
        Host: 127.0.0.1:9199\r
        User-Agent: Prometheus/2.48\r
        Accept: text/plain\r
        \r
        """
        XCTAssertFalse(MetricsServer.looksLikeBrowserRequest(raw))
    }

    func testMetricsBlocksOriginHeader() {
        let raw = """
        GET /metrics HTTP/1.1\r
        Host: 127.0.0.1:9199\r
        Origin: http://evil.example\r
        \r
        """
        XCTAssertTrue(MetricsServer.looksLikeBrowserRequest(raw))
    }

    func testMetricsBlocksSecFetchHeaders() {
        let raw = """
        GET /metrics HTTP/1.1\r
        Host: 127.0.0.1:9199\r
        Sec-Fetch-Site: cross-site\r
        Sec-Fetch-Mode: no-cors\r
        Sec-Fetch-Dest: image\r
        \r
        """
        XCTAssertTrue(MetricsServer.looksLikeBrowserRequest(raw))
    }

    func testMetricsBlocksReferer() {
        let raw = """
        GET /metrics HTTP/1.1\r
        Host: 127.0.0.1:9199\r
        Referer: http://localhost/some-page\r
        \r
        """
        XCTAssertTrue(MetricsServer.looksLikeBrowserRequest(raw))
    }

    func testMetricsCaseInsensitive() {
        // RFC 7230: header names are case-insensitive. Browsers send
        // "Origin"; a malicious page can't sneak past with "ORIGIN".
        let raw = "GET / HTTP/1.1\r\nHOST: 127.0.0.1\r\nORIGIN: http://x\r\n\r\n"
        XCTAssertTrue(MetricsServer.looksLikeBrowserRequest(raw))
    }

    // MARK: - HTTPParser chunked overflow guard

    func testChunkedDecodesNormalChunks() {
        // 5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n → "helloworld"
        let raw = "5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n"
        let decoded = HTTPParser.decodeChunked(Data(raw.utf8))
        XCTAssertEqual(decoded, Data("helloworld".utf8))
    }

    func testChunkedRejectsOversizeChunk() {
        // Single chunk advertising 256 MB exceeds the 64 MB cap.
        // Without the cap, parsing hex `10000000` (256 MB) into Int and
        // adding to chunkStart still works — but a malicious crafted
        // size of `FFFFFFFFFFFFFFFF` traps `chunkStart + chunkSize`.
        let raw = "10000000\r\n"   // 256 MB advertised, no body
        let decoded = HTTPParser.decodeChunked(Data(raw.utf8))
        XCTAssertNil(decoded)
    }

    func testChunkedRejectsIntMaxOverflow() {
        // Hex Int.max-equivalent — `chunkStart + chunkSize` would trap
        // on Apple Silicon's checked arithmetic. The cap rejects it
        // before arithmetic; the addingReportingOverflow is the
        // belt-and-suspenders.
        let raw = "FFFFFFFFFFFFFFFF\r\n"
        let decoded = HTTPParser.decodeChunked(Data(raw.utf8))
        XCTAssertNil(decoded)
    }

    func testChunkedRejectsNegativeAdvertised() {
        // `-1` parsed as hex Int — older Swift behavior would let
        // negative values through. Cap + sign check catches it.
        let raw = "-1\r\nhello\r\n0\r\n\r\n"
        let decoded = HTTPParser.decodeChunked(Data(raw.utf8))
        XCTAssertNil(decoded)
    }

    // MARK: - RuleImporter dedup-within-import

    func testRuleImportDedupsWithinSingleFile() {
        // Same domain twice in the same input. Without the in-loop
        // `seen` set, both lines become distinct WAFRules with
        // different UUIDs — every reimport bloats the ruleset.
        let text = """
        evil.com
        EVIL.com
        evil.com
        other.example
        """
        let result = RuleImporter.importRules(
            from: text,
            format: .plainDomains,
            category: "test",
            existingPatterns: [])
        XCTAssertEqual(result.rules.count, 2, "Expected dedup to collapse the three evil.com lines into one")
        XCTAssertEqual(result.skipped, 2)
    }

    // MARK: - PrivilegedHelper script passing

    /// The privileged script is passed to osascript as an argument and
    /// quoted by AppleScript. Run unprivileged here: the shell must receive
    /// the script byte for byte, with no injection through quotes,
    /// substitutions or newlines, and nothing may be written to disk.
    func testPrivilegedScriptReachesTheShellVerbatim() throws {
        let tricky = #"printf '%s|' "a'b" 'c"d' '$(echo pwned)' 'back\slash' 'x`id`y'; printf 'line2'"#
        let tmp = FileManager.default.temporaryDirectory.path
        let before = try FileManager.default.contentsOfDirectory(atPath: tmp).filter { $0.hasPrefix("proxymate-priv-") }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        proc.arguments = PrivilegedHelper.osascriptArguments(for: tricky, privileged: false)
        let out = Pipe(); proc.standardOutput = out
        try proc.run(); proc.waitUntilExit()
        let got = String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
            .trimmingCharacters(in: .newlines)

        XCTAssertEqual(proc.terminationStatus, 0)
        XCTAssertEqual(got, #"a'b|c"d|$(echo pwned)|back\slash|x"# + "`id`" + "y|line2")
        let after = try FileManager.default.contentsOfDirectory(atPath: tmp).filter { $0.hasPrefix("proxymate-priv-") }
        XCTAssertEqual(before, after, "no script file may be written")
    }

    func testPrivilegedArgumentsRequestAdminOnlyWhenAsked() {
        XCTAssertTrue(PrivilegedHelper.osascriptArguments(for: "true", privileged: true)
            .contains { $0.hasSuffix("with administrator privileges") })
        XCTAssertFalse(PrivilegedHelper.osascriptArguments(for: "true", privileged: false)
            .contains { $0.contains("administrator") })
    }
}
