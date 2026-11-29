import XCTest
@testable import proxymate

final class CacheTests: XCTestCase {

    // MARK: - Cache-Control parsing

    func testParseMaxAge() {
        let cc = CacheManager.parseCacheControl("max-age=300")
        XCTAssertEqual(cc.maxAge, 300)
        XCTAssertFalse(cc.noStore)
    }

    func testParseNoStore() {
        let cc = CacheManager.parseCacheControl("no-store")
        XCTAssertTrue(cc.noStore)
    }

    func testParseNoCache() {
        let cc = CacheManager.parseCacheControl("no-cache")
        XCTAssertTrue(cc.noCache)
    }

    func testParsePrivate() {
        let cc = CacheManager.parseCacheControl("private, max-age=0")
        XCTAssertTrue(cc.private_)
        XCTAssertEqual(cc.maxAge, 0)
    }

    func testParseSMaxAge() {
        let cc = CacheManager.parseCacheControl("public, s-maxage=600, max-age=300")
        XCTAssertEqual(cc.sMaxAge, 600)
        XCTAssertEqual(cc.maxAge, 300)
        XCTAssertTrue(cc.public_)
    }

    func testParseStaleWhileRevalidate() {
        let cc = CacheManager.parseCacheControl("max-age=300, stale-while-revalidate=60")
        XCTAssertEqual(cc.staleWhileRevalidate, 60)
    }

    // MARK: - Status code extraction

    func testExtractStatusCode() {
        XCTAssertEqual(CacheManager.extractStatusCode("HTTP/1.1 200 OK"), 200)
        XCTAssertEqual(CacheManager.extractStatusCode("HTTP/1.1 404 Not Found"), 404)
        XCTAssertEqual(CacheManager.extractStatusCode("HTTP/1.1 301 Moved"), 301)
    }

    // MARK: - Header parsing

    func testParseHeaderMap() {
        let headers = "Content-Type: text/html\r\nCache-Control: max-age=300\r\nVary: Accept-Encoding"
        let map = CacheManager.parseHeaderMap(headers)
        XCTAssertEqual(map["content-type"], "text/html")
        XCTAssertEqual(map["cache-control"], "max-age=300")
        XCTAssertEqual(map["vary"], "Accept-Encoding")
    }

    // MARK: - Tracking param stripping

    func testStripUTMParams() {
        let url = "https://example.com/page?utm_source=google&utm_medium=cpc&real=1"
        let stripped = CacheManager.stripTracking(url: url)
        XCTAssertTrue(stripped.contains("real=1"))
        XCTAssertFalse(stripped.contains("utm_source"))
        XCTAssertFalse(stripped.contains("utm_medium"))
    }

    func testStripFbclid() {
        let url = "https://example.com/page?fbclid=abc123&id=5"
        let stripped = CacheManager.stripTracking(url: url)
        XCTAssertFalse(stripped.contains("fbclid"))
        XCTAssertTrue(stripped.contains("id=5"))
    }

    func testNoParamsUntouched() {
        let url = "https://example.com/page"
        XCTAssertEqual(CacheManager.stripTracking(url: url), url)
    }

    // MARK: - HTTP date parsing

    func testParseHTTPDate() {
        let date = CacheManager.parseHTTPDate("Thu, 01 Jan 2026 00:00:00 GMT")
        XCTAssertNotNil(date)
    }

    func testParseInvalidDate() {
        XCTAssertNil(CacheManager.parseHTTPDate("not a date"))
    }

    // MARK: - What may be stored (shared cache rules)

    private func storeAndLookup(requestHeaders: String, responseHeaders: String, body: Data) -> Bool {
        var settings = CacheSettings(); settings.enabled = true
        CacheManager.shared.configure(settings)
        let url = "http://cache-rules.test/\(UUID().uuidString)"
        CacheManager.shared.store(method: "GET", url: url, requestHeaders: requestHeaders,
                                  statusLine: "HTTP/1.1 200 OK", responseHeaders: responseHeaders, body: body)
        return CacheManager.shared.lookup(method: "GET", url: url, requestHeaders: "Host: cache-rules.test") != nil
    }

    private let fiveBytes = Data("hello".utf8)

    func testCompleteResponseIsStored() {
        XCTAssertTrue(storeAndLookup(requestHeaders: "Host: cache-rules.test",
                                     responseHeaders: "Content-Length: 5\r\nCache-Control: max-age=60", body: fiveBytes))
    }

    /// RFC 9111 3.5: a shared cache must not reuse a response to a request
    /// with Authorization unless the response allows it.
    func testResponseToAuthorizedRequestIsNotStored() {
        XCTAssertFalse(storeAndLookup(requestHeaders: "Host: cache-rules.test\r\nAuthorization: Bearer secret",
                                      responseHeaders: "Content-Length: 5\r\nCache-Control: max-age=60", body: fiveBytes))
        XCTAssertTrue(storeAndLookup(requestHeaders: "Host: cache-rules.test\r\nAuthorization: Bearer secret",
                                     responseHeaders: "Content-Length: 5\r\nCache-Control: public, max-age=60", body: fiveBytes))
    }

    /// A page fetched with the user's cookies is often personalised without
    /// Vary: Cookie; another app asking for the same URL must not get it.
    func testResponseToCookieRequestIsNotStoredByDefault() {
        XCTAssertFalse(storeAndLookup(requestHeaders: "Host: cache-rules.test\r\nCookie: sid=abc",
                                      responseHeaders: "Content-Length: 5\r\nCache-Control: max-age=60", body: fiveBytes))
    }

    func testTruncatedResponseIsNotStored() {
        XCTAssertFalse(storeAndLookup(requestHeaders: "Host: cache-rules.test",
                                      responseHeaders: "Content-Length: 100\r\nCache-Control: max-age=60", body: fiveBytes))
        XCTAssertFalse(storeAndLookup(requestHeaders: "Host: cache-rules.test",
                                      responseHeaders: "Transfer-Encoding: chunked\r\nCache-Control: max-age=60",
                                      body: Data("5\r\nhello\r\n".utf8)))
        XCTAssertTrue(storeAndLookup(requestHeaders: "Host: cache-rules.test",
                                     responseHeaders: "Transfer-Encoding: chunked\r\nCache-Control: max-age=60",
                                     body: Data("5\r\nhello\r\n0\r\n\r\n".utf8)))
    }
}
