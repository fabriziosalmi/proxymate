//
//  BlacklistDownloadTests.swift
//  proxymateTests
//
//  A feed that answers with an error page must not be stored as a list.
//

import XCTest
import Network
@testable import proxymate

final class BlacklistDownloadTests: XCTestCase {

    func testFeedURLMustBeHTTPSUnlessLoopback() {
        XCTAssertTrue(BlacklistManager.isAllowedFeedURL(URL(string: "https://example.com/list")!))
        XCTAssertFalse(BlacklistManager.isAllowedFeedURL(URL(string: "http://example.com/list")!))
        XCTAssertFalse(BlacklistManager.isAllowedFeedURL(URL(string: "ftp://example.com/list")!))
        XCTAssertFalse(BlacklistManager.isAllowedFeedURL(URL(string: "file:///etc/hosts")!))
        XCTAssertTrue(BlacklistManager.isAllowedFeedURL(URL(string: "http://127.0.0.1:8080/l")!))
    }

    /// Serves one fixed HTTP response to every connection on a loopback port.
    private final class OneShotServer {
        let listener: NWListener
        let port: UInt16
        init(response: String) throws {
            let p = NWParameters.tcp
            p.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
            listener = try NWListener(using: p)
            let ready = DispatchSemaphore(value: 0)
            listener.stateUpdateHandler = { if case .ready = $0 { ready.signal() } }
            listener.newConnectionHandler = { c in
                c.start(queue: .global())
                c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { _, _, _, _ in
                    c.send(content: Data(response.utf8), contentContext: .finalMessage, isComplete: true,
                           completion: .contentProcessed { _ in c.cancel() })
                }
            }
            listener.start(queue: .global())
            _ = ready.wait(timeout: .now() + 2)
            port = listener.port!.rawValue
        }
        deinit { listener.cancel() }
    }

    private func refresh(_ source: BlacklistSource) -> Result<Int, Error> {
        let ex = expectation(description: "refresh")
        var out: Result<Int, Error>!
        BlacklistManager.shared.refresh(source: source) { r in out = r; ex.fulfill() }
        wait(for: [ex], timeout: 10)
        return out
    }

    private func http(_ status: String, _ body: String) -> String {
        "HTTP/1.1 \(status)\r\nContent-Type: text/html\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
    }

    func testErrorStatusIsAFailure() throws {
        let server = try OneShotServer(response: http("404 Not Found", "<html>not.here.example</html>"))
        let source = BlacklistSource(name: "t404", url: "http://127.0.0.1:\(server.port)/list",
                                     category: .custom, format: .plainDomains)
        guard case .failure(let e) = refresh(source) else { return XCTFail("404 counted as success") }
        XCTAssertEqual(e as? BlacklistManager.BLError, .httpStatus(404))
        XCTAssertNil(BlacklistManager.shared.lookup(host: "not.here.example", enabledSources: [source]))
    }

    func testPageWithoutEntriesIsAFailure() throws {
        let server = try OneShotServer(response: http("200 OK", "<html><body>Captive portal</body></html>"))
        let source = BlacklistSource(name: "tportal", url: "http://127.0.0.1:\(server.port)/list",
                                     category: .custom, format: .plainDomains)
        guard case .failure(let e) = refresh(source) else { return XCTFail("empty page counted as success") }
        XCTAssertEqual(e as? BlacklistManager.BLError, .noEntries)
    }

    func testValidListLoads() throws {
        let server = try OneShotServer(response: http("200 OK", "evil-feed-test.example\nbad-feed-test.example\n"))
        let source = BlacklistSource(name: "tok", url: "http://127.0.0.1:\(server.port)/list",
                                     category: .custom, format: .plainDomains)
        guard case .success(let n) = refresh(source) else { return XCTFail("valid list failed") }
        XCTAssertEqual(n, 2)
        XCTAssertNotNil(BlacklistManager.shared.lookup(host: "evil-feed-test.example", enabledSources: [source]))
    }
}
