import XCTest
@testable import proxymate

final class BeaconingTests: XCTestCase {

    func testSettingsDefaults() {
        let s = BeaconingSettings()
        XCTAssertFalse(s.enabled)
        XCTAssertEqual(s.minConsecutive, 5)
        XCTAssertEqual(s.jitterTolerancePercent, 20)
        XCTAssertEqual(s.minIntervalSeconds, 5)
        XCTAssertEqual(s.maxIntervalSeconds, 3600)
    }

    func testDetectionModelFields() {
        let d = BeaconingDetector.Detection(host: "evil.com", path: "/beacon",
                                             intervalSeconds: 30, consecutiveCount: 5)
        XCTAssertEqual(d.host, "evil.com")
        XCTAssertEqual(d.path, "/beacon")
        XCTAssertEqual(d.intervalSeconds, 30)
        XCTAssertEqual(d.consecutiveCount, 5)
    }

    func testDisabledReturnsNil() {
        let detector = BeaconingDetector()
        detector.configure(BeaconingSettings(enabled: false))
        for _ in 0..<100 {
            XCTAssertNil(detector.record(host: "x.com", path: "/"))
        }
    }

    /// With action Block, every beacon after the threshold must be reported,
    /// not only the first: the detector used to return nil once it had alerted.
    func testEveryBeaconAfterTheThresholdIsReportedButAlertedOnce() {
        let d = BeaconingDetector.shared
        var s = BeaconingSettings(); s.enabled = true; s.minConsecutive = 3; s.minIntervalSeconds = 5
        d.configure(s)
        d.reset()
        let host = "beacon-\(UUID().uuidString).test"
        let t0 = Date()
        var detections: [BeaconingDetector.Detection] = []
        for i in 0..<10 {
            if let det = d.record(host: host, path: "/c2", now: t0.addingTimeInterval(Double(i) * 30)) {
                detections.append(det)
            }
        }
        XCTAssertGreaterThanOrEqual(detections.count, 5, "beacons after the first detection were let through")
        XCTAssertEqual(detections.filter { $0.firstAlert }.count, 1, "the alert should be raised once")
    }
}
