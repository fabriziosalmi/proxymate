//
//  StatsTimeSeries.swift
//  proxymate
//
//  Rolling time series for the Stats chart: requests allowed and blocked
//  in 10-second buckets over the last 10 minutes. Updated by AppState on
//  each event and cleared at every Enable.
//

import Foundation
import Combine

@MainActor
final class StatsTimeSeries: ObservableObject {

    struct DataPoint: Identifiable {
        let id = UUID()
        let timestamp: Date
        let allowed: Int
        let blocked: Int
    }

    @Published var points: [DataPoint] = []
    static let bucketSeconds: TimeInterval = 10
    static let maxPoints = 60  // 60 x 10 s = 10 minutes
    static var window: TimeInterval { bucketSeconds * Double(maxPoints) }

    private var allowedThisSecond: Int = 0
    private var blockedThisSecond: Int = 0
    private var timer: Timer?

    init() {
        seed()
        timer = Timer.scheduledTimer(withTimeInterval: Self.bucketSeconds, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.tick()
            }
        }
    }

    deinit {
        timer?.invalidate()
    }

    func recordAllowed() { allowedThisSecond += 1 }
    func recordBlocked() { blockedThisSecond += 1 }

    /// Empties the chart, for a new Enable.
    func reset() {
        allowedThisSecond = 0
        blockedThisSecond = 0
        seed()
    }

    private func seed() {
        let now = Date()
        points = (0..<Self.maxPoints).reversed().map {
            DataPoint(timestamp: now.addingTimeInterval(-Double($0) * Self.bucketSeconds),
                      allowed: 0, blocked: 0)
        }
    }

    private func tick() {
        let point = DataPoint(
            timestamp: Date(),
            allowed: allowedThisSecond,
            blocked: blockedThisSecond
        )
        points.append(point)
        if points.count > Self.maxPoints {
            points.removeFirst(points.count - Self.maxPoints)
        }
        allowedThisSecond = 0
        blockedThisSecond = 0
    }
}
