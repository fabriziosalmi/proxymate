//
//  CopyButton.swift
//  proxymate
//
//  One way to copy a value anywhere in the UI: a tiny icon next to it that
//  shows while the pointer is over the row and turns into a green check for
//  a moment after the copy. Text selection is not relied on: in the floating
//  panel it did not work reliably. Rows that had a Copy context menu keep it.
//

import AppKit
import SwiftUI

enum Clipboard {
    @MainActor static func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}

extension LogEntry {
    /// One log line as copied: local date and time, level, message.
    nonisolated func copyLine(timeZone: TimeZone = .current) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = timeZone
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return "\(f.string(from: timestamp)) \(level.rawValue.uppercased()) \(message)"
    }

    /// Several log lines as copied, oldest first, one per line.
    nonisolated static func copyText(_ entries: [LogEntry], timeZone: TimeZone = .current) -> String {
        entries.sorted { $0.timestamp < $1.timestamp }
            .map { $0.copyLine(timeZone: timeZone) }
            .joined(separator: "\n")
    }
}

struct CopyButton: View {
    let value: String
    var label: String = "Copy"
    @State private var copied = false

    var body: some View {
        Button {
            Clipboard.copy(value)
            copied = true
            Task { @MainActor in
                try? await Task.sleep(for: .seconds(1.2))
                copied = false
            }
        } label: {
            Image(systemName: copied ? "checkmark" : "doc.on.doc")
                .font(.system(size: 9, weight: .medium))
                .foregroundStyle(copied ? Color.green : Color.secondary)
                .frame(width: 14, height: 14)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(copied ? "Copied" : label)
        .accessibilityLabel(label)
    }
}

/// Puts a CopyButton right after the content, visible while the pointer is
/// over it. The button keeps its space when hidden, so nothing moves.
struct CopyOnHover: ViewModifier {
    let value: String
    let label: String
    @State private var hovering = false

    func body(content: Content) -> some View {
        HStack(spacing: 4) {
            content
            CopyButton(value: value, label: label)
                .opacity(hovering ? 1 : 0)
        }
        .onHover { hovering = $0 }
    }
}

extension View {
    func copyable(_ value: String, label: String = "Copy") -> some View {
        modifier(CopyOnHover(value: value, label: label))
    }
}
