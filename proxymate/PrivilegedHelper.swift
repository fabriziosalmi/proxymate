//
//  PrivilegedHelper.swift
//  proxymate
//
//  Runs shell scripts as root for privileged operations (networksetup,
//  security add-trusted-cert, etc.). Uses `osascript do shell script …
//  with administrator privileges` which is the only path that reliably
//  works on macOS 26 (Tahoe) — AuthorizationExecuteWithPrivileges has
//  been fully removed/no-op since 15+ and silently fails.
//
//  The OS caches admin authorization for ~5 minutes across invocations,
//  so back-to-back privileged calls don't re-prompt.
//

import Foundation
import Security

enum PrivilegedHelperError: LocalizedError {
    case authorizationDenied
    case authorizationCancelled
    case authorizationFailed(OSStatus)
    case executionFailed(Int32)
    case outputError(String)

    var errorDescription: String? {
        switch self {
        case .authorizationDenied:
            return "Authorization denied"
        case .authorizationCancelled:
            return "Authorization cancelled by user"
        case .authorizationFailed(let s):
            return "Authorization failed (OSStatus \(s))"
        case .executionFailed(let s):
            return "Privileged execution failed (exit \(s))"
        case .outputError(let msg):
            return msg
        }
    }
}

nonisolated final class PrivilegedHelper: @unchecked Sendable {

    static let shared = PrivilegedHelper()

    private let lock = NSLock()
    private var hasAuthorizedOnce = false

    // MARK: - Public API

    /// No-op on macOS 26+: there's nothing to pre-authorize because we
    /// invoke `osascript` per-call. The OS caches auth itself for ~5min.
    /// Kept for API compatibility with existing call sites.
    func ensureAuthorized() throws { /* noop */ }

    /// Runs a shell script as the current user, without a prompt. An admin
    /// user may change network proxy settings with `networksetup` this way;
    /// callers check the result and fall back to `runAsRoot` when it did not
    /// take (a standard user, or a policy that requires root).
    /// Returns the script's standard output.
    @discardableResult
    func runAsUser(_ script: String) -> String {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/bash")
        proc.arguments = ["-c", script]
        let out = Pipe()
        proc.standardOutput = out
        proc.standardError = FileHandle.nullDevice
        guard (try? proc.run()) != nil else { return "" }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        return String(data: data, encoding: .utf8) ?? ""
    }

    /// Runs a shell script as root via `osascript do shell script`.
    /// Blocks the calling thread until the script finishes.
    ///
    /// Presents the native macOS admin password/TouchID dialog on first call;
    /// subsequent calls within the OS auth window (~5min) run without UI.
    /// osascript arguments that run `script` with bash, as root when
    /// `privileged`. The script travels as an argument and AppleScript's
    /// `quoted form of` quotes it, so nothing is written to disk: the old
    /// temp file stayed user-writable while the password prompt was open,
    /// and anything that replaced it ran as root.
    static func osascriptArguments(for script: String, privileged: Bool) -> [String] {
        let body = "set -o pipefail\n" + script + "\n"
        let run = "do shell script \"/bin/bash -c \" & quoted form of (item 1 of argv)"
            + (privileged ? " with administrator privileges" : "")
        return ["-e", "on run argv", "-e", run, "-e", "end run", body]
    }

    func runAsRoot(_ script: String) throws {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        proc.arguments = Self.osascriptArguments(for: script, privileged: true)

        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        do {
            try proc.run()
        } catch {
            throw PrivilegedHelperError.authorizationFailed(errSecInternalError)
        }
        proc.waitUntilExit()

        let stdoutStr = String(
            data: outPipe.fileHandleForReading.readDataToEndOfFile(),
            encoding: .utf8) ?? ""
        let stderrStr = String(
            data: errPipe.fileHandleForReading.readDataToEndOfFile(),
            encoding: .utf8) ?? ""

        if proc.terminationStatus != 0 {
            // AppleScript error -128 == user cancelled the auth prompt.
            if stderrStr.contains("(-128)") || stderrStr.lowercased().contains("user canceled") {
                throw PrivilegedHelperError.authorizationCancelled
            }
            let msg = stderrStr.trimmingCharacters(in: .whitespacesAndNewlines)
            if !msg.isEmpty {
                throw PrivilegedHelperError.outputError(msg)
            }
            throw PrivilegedHelperError.executionFailed(proc.terminationStatus)
        }

        // `networksetup` writes soft errors to stdout without exiting non-zero.
        let combined = stdoutStr + stderrStr
        if combined.lowercased().contains("** error") {
            throw PrivilegedHelperError.outputError(
                combined.trimmingCharacters(in: .whitespacesAndNewlines))
        }

        lock.lock()
        hasAuthorizedOnce = true
        lock.unlock()
    }

    /// Clears our "has authorized once" hint. The OS auth cache is not
    /// user-controllable; this only affects UI state.
    func deauthorize() {
        lock.lock()
        defer { lock.unlock() }
        hasAuthorizedOnce = false
    }

    /// Best-effort indicator of whether we've successfully run a privileged
    /// command in this session. Not authoritative (the OS auth window may
    /// have expired independently).
    var isAuthorized: Bool {
        lock.lock()
        defer { lock.unlock() }
        return hasAuthorizedOnce
    }

}
