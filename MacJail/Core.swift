import SwiftUI
import AppKit
import Combine
import Foundation
import UserNotifications

// MARK: - Models

struct Blocklist: Codable {
    var appBundleIDs: [String]
    var domains: [String]
    
    init(appBundleIDs: [String] = [], domains: [String] = []) {
        self.appBundleIDs = Array(Set(appBundleIDs)).sorted()
        self.domains = Array(Set(domains.map { $0.lowercased() })).sorted()
    }
}

// MARK: - Persistence

final class BlocklistStore: ObservableObject {
    @Published private(set) var blocklist: Blocklist = Blocklist()
    private let fileURL: URL
    private var cancellables = Set<AnyCancellable>()
    
    init() {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let dir = appSupport.appendingPathComponent("MacJail", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        self.fileURL = dir.appendingPathComponent("blocklist.json")
        load()
        
        // Auto-save on changes
        $blocklist
            .debounce(for: .milliseconds(500), scheduler: DispatchQueue.main)
            .sink { [weak self] _ in self?.save() }
            .store(in: &cancellables)
    }
    
    func load() {
        guard let data = try? Data(contentsOf: fileURL) else { return }
        if let decoded = try? JSONDecoder().decode(Blocklist.self, from: data) {
            self.blocklist = decoded
        }
    }
    
    func save() {
        do {
            let data = try JSONEncoder().encode(blocklist)
            try data.write(to: fileURL, options: [.atomic])
        } catch {
            NSLog("Failed to save blocklist: \(error)")
        }
    }
    
    // Apps
    
    func addAppBundleID(_ bundleID: String) {
        var ids = Set(blocklist.appBundleIDs)
        ids.insert(bundleID)
        blocklist = Blocklist(appBundleIDs: Array(ids), domains: blocklist.domains)
    }
    
    func removeAppBundleID(_ bundleID: String) {
        var ids = Set(blocklist.appBundleIDs)
        ids.remove(bundleID)
        blocklist = Blocklist(appBundleIDs: Array(ids), domains: blocklist.domains)
    }
    
    func addAppFromBundleURL(_ url: URL) throws {
        // Expecting .../Something.app
        guard url.pathExtension == "app" else {
            throw NSError(domain: "MacJail", code: 1, userInfo: [NSLocalizedDescriptionKey: "Please select a .app bundle"])
        }
        let bundle = Bundle(url: url)
        let bundleID = bundle?.bundleIdentifier
        if let id = bundleID {
            addAppBundleID(id)
        } else {
            // Fallback: read Info.plist directly
            let infoURL = url.appendingPathComponent("Contents/Info.plist")
            let data = try Data(contentsOf: infoURL)
            if let dict = try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
               let id = dict["CFBundleIdentifier"] as? String {
                addAppBundleID(id)
            } else {
                throw NSError(domain: "MacJail", code: 2, userInfo: [NSLocalizedDescriptionKey: "Could not read CFBundleIdentifier from app bundle"])
            }
        }
    }
    
    // Domains
    
    func addDomain(_ domainRaw: String) {
        let d = normalizedDomain(domainRaw)
        guard let d else { return }
        var ds = Set(blocklist.domains)
        ds.insert(d)
        blocklist = Blocklist(appBundleIDs: blocklist.appBundleIDs, domains: Array(ds))
    }
    
    func removeDomain(_ domain: String) {
        let d = domain.lowercased()
        var ds = Set(blocklist.domains)
        ds.remove(d)
        blocklist = Blocklist(appBundleIDs: blocklist.appBundleIDs, domains: Array(ds))
    }
    
    private func normalizedDomain(_ input: String) -> String? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return nil }
        // Strip protocol and path
        var cleaned = trimmed
            .replacingOccurrences(of: "^https?://", with: "", options: .regularExpression)
        if let slash = cleaned.firstIndex(of: "/") {
            cleaned = String(cleaned[..<slash])
        }
        // Remove leading dot
        while cleaned.hasPrefix(".") {
            cleaned.removeFirst()
        }
        // Basic validation: must contain at least one dot and only allowed chars
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789-.")
        if cleaned.rangeOfCharacter(from: allowed.inverted) != nil { return nil }
        if !cleaned.contains(".") { return nil }
        return cleaned
    }
    
    // Access
    
    var appIDs: Set<String> { Set(blocklist.appBundleIDs) }
    var domains: [String] { blocklist.domains }
}

// MARK: - AppleScript Helper (Privilege Escalation via osascript)

enum AppleScriptError: Error, LocalizedError {
    case executionFailed(String)
    var errorDescription: String? {
        switch self {
        case .executionFailed(let msg): return msg
        }
    }
}

/// Runs a privileged shell command using NSAppleScript so the Automation prompt
/// attributes correctly to this app (more reliable than spawning `osascript`).
enum AppleScriptHelper {
    static func runPrivilegedShell(_ shell: String, prompt: String = "MacJail needs administrator privileges to update the system hosts file for website blocking.") throws -> String {
        // Wrap the shell in /bin/sh -c '...'
        let quoted = shellQuoteForSh(shell)
        let command = "/bin/sh -c \(quoted)"
        let escaped = command
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let escapedPrompt = prompt
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        
        let source = """
        do shell script "\(escaped)" with administrator privileges with prompt "\(escapedPrompt)"
        """
        
        // Compile AppleScript once
        let compileScript: () throws -> NSAppleScript = {
            guard let script = NSAppleScript(source: source) else {
                throw AppleScriptError.executionFailed("Failed to compile AppleScript.")
            }
            return script
        }
        
        // Execute while temporarily switching activation policy to .regular so SecurityAgent can present UI reliably.
        let runWithActivation: () throws -> String = {
            let script = try compileScript()
            let originalPolicy = NSApp.activationPolicy()
            defer { NSApp.setActivationPolicy(originalPolicy) }
            if originalPolicy != .regular {
                NSApp.setActivationPolicy(.regular)
            }
            NSApp.activate(ignoringOtherApps: true)
            
            var errorDict: NSDictionary?
            let output = script.executeAndReturnError(&errorDict)
            if let errorDict = errorDict {
                let msg = (errorDict[NSAppleScript.errorMessage] as? String) ?? "Unknown AppleScript error"
                let num = (errorDict[NSAppleScript.errorNumber] as? Int) ?? 0
                throw AppleScriptError.executionFailed("\(msg) (code \(num))")
            }
            return output.stringValue ?? ""
        }
        
        if Thread.isMainThread {
            return try runWithActivation()
        } else {
            var result: Result<String, Error>!
            let sem = DispatchSemaphore(value: 0)
            DispatchQueue.main.async {
                do {
                    result = .success(try runWithActivation())
                } catch {
                    result = .failure(error)
                }
                sem.signal()
            }
            sem.wait()
            switch result! {
            case .success(let s): return s
            case .failure(let e): throw e
            }
        }
    }
    
    // Build a single-quoted string safe for /bin/sh -c '...'
    private static func shellQuoteForSh(_ s: String) -> String {
        let replaced = s.replacingOccurrences(of: "'", with: "'\"'\"'")
        return "'\(replaced)'"
    }
}

// MARK: - Hosts File Blocker

final class HostsBlocker {
    private let markerBegin = "# MacJail BEGIN"
    private let markerEnd = "# MacJail END"
    private let sectionURL: URL
    
    // Common DNS-over-HTTPS (DoH) endpoints to harden host-based blocking when enabled
    // Note: This list is not exhaustive; it targets popular providers.
    static let dohEndpoints: [String] = [
        "dns.google",
        "dns.google.com",
        "cloudflare-dns.com",
        "one.one.one.one",
        "mozilla.cloudflare-dns.com",
        "dns.nextdns.io",
        "dns.quad9.net",
        "doh.opendns.com",
        "doh.cleanbrowsing.org",
        "dns.adguard.com",
        "family.adguard-dns.com"
    ]
    
    init() {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let dir = appSupport.appendingPathComponent("MacJail", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        self.sectionURL = dir.appendingPathComponent("hosts_section.txt")
    }
    
    func apply(domains: [String]) throws {
        // Expand domains for common subdomains (www, m) and brand-specific families (e.g., YouTube)
        let expanded = expandDomains(domains)
        // Write the hosts section to a file in our container to avoid complex quoting in AppleScript
        let section = buildHostsSection(domains: expanded)
        try section.write(to: sectionURL, atomically: true, encoding: .utf8)
        let sectionPathQuoted = shellQuote(sectionURL.path)
        
        let script = """
        set -e
        if [ ! -f /etc/hosts.macjail.bak ]; then
          cp /etc/hosts /etc/hosts.macjail.bak
        fi
        tmpfile=$(mktemp)
        sed '/^# MacJail BEGIN$/,/^# MacJail END$/d' /etc/hosts > "$tmpfile"
        mv "$tmpfile" /etc/hosts
        cat \(sectionPathQuoted) >> /etc/hosts
        sudo /usr/bin/dscacheutil -flushcache || true
        sudo /usr/bin/killall -HUP mDNSResponder || true
        """
        _ = try AppleScriptHelper.runPrivilegedShell(script)
    }
    
    func remove() throws {
        let script = """
        set -e
        tmpfile=$(mktemp)
        sed '/^# MacJail BEGIN$/,/^# MacJail END$/d' /etc/hosts > "$tmpfile"
        mv "$tmpfile" /etc/hosts
        
        sudo /usr/bin/dscacheutil -flushcache || true
        sudo /usr/bin/killall -HUP mDNSResponder || true
        """
        _ = try AppleScriptHelper.runPrivilegedShell(script)
    }
    
    private func buildHostsSection(domains: [String]) -> String {
        var lines: [String] = []
        lines.append(markerBegin)
        lines.append("# Added: \(ISO8601DateFormatter().string(from: Date()))")
        let uniq = Array(Set(domains.map { $0.lowercased() })).sorted()
        for d in uniq {
            // IPv4 blackhole
            lines.append("0.0.0.0 \(d)")
            // IPv6 blackhole as well (some stacks will use AAAA records)
            lines.append("::1 \(d)")
            if !d.hasPrefix("www.") {
                lines.append("0.0.0.0 www.\(d)")
                lines.append("::1 www.\(d)")
            }
            if !d.hasPrefix("m.") {
                lines.append("0.0.0.0 m.\(d)")
                lines.append("::1 m.\(d)")
            }
        }
        lines.append(markerEnd)
        return lines.joined(separator: "\n")
    }
    
    private func shellQuote(_ path: String) -> String {
        // Wrap in single quotes and escape any embedded single quotes safely
        let escaped = path.replacingOccurrences(of: "'", with: "'\"'\"'")
        return "'\(escaped)'"
    }
    
    // Expand a list of domains to include common subdomains and known families for popular sites
    private func expandDomains(_ input: [String]) -> [String] {
        var out = Set(input.map { $0.lowercased() })
        // Generic expansions
        for d in input {
            let dl = d.lowercased()
            out.insert(dl)
            out.insert("www.\(dl)")
            out.insert("m.\(dl)")
        }
        // YouTube and related CDNs
        if out.contains("youtube.com") || out.contains("www.youtube.com") || out.contains("youtu.be") {
            out.formUnion([
                "youtube.com",
                "www.youtube.com",
                "m.youtube.com",
                "youtu.be",
                "www.youtube-nocookie.com",
                "youtubei.googleapis.com",
                "ytimg.com",
                "i.ytimg.com",
                "s.ytimg.com",
                "googlevideo.com",
                "gvt1.com",
                "gvt2.com",
                "ggpht.com",
                "yt3.ggpht.com"
            ])
        }
        return Array(out)
    }
}

// MARK: - App Polling Blocker

final class AppBlocker {
    private var timer: DispatchSourceTimer?
    private var blocked: Set<String> = []
    private let queue = DispatchQueue(label: "macjail.appblocker", qos: .userInitiated)
    
    func start(blockedBundleIDs: Set<String>, interval: TimeInterval = 1.5) {
        stop()
        blocked = blockedBundleIDs
        guard !blocked.isEmpty else { return }
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now(), repeating: interval)
        t.setEventHandler { [weak self] in
            self?.tick()
        }
        timer = t
        t.resume()
    }
    
    func update(blockedBundleIDs: Set<String>) {
        blocked = blockedBundleIDs
    }
    
    func stop() {
        timer?.cancel()
        timer = nil
    }
    
    private func tick() {
        guard !blocked.isEmpty else { return }
        let running = NSWorkspace.shared.runningApplications
        for app in running {
            guard let id = app.bundleIdentifier else { continue }
            if blocked.contains(id) {
                let name = app.localizedName ?? "Unknown"
                NSLog("MacJail: terminating blocked app: \(name) (\(id))")
                app.terminate()
                // In next cycle, if still running, force terminate
                DispatchQueue.global().asyncAfter(deadline: .now() + 0.7) {
                    if !app.isTerminated {
                        _ = app.forceTerminate()
                    }
                }
            }
        }
    }
}

// MARK: - Timers

enum SessionMode: String, Codable, CaseIterable {
    case standard
    case pomodoro
}

enum SessionStatus: String, Codable {
    case idle
    case runningFocus
    case paused
    case breakShort
    case breakLong
}

final class TimerEngine {
    private var timer: DispatchSourceTimer?
    private(set) var remaining: Int = 0
    var onTick: ((Int) -> Void)?
    var onComplete: (() -> Void)?
    
    func start(seconds: Int) {
        stop()
        remaining = max(0, seconds)
        guard remaining > 0 else {
            onComplete?()
            return
        }
        let t = DispatchSource.makeTimerSource(queue: .global(qos: .userInitiated))
        t.schedule(deadline: .now() + 1, repeating: 1)
        t.setEventHandler { [weak self] in
            guard let self else { return }
            self.remaining -= 1
            DispatchQueue.main.async {
                self.onTick?(self.remaining)
            }
            if self.remaining <= 0 {
                self.stop()
                DispatchQueue.main.async { self.onComplete?() }
            }
        }
        timer = t
        t.resume()
        DispatchQueue.main.async { self.onTick?(self.remaining) }
    }
    
    func pause() {
        timer?.suspendIfRunning()
    }
    
    func resume() {
        timer?.resumeIfSuspended()
    }
    
    func stop() {
        if let t = timer {
            if t.isCancelled == false {
                t.cancel()
            }
        }
        timer = nil
    }
}

private extension DispatchSourceTimer {
    func suspendIfRunning() {
        // naive safeguard: DispatchSourceTimer has no public state; attempt suspend
        self.suspend()
    }
    func resumeIfSuspended() {
        self.resume()
    }
}

struct PomodoroConfig: Codable {
    var focusMinutes: Int = 25
    var shortBreakMinutes: Int = 5
    var longBreakMinutes: Int = 15
    var cyclesBeforeLongBreak: Int = 4
}

final class PomodoroEngine {
    enum Phase {
        case focus(Int)      // remaining seconds
        case shortBreak(Int)
        case longBreak(Int)
        case idle
    }
    
    private var timer: DispatchSourceTimer?
    private var phaseIndex: Int = 0
    private var cycleCount: Int = 0
    private var cfg: PomodoroConfig = PomodoroConfig()
    
    var onPhaseChange: ((SessionStatus, Int) -> Void)? // status and remaining seconds
    var onSequenceComplete: (() -> Void)?
    
    func start(config: PomodoroConfig) {
        stop()
        cfg = config
        cycleCount = 0
        phaseIndex = 0
        startFocus()
    }
    
    func pause() {
        timer?.suspendIfRunning()
    }
    
    func resume() {
        timer?.resumeIfSuspended()
    }
    
    func stop() {
        if let t = timer, t.isCancelled == false {
            t.cancel()
        }
        timer = nil
    }
    
    // MARK: phases
    
    private func startFocus() {
        startPhase(totalSeconds: cfg.focusMinutes * 60, status: .runningFocus) { [weak self] in
            guard let self else { return }
            self.cycleCount += 1
            if self.cycleCount % self.cfg.cyclesBeforeLongBreak == 0 {
                self.startLongBreak()
            } else {
                self.startShortBreak()
            }
        }
    }
    
    private func startShortBreak() {
        startPhase(totalSeconds: cfg.shortBreakMinutes * 60, status: .breakShort) { [weak self] in
            self?.startFocus()
        }
    }
    
    private func startLongBreak() {
        startPhase(totalSeconds: cfg.longBreakMinutes * 60, status: .breakLong) { [weak self] in
            self?.startFocus()
        }
    }
    
    private func startPhase(totalSeconds: Int, status: SessionStatus, completion: @escaping () -> Void) {
        var remaining = totalSeconds
        DispatchQueue.main.async { self.onPhaseChange?(status, remaining) }
        
        let t = DispatchSource.makeTimerSource(queue: .global(qos: .userInitiated))
        t.schedule(deadline: .now() + 1, repeating: 1)
        t.setEventHandler { [weak self] in
            guard let self else { return }
            remaining -= 1
            DispatchQueue.main.async { self.onPhaseChange?(status, remaining) }
            if remaining <= 0 {
                self.stop()
                DispatchQueue.main.async { completion() }
            }
        }
        timer = t
        t.resume()
    }
}

// MARK: - Notifications

final class NotificationsService: NSObject, UNUserNotificationCenterDelegate {
    func requestAuthorization() {
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.requestAuthorization(options: [.alert, .sound, .badge]) { granted, err in
            if let err { NSLog("Notification permission error: \(err.localizedDescription)") }
            NSLog("Notifications granted: \(granted)")
        }
    }
    
    func notify(title: String, body: String) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request) { err in
            if let err { NSLog("Failed to schedule notification: \(err.localizedDescription)") }
        }
    }
    
    // Foreground display
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        return [.banner, .sound]
    }
}

// MARK: - App State

final class AppState: ObservableObject {
    // Published UI state
    @Published var mode: SessionMode = .standard
    @Published var status: SessionStatus = .idle
    @Published var remainingSeconds: Int = 0
    @AppStorage("hardenWebBlocking") var hardenWebBlocking: Bool = false
    
    // Standard mode duration
    @Published var standardHours: Int = 1
    @Published var standardMinutes: Int = 0
    
    // Pomodoro config
    @Published var pomodoro: PomodoroConfig = PomodoroConfig()
    
    // Blocklists
    @Published var blockedAppBundleIDs: [String] = []
    @Published var blockedDomains: [String] = []
    
    // Services
    let blocklistStore = BlocklistStore()
    private let appBlocker = AppBlocker()
    private let hostsBlocker = HostsBlocker()
    private let timerEngine = TimerEngine()
    private let pomodoroEngine = PomodoroEngine()
    private let notifications = NotificationsService()
    private let browserTabGuard = BrowserTabGuard()
    
    init() {
        // Seed from store
        blockedAppBundleIDs = blocklistStore.blocklist.appBundleIDs
        blockedDomains = blocklistStore.blocklist.domains
        
        // Observe store changes
        blocklistStore.$blocklist
            .receive(on: DispatchQueue.main)
            .sink { [weak self] bl in
                self?.blockedAppBundleIDs = bl.appBundleIDs
                self?.blockedDomains = bl.domains
                self?.appBlocker.update(blockedBundleIDs: Set(bl.appBundleIDs))
            }
            .store(in: &cancellables)
        
        // Timer callbacks
        timerEngine.onTick = { [weak self] sec in
            self?.remainingSeconds = max(0, sec)
        }
        timerEngine.onComplete = { [weak self] in
            self?.endSession()
        }
        
        pomodoroEngine.onPhaseChange = { [weak self] status, remaining in
            guard let self else { return }
            self.status = status
            self.remainingSeconds = max(0, remaining)
            switch status {
            case .runningFocus:
                self.applyBlockingForFocus()
                self.notifications.notify(title: "Focus started", body: "Stay on task.")
            case .breakShort:
                self.clearBlockingForBreak()
                self.notifications.notify(title: "Short break", body: "Rest a bit.")
            case .breakLong:
                self.clearBlockingForBreak()
                self.notifications.notify(title: "Long break", body: "Take a longer rest.")
            case .paused, .idle:
                break
            }
        }
        
        notifications.requestAuthorization()
        
        // Ensure cleanup on app quit
        NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification, object: nil, queue: .main) { [weak self] _ in
            self?.clearBlockingForBreak()
        }
    }
    
    // MARK: Session controls
    
    func start() {
        guard status == .idle else { return }
        switch mode {
        case .standard:
            let sec = standardHours * 3600 + standardMinutes * 60
            guard sec > 0 else { return }
            status = .runningFocus
            remainingSeconds = sec
            applyBlockingForFocus()
            notifications.notify(title: "Focus started", body: "MacJail is active.")
            timerEngine.start(seconds: sec)
        case .pomodoro:
            status = .runningFocus
            applyBlockingForFocus()
            notifications.notify(title: "Focus started", body: "MacJail Pomodoro is active.")
            pomodoroEngine.start(config: pomodoro)
        }
    }
    
    func pause() {
        guard status == .runningFocus || status == .breakShort || status == .breakLong else { return }
        status = .paused
        switch mode {
        case .standard:
            timerEngine.pause()
        case .pomodoro:
            pomodoroEngine.pause()
        }
        // Pausing disables all blocking
        clearBlockingForBreak()
    }
    
    func resume() {
        guard status == .paused else { return }
        switch mode {
        case .standard:
            status = .runningFocus
            timerEngine.resume()
            applyBlockingForFocus()
        case .pomodoro:
            // Resume preserves current phase; if we were in a break phase when paused, keep it unblocked
            // For simplicity, re-apply focus blocking only when status is runningFocus
            // Here we resume the underlying engine which will tick and call onPhaseChange accordingly
            pomodoroEngine.resume()
            // onPhaseChange will apply or clear blocking appropriately
        }
    }
    
    func stop() {
        switch mode {
        case .standard:
            timerEngine.stop()
        case .pomodoro:
            pomodoroEngine.stop()
        }
        endSession()
    }
    
    // MARK: Blocking
    
    private func applyBlockingForFocus() {
        // App blocking (polling)
        appBlocker.start(blockedBundleIDs: Set(blockedAppBundleIDs))
        // Hosts blocking (privileged)
        do {
            let base = blockedDomains
            let hardened = hardenWebBlocking ? (base + HostsBlocker.dohEndpoints) : base
            try hostsBlocker.apply(domains: hardened)
            browserTabGuard.start(domains: hardened)
        } catch {
            NSLog("Failed to apply hosts blocking: \(error.localizedDescription)")
        }
    }
    
    private func clearBlockingForBreak() {
        appBlocker.stop()
        browserTabGuard.stop()
        do {
            try hostsBlocker.remove()
        } catch {
            NSLog("Failed to clear hosts blocking: \(error.localizedDescription)")
        }
    }
    
    private func endSession() {
        status = .idle
        remainingSeconds = 0
        clearBlockingForBreak()
        notifications.notify(title: "Session complete", body: "MacJail unblocked.")
    }
    
    // MARK: Blocklist operations (proxies)
    
    func addApps(fromURLs urls: [URL]) {
        for url in urls {
            do { try blocklistStore.addAppFromBundleURL(url) }
            catch { NSLog("Failed to add app: \(error.localizedDescription)") }
        }
    }
    
    func removeApp(bundleID: String) {
        blocklistStore.removeAppBundleID(bundleID)
    }
    
    func addDomain(_ domain: String) {
        blocklistStore.addDomain(domain)
    }
    
    func removeDomain(_ domain: String) {
        blocklistStore.removeDomain(domain)
    }
    
    // MARK: Helpers
    
    func formattedRemaining() -> String {
        let sec = max(0, remainingSeconds)
        let h = sec / 3600
        let m = (sec % 3600) / 60
        let s = sec % 60
        if h > 0 {
            return String(format: "%02d:%02d:%02d", h, m, s)
        } else {
            return String(format: "%02d:%02d", m, s)
        }
    }
    
    private var cancellables = Set<AnyCancellable>()
}
// MARK: - Browser Tab Guard (optional Safari/Chrome/Brave/Edge tab closer)

final class BrowserTabGuard {
    private var timer: DispatchSourceTimer?
    private var domains: [String] = []
    private let queue = DispatchQueue(label: "macjail.browsertabguard", qos: .utility)

    func start(domains: [String], interval: TimeInterval = 5.0) {
        stop()
        // Deduplicate and ignore empties
        let uniq = Array(Set(domains.compactMap { d in
            let t = d.trimmingCharacters(in: .whitespacesAndNewlines)
            return t.isEmpty ? nil : t.lowercased()
        })).sorted()
        self.domains = uniq
        guard !self.domains.isEmpty else { return }

        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 2.0, repeating: interval)
        t.setEventHandler { [weak self] in
            self?.tick()
        }
        timer = t
        t.resume()
    }

    func stop() {
        timer?.cancel()
        timer = nil
    }

    private func tick() {
        guard !domains.isEmpty else { return }
        // Attempt to close tabs in popular browsers
        let targets = ["Safari", "Google Chrome", "Brave Browser", "Microsoft Edge"]
        for app in targets {
            guard let script = buildScript(for: app, domains: domains) else { continue }
            var err: NSDictionary?
            _ = script.executeAndReturnError(&err)
            // If Automation permission is denied, this will error; we ignore silently.
        }
    }

    private func buildScript(for app: String, domains: [String]) -> NSAppleScript? {
        let conditions = domains.map { d in
            let escaped = d.replacingOccurrences(of: "\"", with: "\\\"")
            return "u contains \"\(escaped)\""
        }.joined(separator: " or ")
        guard !conditions.isEmpty else { return nil }

        let code = """
        tell application "\(app)"
            if it is running then
                try
                    repeat with w in windows
                        try
                            repeat with t in tabs of w
                                try
                                    set u to URL of t
                                    if u is not missing value and (\(conditions)) then
                                        close t
                                    end if
                                end try
                            end repeat
                        end try
                    end repeat
                end try
            end if
        end tell
        """
        return NSAppleScript(source: code)
    }
}