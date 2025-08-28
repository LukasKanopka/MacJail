import SwiftUI

struct MenuBarView: View {
    @EnvironmentObject var app: AppState
    @Environment(\.openWindow) private var openWindow
    
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Mode selector
            Picker("Mode", selection: $app.mode) {
                Text("Standard").tag(SessionMode.standard)
                Text("Pomodoro").tag(SessionMode.pomodoro)
            }
            .pickerStyle(.segmented)
            
            // Config section
            Group {
                switch app.mode {
                case .standard:
                    HStack {
                        Stepper(value: $app.standardHours, in: 0...12) {
                            Text("Hours: \(app.standardHours)")
                        }
                    }
                    HStack {
                        Stepper(value: $app.standardMinutes, in: 0...59) {
                            Text("Minutes: \(app.standardMinutes)")
                        }
                    }
                case .pomodoro:
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Stepper(value: $app.pomodoro.focusMinutes, in: 5...120) {
                                Text("Focus: \(app.pomodoro.focusMinutes) min")
                            }
                        }
                        HStack {
                            Stepper(value: $app.pomodoro.shortBreakMinutes, in: 1...60) {
                                Text("Short break: \(app.pomodoro.shortBreakMinutes) min")
                            }
                        }
                        HStack {
                            Stepper(value: $app.pomodoro.longBreakMinutes, in: 5...60) {
                                Text("Long break: \(app.pomodoro.longBreakMinutes) min")
                            }
                        }
                        HStack {
                            Stepper(value: $app.pomodoro.cyclesBeforeLongBreak, in: 2...10) {
                                Text("Cycles before long break: \(app.pomodoro.cyclesBeforeLongBreak)")
                            }
                        }
                    }
                }
            }
            .padding(.vertical, 4)
            
            // Hardened website blocking toggle
            Toggle(isOn: $app.hardenWebBlocking) {
                Label("Harden website blocking", systemImage: "shield.lefthalf.filled")
            }
            .font(.callout)
            .help("Blocks common DNS-over-HTTPS endpoints during sessions so hosts-based blocking is effective.")
            
            Divider()
            
            // Status and time remaining
            VStack(alignment: .leading, spacing: 4) {
                Text(statusText())
                    .font(.caption)
                    .foregroundStyle(.secondary)
                HStack {
                    Text(app.formattedRemaining())
                        .font(.system(.title, design: .rounded).monospacedDigit())
                    Spacer()
                }
                
                ProgressView(value: progressValue())
                    .progressViewStyle(.linear)
            }
            
            // Controls
            HStack {
                switch app.status {
                case .idle:
                    Button {
                        app.start()
                    } label: {
                        Label("Start Focus", systemImage: "play.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    
                case .runningFocus:
                    Button {
                        app.pause()
                    } label: {
                        Label("Pause", systemImage: "pause.fill")
                    }
                    Button(role: .destructive) {
                        app.stop()
                    } label: {
                        Label("Stop", systemImage: "stop.fill")
                    }
                    
                case .breakShort, .breakLong:
                    Button {
                        app.pause()
                    } label: {
                        Label("Pause", systemImage: "pause.fill")
                    }
                    Button(role: .destructive) {
                        app.stop()
                    } label: {
                        Label("Stop", systemImage: "stop.fill")
                    }
                    
                case .paused:
                    Button {
                        app.resume()
                    } label: {
                        Label("Resume", systemImage: "play.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    Button(role: .destructive) {
                        app.stop()
                    } label: {
                        Label("Stop", systemImage: "stop.fill")
                    }
                }
            }
            
            Divider()
            
            // Shortcuts
            HStack {
                Button {
                    openWindow(id: "blocklist")
                } label: {
                    Label("Manage Blocklist", systemImage: "list.bullet")
                }
                Spacer()
                Button {
                    // Placeholder for future preferences window
                } label: {
                    Label("Preferences", systemImage: "gearshape")
                }
            }
        }
        .padding(12)
        .frame(width: 320)
    }
    
    private func statusText() -> String {
        switch app.status {
        case .idle: return "Idle"
        case .runningFocus: return "Focusing"
        case .paused: return "Paused"
        case .breakShort: return "Short Break"
        case .breakLong: return "Long Break"
        }
    }
    
    private func progressValue() -> Double {
        // We don't have the original total in AppState; derive a relative feel:
        // For idle, show 0; for running, approximate based on remaining within current minute/hour scale.
        let sec = max(0, app.remainingSeconds)
        if sec == 0 { return 0 }
        // Heuristic progress where lower seconds yield higher progress
        // Users primarily rely on the time label; this progress gives quick visual feedback.
        let cap = max(1, min(3600, sec)) // cap to 1 hour span for bar
        return 1.0 - (Double(sec) / Double(cap))
    }
}

#Preview {
    MenuBarView()
        .environmentObject(AppState())
}