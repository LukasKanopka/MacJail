import SwiftUI
import AppKit

struct BlocklistWindowView: View {
    @EnvironmentObject var app: AppState
    @State private var selectedTab: Tab = .apps
    @State private var newDomain: String = ""
    @State private var errorMessage: String?
    
    enum Tab: Hashable {
        case apps, websites
    }
    
    var body: some View {
        VStack(spacing: 0) {
            // Header
            HStack {
                Text("Blocklist")
                    .font(.title2).bold()
                Spacer()
                Picker("", selection: $selectedTab) {
                    Text("Apps").tag(Tab.apps)
                    Text("Websites").tag(Tab.websites)
                }
                .pickerStyle(.segmented)
                .frame(width: 240)
            }
            .padding([.top, .horizontal])
            .padding(.bottom, 8)
            
            Divider()
            
            // Content
            Group {
                switch selectedTab {
                case .apps:
                    appsSection
                case .websites:
                    websitesSection
                }
            }
            .padding()
            
            Divider()
            
            // Footer
            HStack {
                if let msg = errorMessage {
                    Text(msg)
                        .foregroundStyle(.red)
                        .font(.footnote)
                }
                Spacer()
                if selectedTab == .websites {
                    Button {
                        testAdminPrompt()
                    } label: {
                        Label("Test Admin Prompt", systemImage: "key.fill")
                    }
                    Button {
                        testApplyHosts()
                    } label: {
                        Label("Apply Test Website Block", systemImage: "network.badge.shield.half.filled")
                    }
                    Button {
                        removeHostsBlock()
                    } label: {
                        Label("Remove Website Block", systemImage: "xmark.circle")
                    }
                }
            }
            .padding()
        }
        .frame(width: 560, height: 420)
    }
    
    // MARK: - Apps
    
    private var appsSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Button {
                    pickApps()
                } label: {
                    Label("Add Applications…", systemImage: "plus.circle.fill")
                }
                Spacer()
                Text("\(app.blockedAppBundleIDs.count) selected")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            
            List {
                ForEach(app.blockedAppBundleIDs, id: \.self) { bundleID in
                    HStack {
                        Image(systemName: "app.dashed")
                            .font(.title3)
                            .foregroundStyle(.secondary)
                            .frame(width: 20)
                        VStack(alignment: .leading) {
                            Text(bundleID)
                                .font(.body.monospaced())
                            Text(hintName(for: bundleID))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(role: .destructive) {
                            app.removeApp(bundleID: bundleID)
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.borderless)
                    }
                    .padding(.vertical, 4)
                }
            }
        }
    }
    
    // MARK: - Websites
    
    private var websitesSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                TextField("Add domain (e.g., youtube.com)", text: $newDomain)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit {
                        addDomain()
                    }
                Button {
                    addDomain()
                } label: {
                    Label("Add", systemImage: "plus")
                }
            }
            
            Text("Tip: Hosts blocking will add both the exact domain and its www. variant automatically.")
                .font(.footnote)
                .foregroundStyle(.secondary)
            
            List {
                ForEach(app.blockedDomains, id: \.self) { domain in
                    HStack {
                        Image(systemName: "globe")
                            .foregroundStyle(.secondary)
                            .frame(width: 20)
                        Text(domain)
                            .font(.body.monospaced())
                        Spacer()
                        Button(role: .destructive) {
                            app.removeDomain(domain)
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.borderless)
                    }
                    .padding(.vertical, 4)
                }
            }
        }
    }
    
    // MARK: - Actions
    
    private func addDomain() {
        let trimmed = newDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        app.addDomain(trimmed)
        newDomain = ""
        errorMessage = nil
    }
    
    private func pickApps() {
        let panel = NSOpenPanel()
        panel.title = "Choose Applications to Block"
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.allowedFileTypes = ["app"]
        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
        
        panel.begin { response in
            guard response == .OK else { return }
            let urls = panel.urls
            app.addApps(fromURLs: urls)
        }
    }
    
    private func testAdminPrompt() {
        do {
            _ = try AppleScriptHelper.runPrivilegedShell("echo ok >/dev/null", prompt: "MacJail needs administrator privileges to test elevation.")
            errorMessage = "Admin prompt succeeded."
            DispatchQueue.main.asyncAfter(deadline: .now() + 2) { errorMessage = nil }
        } catch {
            errorMessage = "Admin test failed: \(error.localizedDescription)"
        }
    }
    
    private func testApplyHosts() {
        do {
            try HostsBlocker().apply(domains: app.blockedDomains)
            errorMessage = "Applied test website block."
            DispatchQueue.main.asyncAfter(deadline: .now() + 2) { errorMessage = nil }
        } catch {
            errorMessage = "Failed to apply hosts block: \(error.localizedDescription)"
        }
    }
    
    private func removeHostsBlock() {
        do {
            try HostsBlocker().remove()
            errorMessage = "Removed website block."
            DispatchQueue.main.asyncAfter(deadline: .now() + 2) { errorMessage = nil }
        } catch {
            errorMessage = "Failed to remove hosts block: \(error.localizedDescription)"
        }
    }
    
    private func hintName(for bundleID: String) -> String {
        // Attempt to extract display name from bundle id hint
        let parts = bundleID.split(separator: ".")
        guard let last = parts.last else { return "" }
        let name = last.replacingOccurrences(of: "-", with: " ")
        return name.capitalized
    }
}

#Preview {
    BlocklistWindowView()
        .environmentObject(AppState())
}