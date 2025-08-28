//
//  MacJailApp.swift
//  MacJail
//
//  Created by Lukas Kanopka on 8/25/25.
//

import SwiftUI

@main
struct MacJailApp: App {
    @StateObject private var appState = AppState()
    
    var body: some Scene {
        // Menu bar popover
        MenuBarExtra("MacJail", systemImage: "timer") {
            MenuBarView()
                .environmentObject(appState)
        }
        .menuBarExtraStyle(.window)
        
        // Blocklist management window
        WindowGroup("Blocklist", id: "blocklist") {
            BlocklistWindowView()
                .environmentObject(appState)
        }
    }
}
