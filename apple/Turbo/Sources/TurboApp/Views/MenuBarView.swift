// Menu bar dropdown — modern quick tunnel switcher (macOS only)
#if os(macOS)
import SwiftUI
import NetworkExtension

struct MenuBarView: View {
    @Environment(TunnelStore.self) private var store
    @Environment(VPNManager.self) private var vpn
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: vpn.isConnected ? "lock.shield.fill" : "shield")
                    .foregroundStyle(vpn.isConnected ? MiragePalette.emerald : MiragePalette.accentCyan)
                Text(vpn.isConnected ? "Mirage · Protected" : "Mirage · Standby")
                    .font(.subheadline.weight(.semibold))
                Spacer()
            }
            .padding(.horizontal, 10)
            .padding(.top, 6)

            Divider()

            if store.tunnels.isEmpty {
                Text("No tunnels configured")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
            } else {
                ForEach(store.tunnels) { tunnel in
                    MenuBarTunnelRow(
                        tunnel: tunnel,
                        isConnected: vpn.connectedTunnelID == tunnel.id && vpn.isConnected,
                        isConnecting: vpn.connectedTunnelID == tunnel.id && vpn.isConnecting
                    ) {
                        Task {
                            try? await vpn.toggle(tunnel: tunnel)
                        }
                    }
                }
            }

            Divider()

            Button("Open Mirage") {
                NSApplication.shared.setActivationPolicy(.regular)
                openWindow(id: "main")
                NSApplication.shared.activate(ignoringOtherApps: true)
            }

            Button("Quit Mirage") {
                Task { @MainActor in
                    await vpn.disconnectAsync()
                    NSApplication.shared.terminate(nil)
                }
            }
            .keyboardShortcut("q")
        }
    }
}

struct MenuBarTunnelRow: View {
    let tunnel: TunnelConfig
    let isConnected: Bool
    let isConnecting: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Image(systemName: isConnected ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(isConnected ? MiragePalette.emerald : .secondary)

                Text(tunnel.name)

                Spacer()

                if isConnecting {
                    ProgressView()
                        .scaleEffect(0.6)
                }
            }
        }
    }
}
#endif
