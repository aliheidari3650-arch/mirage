// Left sidebar / iOS tunnel list — modern Mirage Obsidian styling
import SwiftUI

struct TunnelListView: View {
    @Environment(TunnelStore.self) private var store
    @Environment(VPNManager.self) private var vpn
    @Binding var selectedTunnel: TunnelConfig?
    var onImport: () -> Void

    @State private var renamingTunnel: TunnelConfig?
    @State private var renameText = ""
    @State private var showDeleteConfirm = false
    @State private var tunnelToDelete: TunnelConfig?

    var body: some View {
        List(selection: $selectedTunnel) {
            Section {
                ForEach(store.tunnels) { tunnel in
                    TunnelRow(
                        tunnel: tunnel,
                        isConnected: vpn.connectedTunnelID == tunnel.id && vpn.isConnected,
                        isConnecting: vpn.connectedTunnelID == tunnel.id && vpn.isConnecting
                    )
                    .tag(tunnel)
                    .contextMenu {
                        Button("Rename…") {
                            renameText = tunnel.name
                            renamingTunnel = tunnel
                        }
                        Divider()
                        Button("Delete", role: .destructive) {
                            tunnelToDelete = tunnel
                            showDeleteConfirm = true
                        }
                    }
                    .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                        Button(role: .destructive) {
                            tunnelToDelete = tunnel
                            showDeleteConfirm = true
                        } label: {
                            Label("Delete", systemImage: "trash")
                        }
                    }
                }
                .onDelete { offsets in
                    for i in offsets {
                        let tunnel = store.tunnels[i]
                        if tunnel.id == vpn.connectedTunnelID {
                            vpn.disconnect()
                        }
                        vpn.removeVPNProfile(for: tunnel)
                    }
                    store.remove(at: offsets)
                    if !store.tunnels.contains(where: { $0.id == selectedTunnel?.id }) {
                        selectedTunnel = store.tunnels.first
                    }
                }
            } header: {
                HStack {
                    Text("LOCATIONS")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("\(store.tunnels.count)")
                        .font(.caption2.monospacedDigit())
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(MiragePalette.control, in: Capsule())
                        .foregroundStyle(.secondary)
                }
            }
        }
        #if os(macOS)
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom) {
            bottomBar
        }
        #else
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(MiragePalette.canvas)
        #endif
        .navigationTitle("Turbo")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.large)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button(action: onImport) {
                    Image(systemName: "plus.circle.fill")
                        .font(.title3)
                        .foregroundStyle(MiragePalette.accentCyan)
                }
            }
            ToolbarItem(placement: .topBarLeading) {
                EditButton()
            }
        }
        #endif
        .confirmationDialog(
            "Delete Tunnel",
            isPresented: $showDeleteConfirm,
            titleVisibility: .visible
        ) {
            Button("Delete", role: .destructive) {
                if let tunnel = tunnelToDelete {
                    if tunnel.id == vpn.connectedTunnelID { vpn.disconnect() }
                    vpn.removeVPNProfile(for: tunnel)
                    store.remove(tunnel)
                    if selectedTunnel?.id == tunnel.id {
                        selectedTunnel = store.tunnels.first
                    }
                }
                tunnelToDelete = nil
            }
            Button("Cancel", role: .cancel) {
                tunnelToDelete = nil
            }
        } message: {
            if let tunnel = tunnelToDelete {
                Text("Are you sure you want to delete \"\(tunnel.name)\"?")
            }
        }
        .alert("Rename Tunnel", isPresented: Binding(
            get: { renamingTunnel != nil },
            set: { if !$0 { renamingTunnel = nil } }
        )) {
            TextField("Name", text: $renameText)
            Button("Cancel", role: .cancel) { renamingTunnel = nil }
            Button("Rename") {
                if var tunnel = renamingTunnel, !renameText.isEmpty {
                    tunnel.name = renameText
                    store.update(tunnel)
                    vpn.renameVPNProfile(for: tunnel)
                    if selectedTunnel?.id == tunnel.id {
                        selectedTunnel = tunnel
                    }
                }
                renamingTunnel = nil
            }
        } message: {
            Text("Enter a new name for this tunnel.")
        }
    }

    // MARK: - macOS Bottom Bar

    #if os(macOS)
    private var bottomBar: some View {
        HStack(spacing: 8) {
            Button(action: onImport) {
                Label("Add Tunnel", systemImage: "plus")
                    .font(.subheadline.weight(.medium))
            }
            .buttonStyle(.bordered)
            .tint(MiragePalette.accentCyan)
            .help("Import tunnel from TOML file")

            Spacer()

            Button {
                if let tunnel = selectedTunnel {
                    if vpn.connectedTunnelID == tunnel.id {
                        vpn.disconnect()
                    }
                    vpn.removeVPNProfile(for: tunnel)
                    store.remove(tunnel)
                    selectedTunnel = store.tunnels.first
                }
            } label: {
                Image(systemName: "trash")
            }
            .buttonStyle(.borderless)
            .foregroundStyle(selectedTunnel == nil ? Color.secondary : MiragePalette.coral)
            .disabled(selectedTunnel == nil)
            .help("Remove selected tunnel")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(.bar)
    }
    #endif
}

// MARK: - Tunnel Row

struct TunnelRow: View {
    let tunnel: TunnelConfig
    let isConnected: Bool
    let isConnecting: Bool

    var body: some View {
        HStack(spacing: 12) {
            ZStack {
                Circle()
                    .fill(statusColor.opacity(isConnected ? 0.22 : 0.10))
                    .frame(width: 24, height: 24)
                Circle()
                    .fill(statusColor)
                    .frame(width: 9, height: 9)
            }

            VStack(alignment: .leading, spacing: 3) {
                Text(tunnel.name)
                    .font(.body.weight(isConnected ? .semibold : .medium))
                    .lineLimit(1)

                Text(tunnel.serverDisplay)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer()

            if isConnected {
                Text("ON")
                    .font(.caption2.bold())
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(MiragePalette.emerald.opacity(0.2), in: Capsule())
                    .foregroundStyle(MiragePalette.emerald)
            } else if isConnecting {
                ProgressView()
                    .controlSize(.small)
            }
        }
        .padding(.vertical, 4)
    }

    private var statusColor: Color {
        if isConnected { MiragePalette.emerald }
        else if isConnecting { MiragePalette.amber }
        else { .gray.opacity(0.45) }
    }
}
