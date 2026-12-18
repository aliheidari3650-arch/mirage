// Main content view — modern Mirage Obsidian layout for macOS and iOS
import SwiftUI
import UniformTypeIdentifiers

/// Shared Apple iOS 18 & macOS Sequoia minimal palette across macOS and iOS views.
enum MiragePalette {
    static let canvas = Color(red: 0.043, green: 0.043, blue: 0.051)         // #0B0B0D
    static let surface = Color(red: 0.086, green: 0.086, blue: 0.094)        // #161618
    static let card = Color(red: 0.110, green: 0.110, blue: 0.118)           // #1C1C1E
    static let control = Color(red: 0.173, green: 0.173, blue: 0.180)        // #2C2C2E
    static let border = Color.white.opacity(0.085)                           // Apple hairline
    static let accentBlue = Color(red: 0.882, green: 0.114, blue: 0.180)     // #E11D2E Turbo Crimson
    static let accentCyan = Color(red: 0.882, green: 0.114, blue: 0.180)     // #E11D2E Turbo Crimson
    static let emerald = Color(red: 0.204, green: 0.780, blue: 0.349)        // #34C759 Apple Green
    static let amber = Color(red: 1.000, green: 0.624, blue: 0.039)          // #FF9F0A Apple Amber
    static let coral = Color(red: 1.000, green: 0.271, blue: 0.227)          // #FF453A Apple Red
}

struct ContentView: View {
    @Environment(TunnelStore.self) private var store
    @Environment(VPNManager.self) private var vpn
    @State private var selectedTunnelID: UUID?
    @State private var showImportDialog = false
    @State private var showError = false
    @State private var errorMessage = ""

    private var selectedTunnel: TunnelConfig? {
        guard let id = selectedTunnelID else { return nil }
        return store.tunnels.first { $0.id == id }
    }

    var body: some View {
        Group {
            #if os(macOS)
            macOSLayout
            #else
            iOSLayout
            #endif
        }
        .preferredColorScheme(.dark)
        .tint(MiragePalette.accentCyan)
    }

    // MARK: - macOS: Split View

    #if os(macOS)
    private var macOSLayout: some View {
        NavigationSplitView {
            TunnelListView(
                selectedTunnelID: $selectedTunnelID,
                onImport: { showImportDialog = true }
            )
            .navigationSplitViewColumnWidth(min: 220, ideal: 255, max: 310)
        } detail: {
            if let tunnel = selectedTunnel {
                TunnelDetailView(tunnel: tunnel)
            } else {
                emptyState
            }
        }
        .fileImporter(
            isPresented: $showImportDialog,
            allowedContentTypes: [UTType(filenameExtension: "toml") ?? .plainText],
            allowsMultipleSelection: false
        ) { result in
            Task { await handleImport(result) }
        }
        .alert("Error", isPresented: $showError) {
            Button("OK") {}
        } message: {
            Text(errorMessage)
        }
    }
    #endif

    // MARK: - iOS: Navigation Stack

    #if os(iOS)
    private var iOSLayout: some View {
        NavigationStack {
            Group {
                if store.tunnels.isEmpty {
                    emptyState
                        .navigationTitle("Turbo")
                } else {
                    TunnelListView(
                        selectedTunnelID: $selectedTunnelID,
                        onImport: { showImportDialog = true }
                    )
                }
            }
            .navigationDestination(for: UUID.self) { tunnelID in
                if let tunnel = store.tunnels.first(where: { $0.id == tunnelID }) {
                    TunnelDetailView(tunnel: tunnel)
                } else {
                    emptyState
                }
            }
        }
        .fileImporter(
            isPresented: $showImportDialog,
            allowedContentTypes: [UTType(filenameExtension: "toml") ?? .plainText],
            allowsMultipleSelection: false
        ) { result in
            Task { await handleImport(result) }
        }
        .alert("Error", isPresented: $showError) {
            Button("OK") {}
        } message: {
            Text(errorMessage)
        }
    }
    #endif

    // MARK: - Empty State

    private var emptyState: some View {
        ZStack {
            MiragePalette.canvas.ignoresSafeArea()

            VStack(spacing: 20) {
                ZStack {
                    Circle()
                        .fill(
                            RadialGradient(
                                colors: [Color(red: 0.85, green: 0.14, blue: 0.18).opacity(0.28), .clear],
                                center: .center,
                                startRadius: 10,
                                endRadius: 84
                            )
                        )
                        .frame(width: 168, height: 168)

                    Image("TurboLogo")
                        .resizable()
                        .interpolation(.high)
                        .scaledToFit()
                        .frame(width: 108, height: 108)
                        .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
                        .shadow(color: .black.opacity(0.45), radius: 14, y: 6)
                }

                VStack(spacing: 8) {
                    Text("Turbo VPN")
                        .font(.title.bold())
                        .foregroundStyle(.white)

                    Text("Select a tunnel profile or import a TOML configuration to get started.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 320)
                }

                Button {
                    showImportDialog = true
                } label: {
                    Label("Import Configuration", systemImage: "plus.circle.fill")
                        .font(.headline)
                        .padding(.horizontal, 20)
                        .padding(.vertical, 10)
                }
                .buttonStyle(.borderedProminent)
                .tint(MiragePalette.accentBlue)
                .clipShape(Capsule())
            }
            .padding(32)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: - Import Handler

    /// Imports a TOML file, then validates it with `turbo_validate_config`.
    ///
    /// The tunnel is imported even when validation fails (mirroring the
    /// desktop GUI): a Turbo config without pins is exactly the one that
    /// needs the in-app fetch/paste pin flow, and the sanitised error is
    /// shown both here and persistently in the tunnel's detail view.
    private func handleImport(_ result: Result<[URL], Error>) async {
        switch result {
        case .success(let urls):
            guard let url = urls.first else { return }
            do {
                let tunnel = try store.importFromFile(url)
                selectedTunnelID = tunnel.id
                let toml = tunnel.tomlContent
                let validationError = await Task.detached(priority: .utility) {
                    TurboConfigBridge.validateConfig(toml)
                }.value
                if let validationError {
                    errorMessage = "Imported '\(tunnel.name)' with validation errors: "
                        + validationError
                    showError = true
                }
            } catch {
                errorMessage = "Failed to import: \(error.localizedDescription)"
                showError = true
            }
        case .failure(let error):
            errorMessage = error.localizedDescription
            showError = true
        }
    }
}
