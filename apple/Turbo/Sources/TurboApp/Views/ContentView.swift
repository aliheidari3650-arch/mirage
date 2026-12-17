// Main content view — modern Mirage Obsidian layout for macOS and iOS
import SwiftUI
import UniformTypeIdentifiers

/// Shared Mirage Obsidian design tokens across macOS and iOS views.
enum MiragePalette {
    static let canvas = Color(red: 0.043, green: 0.059, blue: 0.098)         // #0B0F19
    static let surface = Color(red: 0.067, green: 0.094, blue: 0.153)        // #111827
    static let card = Color(red: 0.086, green: 0.125, blue: 0.200)           // #162033
    static let control = Color(red: 0.118, green: 0.161, blue: 0.231)        // #1E293B
    static let border = Color(red: 0.149, green: 0.204, blue: 0.302)         // #26344D
    static let accentBlue = Color(red: 0.145, green: 0.388, blue: 0.922)     // #2563EB
    static let accentCyan = Color(red: 0.220, green: 0.741, blue: 0.973)     // #38BDF8
    static let emerald = Color(red: 0.063, green: 0.725, blue: 0.506)        // #10B981
    static let amber = Color(red: 0.961, green: 0.620, blue: 0.043)          // #F59E0B
    static let coral = Color(red: 0.937, green: 0.267, blue: 0.267)          // #EF4444
}

struct ContentView: View {
    @Environment(TunnelStore.self) private var store
    @Environment(VPNManager.self) private var vpn
    @State private var selectedTunnel: TunnelConfig?
    @State private var showImportDialog = false
    @State private var showError = false
    @State private var errorMessage = ""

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
                selectedTunnel: $selectedTunnel,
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
                        .navigationTitle("Mirage")
                } else {
                    TunnelListView(
                        selectedTunnel: $selectedTunnel,
                        onImport: { showImportDialog = true }
                    )
                }
            }
            .navigationDestination(item: $selectedTunnel) { tunnel in
                TunnelDetailView(tunnel: tunnel)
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
                                colors: [MiragePalette.accentCyan.opacity(0.25), .clear],
                                center: .center,
                                startRadius: 8,
                                endRadius: 68
                            )
                        )
                        .frame(width: 136, height: 136)

                    Circle()
                        .fill(MiragePalette.card)
                        .frame(width: 84, height: 84)
                        .overlay(
                            Circle().stroke(MiragePalette.accentCyan.opacity(0.45), lineWidth: 1.5)
                        )

                    Image(systemName: "shield.lefthalf.filled")
                        .font(.system(size: 36, weight: .semibold))
                        .foregroundStyle(
                            LinearGradient(
                                colors: [MiragePalette.accentCyan, MiragePalette.accentBlue],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                        )
                }

                VStack(spacing: 8) {
                    Text("Mirage VPN")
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
                selectedTunnel = tunnel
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
