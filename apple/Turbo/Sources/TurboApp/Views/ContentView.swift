// Main content view — WireGuard-style split view
import SwiftUI

struct ContentView: View {
    @Environment(TunnelStore.self) private var store
    @Environment(VPNManager.self) private var vpn
    @State private var selectedTunnel: TunnelConfig?
    @State private var showImportDialog = false
    @State private var showError = false
    @State private var errorMessage = ""

    var body: some View {
        #if os(macOS)
        macOSLayout
        #else
        iOSLayout
        #endif
    }

    // MARK: - macOS: Split View

    #if os(macOS)
    private var macOSLayout: some View {
        NavigationSplitView {
            TunnelListView(
                selectedTunnel: $selectedTunnel,
                onImport: { showImportDialog = true }
            )
            .navigationSplitViewColumnWidth(min: 180, ideal: 200, max: 260)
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
            TunnelListView(
                selectedTunnel: $selectedTunnel,
                onImport: { showImportDialog = true }
            )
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
        VStack(spacing: 16) {
            Image(systemName: "shield.checkered")
                .font(.system(size: 48))
                .foregroundStyle(.tertiary)
            Text("No Tunnel Selected")
                .font(.title2)
                .foregroundStyle(.secondary)
            Text("Select a tunnel from the sidebar or import a new one.")
                .font(.body)
                .foregroundStyle(.tertiary)
            Button("Import Tunnel...") {
                showImportDialog = true
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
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
