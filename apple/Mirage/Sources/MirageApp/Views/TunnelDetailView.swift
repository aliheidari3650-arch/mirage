// Right detail view — tunnel info + connect toggle + config management
//
// Mirrors the desktop GUI's config experience: whole-TOML editing with
// save-time validation, per-protocol CDN display, camouflage secret/pin
// presence (values never shown), and TOFU-aware server pin management.
// The same view serves the macOS split-view detail pane and the iOS
// navigation stack.
import SwiftUI
import NetworkExtension

struct TunnelDetailView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(TunnelStore.self) private var store
    let tunnel: TunnelConfig

    @State private var errorMessage: String?
    @State private var showError = false

    /// Sanitised validation error from `mirage_validate_config` (never
    /// contains secret values); nil means the config is valid.
    @State private var validationError: String?

    // TOML editor sheet
    @State private var showEditor = false

    // Fetch server pin (TOFU: insert only after confirmation)
    @State private var pinFetchInFlight = false
    @State private var pinInsertInFlight = false
    @State private var fetchedPin: MirageConfigBridge.FetchedPin?
    @State private var showPinConfirm = false
    @State private var pinFetchMessage: String?
    @State private var showPinFetchAlert = false

    // Paste pin sheet
    @State private var showPastePin = false
    @State private var pasteError: String?

    /// The latest stored version of this tunnel. The value passed into the
    /// view can go stale after an in-place TOML edit (the parent selection
    /// keeps its own copy), so the store is the source of truth.
    private var liveTunnel: TunnelConfig {
        store.tunnels.first { $0.id == tunnel.id } ?? tunnel
    }

    private var isThisTunnelActive: Bool {
        vpn.connectedTunnelID == tunnel.id
    }

    /// Pin and TOML edits are refused while this tunnel is connecting or
    /// connected (mirroring the GUI): the running extension keeps the TOML
    /// snapshot it was started with.
    private var pinActionsDisabled: Bool {
        pinFetchInFlight || pinInsertInFlight || (isThisTunnelActive && vpn.isActive)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                headerSection

                Divider()

                connectionSection

                if isThisTunnelActive && vpn.isConnected {
                    Divider()
                    metricsSection
                }

                Divider()

                configSection

                Divider()

                pinSection
            }
            .padding(24)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        #if os(macOS)
        .background(Color(.windowBackgroundColor))
        #else
        .background(Color(.systemBackground))
        #endif
        // (Re-)validate whenever the stored TOML changes.
        .task(id: liveTunnel.tomlContent) {
            await refreshValidation()
        }
        .alert("Connection Error", isPresented: $showError) {
            Button("OK") { }
        } message: {
            Text(errorMessage ?? "Unknown error")
        }
        // Fetched pin: TOFU warning first (the certificate summary below it
        // is attacker-controlled text and must never push it out of view).
        // Cancel is the default action: Return must never accept a
        // trust-on-first-use pin by accident.
        .alert("Fetched Server Pin", isPresented: $showPinConfirm) {
            Button("Cancel", role: .cancel) {
                fetchedPin = nil
            }
            .keyboardShortcut(.defaultAction)
            Button("Insert into Config") {
                if let fetched = fetchedPin {
                    Task { await insertPin(fetched.pin, fromPasteSheet: false) }
                }
            }
        } message: {
            if let fetched = fetchedPin {
                Text(
                    "WARNING: a fetched pin is trust-on-first-use (TOFU). Compare it with the "
                    + "output of `mirage pin --cert <server_cert.pem>` from the server operator "
                    + "before trusting it.\n\n"
                    + "Server: \(liveTunnel.serverHostPort)\n"
                    + "Pin: \(fetched.pin)\n"
                    + "Certificate: \(fetched.summary)\n\n"
                    + "Insert it into camouflage.server_pins?"
                )
            }
        }
        .alert("Could Not Fetch Server Pin", isPresented: $showPinFetchAlert) {
            Button("OK") { }
        } message: {
            Text(pinFetchMessage ?? "Unknown error")
        }
        // Whole-TOML editor.
        .sheet(isPresented: $showEditor) {
            ConfigEditorSheet(
                tunnelName: liveTunnel.name,
                initialText: liveTunnel.tomlContent
            ) { edited in
                Task { await saveEditedConfig(edited) }
            }
        }
        // Paste pin.
        .sheet(isPresented: $showPastePin) {
            PastePinSheet(
                tunnelName: liveTunnel.name,
                insertInFlight: pinInsertInFlight,
                error: pasteError,
                onInsert: { pin in
                    Task { await insertPin(pin, fromPasteSheet: true) }
                },
                onCancel: { pasteError = nil }
            )
        }
    }

    // MARK: - Header

    private var headerSection: some View {
        HStack(spacing: 12) {
            Image(systemName: isThisTunnelActive && vpn.isConnected ? "lock.shield.fill" : "shield")
                .font(.system(size: 32))
                .foregroundStyle(isThisTunnelActive && vpn.isConnected ? .green : .secondary)
                .animation(.easeInOut, value: vpn.status)

            VStack(alignment: .leading, spacing: 4) {
                Text(liveTunnel.name)
                    .font(.title2)
                    .fontWeight(.semibold)

                Text(statusText)
                    .font(.subheadline)
                    .foregroundStyle(statusColor)
            }

            Spacer()
        }
    }

    // MARK: - Connection Toggle

    private var connectionSection: some View {
        HStack {
            Text("Status")
                .foregroundStyle(.secondary)

            Spacer()

            Toggle(
                isOn: Binding(
                    get: { isThisTunnelActive && vpn.isActive },
                    set: { newValue in
                        // Only act when user's intent differs from current state.
                        // SwiftUI also calls set() to reconcile after external state changes
                        // (e.g., extension crash → get flips to false → set(false) fires).
                        // This guard prevents that phantom re-trigger.
                        let current = isThisTunnelActive && vpn.isActive
                        guard newValue != current else { return }
                        toggleConnection()
                    }
                )
            ) {
                EmptyView()
            }
            .toggleStyle(.switch)
            .tint(.green)
            .disabled(vpn.isConnecting || vpn.isDisconnecting)
        }
        .padding(12)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
    }

    // MARK: - Metrics

    private var metricsSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Statistics")
                .font(.headline)
                .foregroundStyle(.secondary)

            LazyVGrid(columns: [
                GridItem(.flexible()),
                GridItem(.flexible()),
            ], spacing: 8) {
                MetricCard(icon: "arrow.down", label: "Received",
                           value: Self.formatBytes(vpn.metrics.bytesReceived))
                MetricCard(icon: "arrow.up", label: "Sent",
                           value: Self.formatBytes(vpn.metrics.bytesSent))
                MetricCard(icon: "clock", label: "Uptime",
                           value: Self.formatUptime(vpn.metrics.uptime))
                MetricCard(icon: "bolt.horizontal", label: "Protocol",
                           value: vpn.metrics.activeProtocol.isEmpty
                                ? liveTunnel.protocols : vpn.metrics.activeProtocol)
            }
        }
    }

    // MARK: - Formatters

    private static func formatBytes(_ bytes: UInt64) -> String {
        if bytes == 0 { return "0 B" }
        let units = ["B", "KB", "MB", "GB"]
        let exp = min(Int(log(Double(bytes)) / log(1024)), units.count - 1)
        let val = Double(bytes) / pow(1024, Double(exp))
        return exp == 0 ? "\(bytes) B" : String(format: "%.1f %@", val, units[exp])
    }

    private static func formatUptime(_ seconds: Int) -> String {
        if seconds <= 0 { return "0s" }
        let h = seconds / 3600
        let m = (seconds % 3600) / 60
        let s = seconds % 60
        if h > 0 { return String(format: "%dh %02dm", h, m) }
        if m > 0 { return String(format: "%dm %02ds", m, s) }
        return "\(s)s"
    }

    // MARK: - Config Details

    private var configSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Configuration")
                .font(.headline)
                .foregroundStyle(.secondary)

            DetailRow(label: "Server", value: liveTunnel.serverHostPort)
            DetailRow(label: "Protocols", value: liveTunnel.protocols)
            DetailRow(label: "CDN", value: liveTunnel.cdnDisplay)
            DetailRow(label: "MTU", value: "\(liveTunnel.mtu)")
            DetailRow(label: "Camouflage", value: liveTunnel.camouflageMode)
            // Never show the secret itself, only whether it is set.
            DetailRow(label: "Camouflage Secret", value: liveTunnel.secretDisplay)
            DetailRow(label: "Server Pins", value: liveTunnel.pinsDisplay)

            if let validationError {
                Text(validationError)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .textSelection(.enabled)
                    .padding(.top, 4)
            }
        }
    }

    // MARK: - Server Pin Management

    private var pinSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Server Pin")
                .font(.headline)
                .foregroundStyle(.secondary)

            Text(
                "Pins are public key hashes, not secrets. Fetch one from the server "
                + "(trust-on-first-use) or paste one printed by `mirage pin --cert`."
            )
            .font(.caption)
            .foregroundStyle(.secondary)

            HStack(spacing: 12) {
                Button {
                    Task { await fetchServerPin() }
                } label: {
                    if pinFetchInFlight {
                        HStack(spacing: 6) {
                            ProgressView().controlSize(.small)
                            Text("Fetching…")
                        }
                    } else {
                        Label("Fetch Server Pin", systemImage: "antenna.radiowaves.left.and.right")
                    }
                }
                .disabled(pinActionsDisabled)

                Button {
                    pasteError = nil
                    showPastePin = true
                } label: {
                    Label("Paste Pin…", systemImage: "doc.on.clipboard")
                }
                .disabled(pinActionsDisabled)

                Button {
                    showEditor = true
                } label: {
                    Label("Edit Configuration…", systemImage: "square.and.pencil")
                }
                .disabled(pinActionsDisabled)
            }
            .buttonStyle(.bordered)

            if isThisTunnelActive && vpn.isActive {
                Text("Disconnect before editing the configuration or managing pins.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(12)
        .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 8))
    }

    // MARK: - Actions

    private var statusText: String {
        if isThisTunnelActive {
            vpn.status.displayName
        } else {
            "Disconnected"
        }
    }

    private var statusColor: Color {
        if isThisTunnelActive && vpn.isConnected { .green }
        else if isThisTunnelActive && vpn.isConnecting { .orange }
        else { .secondary }
    }

    private func toggleConnection() {
        Task {
            do {
                try await vpn.toggle(tunnel: liveTunnel)
            } catch {
                NSLog("[Mirage] Toggle error: %@", error.localizedDescription)
                errorMessage = error.localizedDescription
                showError = true
            }
        }
    }

    /// Runs `mirage_validate_config` off the main thread and surfaces the
    /// sanitised error (nil when valid). The error text is safe to display
    /// and to log: mirage renders it from structured error data only and
    /// never echoes TOML source text or secret values.
    @MainActor
    private func refreshValidation() async {
        let toml = liveTunnel.tomlContent
        validationError = await Task.detached(priority: .utility) {
            MirageConfigBridge.validateConfig(toml)
        }.value
    }

    /// Saves the whole edited TOML, then validates exactly like
    /// `mirage_create()` will at tunnel start and shows the sanitised error
    /// inline (the save is kept, mirroring the desktop GUI: a pinless
    /// mirage config is exactly the one that needs the fetch-pin flow).
    @MainActor
    private func saveEditedConfig(_ edited: String) async {
        var updated = liveTunnel
        updated.tomlContent = edited
        store.update(updated)
        // Keep the saved VPN profile in sync so the next start uses the
        // edited TOML (a running tunnel is not disturbed).
        vpn.syncProviderConfig(for: updated)
        await refreshValidation()
    }

    /// Fetches the selected config's server certificate pin over TLS.
    @MainActor
    private func fetchServerPin() async {
        guard !pinFetchInFlight else { return }
        pinFetchInFlight = true
        defer { pinFetchInFlight = false }

        let current = liveTunnel
        let toml = current.tomlContent
        do {
            // Blocks up to the timeout inside; run it off the main actor.
            let fetched = try await Task.detached(priority: .userInitiated) {
                try MirageConfigBridge.fetchServerPin(toml, timeoutMs: 10_000)
            }.value
            fetchedPin = fetched
            showPinConfirm = true
        } catch {
            pinFetchMessage = "Fetch pin for '\(current.name)' at "
                + "\(current.serverHostPort) failed: \(error.localizedDescription)"
            showPinFetchAlert = true
        }
    }

    /// Inserts `pin` via `mirage_insert_pin` (validates the pin, preserves
    /// comments, re-validates the result) and stores the edited TOML.
    /// When invoked from the paste sheet, failures keep the sheet open with
    /// the sanitised error.
    @MainActor
    private func insertPin(_ pin: String, fromPasteSheet: Bool) async {
        guard !pinInsertInFlight else { return }
        pinInsertInFlight = true
        defer { pinInsertInFlight = false }

        let current = liveTunnel
        let toml = current.tomlContent
        let trimmed = pin.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            let updated = try await Task.detached(priority: .userInitiated) {
                try MirageConfigBridge.insertPin(toml, pin: trimmed)
            }.value
            var updatedTunnel = current
            updatedTunnel.tomlContent = updated
            store.update(updatedTunnel)
            vpn.syncProviderConfig(for: updatedTunnel)
            fetchedPin = nil
            pasteError = nil
            if fromPasteSheet { showPastePin = false }
            await refreshValidation()
        } catch {
            if fromPasteSheet {
                pasteError = error.localizedDescription
            } else {
                pinFetchMessage = "Could not insert the fetched pin into "
                    + "'\(current.name)': \(error.localizedDescription)"
                showPinFetchAlert = true
            }
        }
    }
}

// MARK: - Supporting Views

struct DetailRow: View {
    let label: String
    let value: String

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label)
                .foregroundStyle(.secondary)
                .frame(width: 150, alignment: .leading)
            Text(value)
                .textSelection(.enabled)
            Spacer()
        }
        .font(.body)
    }
}

struct MetricCard: View {
    let icon: String
    let label: String
    let value: String

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: icon)
                .foregroundStyle(.secondary)
                .frame(width: 20)
            VStack(alignment: .leading, spacing: 2) {
                Text(label)
                    .font(.caption)
                    .foregroundStyle(.tertiary)
                Text(value)
                    .font(.body.monospacedDigit())
            }
            Spacer()
        }
        .padding(10)
        .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 6))
    }
}

// MARK: - Whole-TOML editor sheet (macOS + iOS)

/// Sheet for editing the configuration's whole TOML text. Saving always
/// stores the text; `mirage_validate_config` then reports the sanitised
/// error inline in the detail view (never a secret value).
struct ConfigEditorSheet: View {
    @Environment(\.dismiss) private var dismiss

    let tunnelName: String
    let initialText: String
    let onSave: (String) -> Void

    @State private var text: String = ""
    @State private var loaded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("Edit Configuration — \(tunnelName)")
                .font(.headline)
                .padding()

            TextEditor(text: $text)
                .font(.system(.body, design: .monospaced))
                .autocorrectionDisabled(true)
                #if os(iOS)
                .keyboardType(.asciiCapable)
                .textInputAutocapitalization(.never)
                .scrollContentBackground(.hidden)
                .background(Color(.secondarySystemBackground))
                #endif
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding(.horizontal)

            HStack {
                Text("The configuration is validated with mirage on save.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Button("Cancel", role: .cancel) {
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)
                Button("Save") {
                    onSave(text)
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
            }
            .padding()
        }
        #if os(macOS)
        .frame(minWidth: 520, minHeight: 420)
        #endif
        .onAppear {
            if !loaded {
                text = initialText
                loaded = true
            }
        }
        #if os(iOS)
        .presentationDetents([.large])
        #endif
    }
}

// MARK: - Paste pin sheet (macOS + iOS)

/// Sheet for pasting a pin printed by `mirage pin --cert`. The pin is
/// validated and inserted by `mirage_insert_pin`; its value is never echoed
/// in an error.
struct PastePinSheet: View {
    @Environment(\.dismiss) private var dismiss

    let tunnelName: String
    let insertInFlight: Bool
    let error: String?
    let onInsert: (String) -> Void
    let onCancel: () -> Void

    @State private var text: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Paste Pin into \(tunnelName)")
                .font(.headline)

            Text(
                "The pin is validated before it is inserted into "
                + "camouflage.server_pins (expected form: sha256/<base64>)."
            )
            .font(.caption)
            .foregroundStyle(.secondary)

            TextField("sha256/…", text: $text)
                .font(.system(.body, design: .monospaced))
                .textFieldStyle(.roundedBorder)
                .autocorrectionDisabled(true)
                #if os(iOS)
                .keyboardType(.asciiCapable)
                .textInputAutocapitalization(.never)
                #endif

            if let error {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .textSelection(.enabled)
            }

            Spacer()

            HStack {
                Spacer()
                Button("Cancel", role: .cancel) {
                    onCancel()
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)
                Button(insertInFlight ? "Inserting…" : "Insert") {
                    onInsert(text)
                }
                .keyboardShortcut(.defaultAction)
                .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                          || insertInFlight)
            }
        }
        .padding()
        #if os(macOS)
        .frame(minWidth: 460, minHeight: 240)
        #endif
        #if os(iOS)
        .presentationDetents([.medium])
        #endif
    }
}
