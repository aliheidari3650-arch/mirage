// Detail view — modern Hero Power Ring, live telemetry cards, and config/pin management
//
// Serves both the macOS split-view detail pane and the iPhone/iPad navigation stack.
import SwiftUI
import NetworkExtension

struct TunnelDetailView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(TunnelStore.self) private var store
    let tunnel: TunnelConfig

    @State private var errorMessage: String?
    @State private var showError = false

    /// Sanitised validation error from `turbo_validate_config` (never
    /// contains secret values); nil means the config is valid.
    @State private var validationError: String?

    // TOML editor sheet
    @State private var showEditor = false

    // Fetch server pin (TOFU: insert only after confirmation)
    @State private var pinFetchInFlight = false
    @State private var pinInsertInFlight = false
    @State private var fetchedPin: TurboConfigBridge.FetchedPin?
    @State private var showPinConfirm = false
    @State private var pinFetchMessage: String?
    @State private var showPinFetchAlert = false

    // Paste pin sheet
    @State private var showPastePin = false
    @State private var pasteError: String?

    private var liveTunnel: TunnelConfig {
        store.tunnels.first { $0.id == tunnel.id } ?? tunnel
    }

    private var isThisTunnelActive: Bool {
        vpn.connectedTunnelID == tunnel.id
    }

    private var isThisConnected: Bool {
        isThisTunnelActive && vpn.isConnected
    }

    private var isThisConnecting: Bool {
        isThisTunnelActive && (vpn.isConnecting || vpn.isDisconnecting)
    }

    private var pinActionsDisabled: Bool {
        pinFetchInFlight || pinInsertInFlight || (isThisTunnelActive && vpn.isActive)
    }

    var body: some View {
        ZStack {
            MiragePalette.canvas.ignoresSafeArea()

            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    heroConnectionCard

                    if isThisConnected {
                        metricsSection
                    }

                    configSection

                    pinSection
                }
                .padding(20)
                .frame(maxWidth: 720)
                .frame(maxWidth: .infinity)
            }
        }
        #if os(iOS)
        .navigationTitle(liveTunnel.name)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .task(id: liveTunnel.tomlContent) {
            await refreshValidation()
        }
        .alert("Connection Error", isPresented: $showError) {
            Button("OK") { }
        } message: {
            Text(errorMessage ?? "Unknown error")
        }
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
                    + "output of `turbo pin --cert <server_cert.pem>` from the server operator "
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
        .sheet(isPresented: $showEditor) {
            ConfigEditorSheet(
                tunnelName: liveTunnel.name,
                initialText: liveTunnel.tomlContent
            ) { edited in
                Task { await saveEditedConfig(edited) }
            }
        }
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

    // MARK: - Hero Connection Power Card

    private var heroConnectionCard: some View {
        VStack(spacing: 20) {
            // Top bar: profile title + status badge
            HStack(alignment: .center) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(liveTunnel.name)
                        .font(.title2.bold())
                        .foregroundStyle(.white)
                    Text(liveTunnel.serverHostPort)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }

                Spacer()

                HStack(spacing: 6) {
                    Circle()
                        .fill(statusColor)
                        .frame(width: 8, height: 8)
                    Text(statusText)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(statusColor)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(statusColor.opacity(0.15), in: Capsule())
                .overlay(Capsule().stroke(statusColor.opacity(0.4), lineWidth: 1))
            }

            // Glowing Power Button Ring
            Button {
                toggleConnection()
            } label: {
                ZStack {
                    Circle()
                        .fill(
                            RadialGradient(
                                colors: [ringAccent.opacity(0.32), .clear],
                                center: .center,
                                startRadius: 24,
                                endRadius: 76
                            )
                        )
                        .frame(width: 152, height: 152)

                    Circle()
                        .strokeBorder(
                            LinearGradient(
                                colors: [ringAccent, ringAccent.opacity(0.35)],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            ),
                            lineWidth: 3.5
                        )
                        .background(Circle().fill(MiragePalette.surface))
                        .frame(width: 112, height: 112)
                        .shadow(color: ringAccent.opacity(0.4), radius: 18, y: 4)

                    VStack(spacing: 6) {
                        if isThisConnecting {
                            ProgressView()
                                .tint(ringAccent)
                                .scaleEffect(1.2)
                        } else {
                            Image(systemName: isThisConnected ? "lock.shield.fill" : "power")
                                .font(.system(size: 32, weight: .semibold))
                                .foregroundStyle(ringAccent)
                        }
                        Text(powerActionLabel)
                            .font(.caption2.bold())
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .buttonStyle(.plain)
            .disabled(vpn.isConnecting || vpn.isDisconnecting)
            .animation(.easeInOut(duration: 0.25), value: vpn.status)
        }
        .padding(22)
        .frame(maxWidth: .infinity)
        .background(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .fill(MiragePalette.card)
                .overlay(
                    RoundedRectangle(cornerRadius: 20, style: .continuous)
                        .stroke(
                            isThisConnected
                                ? MiragePalette.emerald.opacity(0.55)
                                : MiragePalette.border,
                            lineWidth: isThisConnected ? 1.5 : 1
                        )
                )
        )
    }

    private var ringAccent: Color {
        if isThisConnected { MiragePalette.emerald }
        else if isThisConnecting { MiragePalette.amber }
        else { MiragePalette.accentCyan }
    }

    private var powerActionLabel: String {
        if isThisConnected { "DISCONNECT" }
        else if isThisConnecting { "WORKING" }
        else { "CONNECT" }
    }

    // MARK: - Live Telemetry

    private var metricsSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("LIVE TELEMETRY")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)

            LazyVGrid(columns: [
                GridItem(.flexible(), spacing: 12),
                GridItem(.flexible(), spacing: 12),
            ], spacing: 12) {
                MetricCard(
                    icon: "arrow.down.circle.fill",
                    accent: MiragePalette.accentCyan,
                    label: "Download",
                    value: Self.formatBytes(vpn.metrics.bytesReceived)
                )
                MetricCard(
                    icon: "arrow.up.circle.fill",
                    accent: MiragePalette.emerald,
                    label: "Upload",
                    value: Self.formatBytes(vpn.metrics.bytesSent)
                )
                MetricCard(
                    icon: "clock.fill",
                    accent: .white,
                    label: "Uptime",
                    value: Self.formatUptime(vpn.metrics.uptime)
                )
                MetricCard(
                    icon: "bolt.horizontal.circle.fill",
                    accent: MiragePalette.amber,
                    label: "Transport",
                    value: vpn.metrics.activeProtocol.isEmpty
                        ? liveTunnel.protocols : vpn.metrics.activeProtocol
                )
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
            Text("CONFIGURATION")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)

            VStack(spacing: 0) {
                DetailRow(label: "Server", value: liveTunnel.serverHostPort)
                Divider().overlay(MiragePalette.border)
                DetailRow(label: "Protocols", value: liveTunnel.protocols)
                Divider().overlay(MiragePalette.border)
                DetailRow(label: "CDN", value: liveTunnel.cdnDisplay)
                Divider().overlay(MiragePalette.border)
                DetailRow(label: "MTU", value: "\(liveTunnel.mtu)")
                Divider().overlay(MiragePalette.border)
                DetailRow(label: "Camouflage", value: liveTunnel.camouflageMode)
                Divider().overlay(MiragePalette.border)
                DetailRow(label: "Secret", value: liveTunnel.secretDisplay)
                Divider().overlay(MiragePalette.border)
                DetailRow(label: "Server Pins", value: liveTunnel.pinsDisplay)
            }
            .background(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .fill(MiragePalette.card)
                    .overlay(
                        RoundedRectangle(cornerRadius: 16, style: .continuous)
                            .stroke(MiragePalette.border, lineWidth: 1)
                    )
            )

            if let validationError {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(MiragePalette.coral)
                    Text(validationError)
                        .font(.caption)
                        .foregroundStyle(MiragePalette.coral)
                        .textSelection(.enabled)
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(MiragePalette.coral.opacity(0.12))
                        .overlay(
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .stroke(MiragePalette.coral.opacity(0.4), lineWidth: 1)
                        )
                )
            }
        }
    }

    // MARK: - Server Pin Management

    private var pinSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("IDENTITY & CONFIGURATION")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)

            VStack(alignment: .leading, spacing: 14) {
                Text(
                    "SPKI SHA-256 pins verify the server public key in camouflage mode. "
                    + "Fetch over TLS (TOFU) or paste output from `turbo pin --cert`."
                )
                .font(.caption)
                .foregroundStyle(.secondary)

                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 10) {
                        pinActionButtons
                    }
                    VStack(alignment: .leading, spacing: 10) {
                        pinActionButtons
                    }
                }
                .buttonStyle(.bordered)
                .tint(MiragePalette.accentCyan)

                if isThisTunnelActive && vpn.isActive {
                    Text("Disconnect before editing the configuration or managing pins.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .fill(MiragePalette.card)
                    .overlay(
                        RoundedRectangle(cornerRadius: 16, style: .continuous)
                            .stroke(MiragePalette.border, lineWidth: 1)
                    )
            )
        }
    }

    @ViewBuilder
    private var pinActionButtons: some View {
        Button {
            Task { await fetchServerPin() }
        } label: {
            if pinFetchInFlight {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text("Fetching…")
                }
            } else {
                Label("Fetch Pin", systemImage: "antenna.radiowaves.left.and.right")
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
            Label("Edit TOML…", systemImage: "square.and.pencil")
        }
        .disabled(pinActionsDisabled)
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
        if isThisConnected { MiragePalette.emerald }
        else if isThisConnecting { MiragePalette.amber }
        else { .secondary }
    }

    private func toggleConnection() {
        Task {
            do {
                try await vpn.toggle(tunnel: liveTunnel)
            } catch {
                NSLog("[Turbo] Toggle error: %@", error.localizedDescription)
                errorMessage = error.localizedDescription
                showError = true
            }
        }
    }

    @MainActor
    private func refreshValidation() async {
        let toml = liveTunnel.tomlContent
        validationError = await Task.detached(priority: .utility) {
            TurboConfigBridge.validateConfig(toml)
        }.value
    }

    @MainActor
    private func saveEditedConfig(_ edited: String) async {
        var updated = liveTunnel
        updated.tomlContent = edited
        store.update(updated)
        vpn.syncProviderConfig(for: updated)
        await refreshValidation()
    }

    @MainActor
    private func fetchServerPin() async {
        guard !pinFetchInFlight else { return }
        pinFetchInFlight = true
        defer { pinFetchInFlight = false }

        let current = liveTunnel
        let toml = current.tomlContent
        do {
            let fetched = try await Task.detached(priority: .userInitiated) {
                try TurboConfigBridge.fetchServerPin(toml, timeoutMs: 10_000)
            }.value
            fetchedPin = fetched
            showPinConfirm = true
        } catch {
            pinFetchMessage = "Fetch pin for '\(current.name)' at "
                + "\(current.serverHostPort) failed: \(error.localizedDescription)"
            showPinFetchAlert = true
        }
    }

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
                try TurboConfigBridge.insertPin(toml, pin: trimmed)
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
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .frame(width: 120, alignment: .leading)
            Text(value)
                .font(.subheadline.monospaced())
                .foregroundStyle(.primary)
                .textSelection(.enabled)
            Spacer()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 11)
    }
}

struct MetricCard: View {
    let icon: String
    let accent: Color
    let label: String
    let value: String

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .font(.title3)
                .foregroundStyle(accent)
                .frame(width: 34, height: 34)
                .background(accent.opacity(0.14), in: RoundedRectangle(cornerRadius: 10))

            VStack(alignment: .leading, spacing: 2) {
                Text(label)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(value)
                    .font(.headline.monospacedDigit())
                    .foregroundStyle(.white)
                    .lineLimit(1)
            }
            Spacer()
        }
        .padding(14)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(MiragePalette.card)
                .overlay(
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .stroke(MiragePalette.border, lineWidth: 1)
                )
        )
    }
}

// MARK: - Whole-TOML editor sheet (macOS + iOS)

struct ConfigEditorSheet: View {
    @Environment(\.dismiss) private var dismiss

    let tunnelName: String
    let initialText: String
    let onSave: (String) -> Void

    @State private var text: String = ""
    @State private var loaded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Edit Configuration")
                        .font(.headline)
                    Text(tunnelName)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding()

            TextEditor(text: $text)
                .font(.system(.body, design: .monospaced))
                .autocorrectionDisabled(true)
                #if os(iOS)
                .keyboardType(.asciiCapable)
                .textInputAutocapitalization(.never)
                .scrollContentBackground(.hidden)
                .background(MiragePalette.surface)
                #endif
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding(.horizontal)

            HStack {
                Text("Validated with Turbo on save.")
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
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
            .padding()
        }
        .preferredColorScheme(.dark)
        #if os(macOS)
        .frame(minWidth: 560, minHeight: 460)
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
            Text("Paste Server Pin — \(tunnelName)")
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
                    .foregroundStyle(MiragePalette.coral)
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
                Button(insertInFlight ? "Inserting…" : "Insert Pin") {
                    onInsert(text)
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                          || insertInFlight)
            }
        }
        .padding()
        .preferredColorScheme(.dark)
        #if os(macOS)
        .frame(minWidth: 460, minHeight: 240)
        #endif
        #if os(iOS)
        .presentationDetents([.medium])
        #endif
    }
}
