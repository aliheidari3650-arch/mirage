// NETunnelProviderManager wrapper — manages VPN tunnel state
import Foundation
import NetworkExtension

/// Manages the system VPN tunnel via NETunnelProviderManager.
@MainActor
@Observable
class VPNManager {
    var status: NEVPNStatus = .disconnected
    var connectedTunnelID: UUID?
    var statusMessage: String?
    /// High-frequency metrics — isolated in a separate observable to avoid
    /// re-rendering the sidebar list every second when the timer fires.
    let metrics = VPNMetrics()
    private var manager: NETunnelProviderManager?
    @ObservationIgnored nonisolated(unsafe) private var statusObserver: NSObjectProtocol?
    @ObservationIgnored nonisolated(unsafe) private var metricsTimer: Timer?

    init() {
        loadExistingManager()
    }

    deinit {
        metricsTimer?.invalidate()
        if let observer = statusObserver {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    // MARK: - Connect / Disconnect

    /// Prevents re-entry. @ObservationIgnored so it NEVER triggers SwiftUI re-renders.
    @ObservationIgnored private var _connectLock = false
    /// Tracks explicit user-initiated disconnect to distinguish from iOS auto-restart.
    @ObservationIgnored private var _userDisconnecting = false

    func connect(tunnel: TunnelConfig) async throws {
        guard !_connectLock else {
            NSLog("[Turbo] connect() BLOCKED by _connectLock")
            return
        }
        _connectLock = true

        NSLog("[Turbo] connect() called for tunnel: %@", tunnel.name)
        statusMessage = nil

        // Validate exactly like the extension's turbo_create() will at
        // tunnel start: refuse to start with the sanitised error instead of
        // failing inside the extension process. The error text is produced
        // by turbo_validate_config and never contains secret values.
        if let validationError = await validateConfig(tunnel) {
            NSLog("[Turbo] Configuration for tunnel '%@' is invalid; refusing to connect",
                  tunnel.name)
            statusMessage = validationError
            _connectLock = false
            throw TurboConfigValidationError(message: validationError)
        }

        do {
            let manager = try await loadOrCreateManager(for: tunnel)
            NSLog("[Turbo] Manager loaded/created")

            // Store secret TOML strictly in the shared Keychain, never in
            // NETunnelProviderProtocol.providerConfiguration (system prefs).
            guard TurboKeychain.saveToml(tunnel.tomlContent, for: tunnel.id.uuidString) else {
                throw NSError(
                    domain: "com.mciart.turbo.app",
                    code: 10,
                    userInfo: [
                        NSLocalizedDescriptionKey:
                            "Unable to store tunnel configuration in the shared Keychain. Ensure the app is properly signed with Keychain Sharing enabled.",
                    ]
                )
            }

            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = TurboConstants.tunnelBundleID
            proto.serverAddress = tunnel.serverDisplay
            proto.providerConfiguration = [
                "tunnel_id": tunnel.id.uuidString,
            ]
            // Prevent iOS from tearing down the tunnel during sleep
            proto.disconnectOnSleep = false
            // DO NOT set includeAllNetworks = true — it creates a compulsory NECP agent
            // that forces ALL traffic through VPN, ignoring excludedRoutes.
            // DO NOT set excludeLocalNetworks = true — if the home network is 10.x,
            // all VPN subnet (10.9.8.x) traffic gets excluded too.

            manager.protocolConfiguration = proto
            manager.localizedDescription = tunnel.name
            manager.isEnabled = true
            // On-Demand: auto-reconnect when tunnel is cancelled (e.g., network switch)
            let connectRule = NEOnDemandRuleConnect()
            connectRule.interfaceTypeMatch = .any
            manager.onDemandRules = [connectRule]
            manager.isOnDemandEnabled = true

            NSLog("[Turbo] Saving to preferences...")
            try await manager.saveToPreferences()
            NSLog("[Turbo] Saved. Loading from preferences...")
            try await manager.loadFromPreferences()

            // Register status observer BEFORE starting so fast .connected /
            // .disconnected / .invalid transitions are never missed.
            self.connectedTunnelID = tunnel.id
            observeStatus(manager)

            NSLog("[Turbo] Loaded. Starting VPN tunnel...")
            try manager.connection.startVPNTunnel()
            NSLog("[Turbo] startVPNTunnel() called successfully")
        } catch {
            NSLog("[Turbo] Connection error: %@", error.localizedDescription)
            self.connectedTunnelID = nil
            self.statusMessage = error.localizedDescription
            _connectLock = false
            throw error
        }
    }

    func disconnect() {
        Task { @MainActor in
            await disconnectAsync()
        }
    }

    func disconnectAsync() async {
        _userDisconnecting = true
        _connectLock = false
        // Disable on-demand so iOS/macOS doesn't auto-reconnect after user disconnect
        if let mgr = manager {
            mgr.isOnDemandEnabled = false
            do {
                try await mgr.saveToPreferences()
            } catch {
                NSLog("[Turbo] Failed to disable On-Demand before disconnect: %@",
                      error.localizedDescription)
            }
            mgr.connection.stopVPNTunnel()
        }
    }

    func toggle(tunnel: TunnelConfig) async throws {
        guard !_connectLock else {
            NSLog("[Turbo] toggle() BLOCKED by _connectLock")
            return
        }
        if connectedTunnelID == tunnel.id && status != .disconnected {
            // Same tunnel — toggle off
            await disconnectAsync()
        } else if status == .disconnected {
            // Nothing connected — start this one
            try await connect(tunnel: tunnel)
        } else {
            // Different tunnel is connected — switch: disconnect first, then connect new
            await disconnectAsync()
            // Wait until the tunnel is fully disconnected (up to 5 s)
            for _ in 0..<100 {
                if status == .disconnected { break }
                try await Task.sleep(nanoseconds: 50_000_000) // 50 ms
            }
            guard status == .disconnected else {
                let err = NSError(
                    domain: "com.mciart.turbo.app",
                    code: 11,
                    userInfo: [
                        NSLocalizedDescriptionKey:
                            "Previous tunnel did not finish disconnecting in time; please try again.",
                    ]
                )
                self.statusMessage = err.localizedDescription
                throw err
            }
            try await connect(tunnel: tunnel)
        }
    }

    // MARK: - Manager Loading

    private func loadExistingManager() {
        Task { @MainActor in
            do {
                let managers = try await NETunnelProviderManager.loadAllFromPreferences()
                NSLog("[Turbo] Found %d existing VPN managers", managers.count)
                for (i, mgr) in managers.enumerated() {
                    if let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol {
                        NSLog("[Turbo] Manager[%d]: bundle=%@, desc=%@", i,
                              proto.providerBundleIdentifier ?? "nil",
                              mgr.localizedDescription ?? "nil")
                    }
                }

                // Prefer an active manager, then an enabled one, then the first owned by us.
                let ourManagers = managers.filter { mgr in
                    (mgr.protocolConfiguration as? NETunnelProviderProtocol)?
                        .providerBundleIdentifier == TurboConstants.tunnelBundleID
                }
                let ours = ourManagers.first { $0.connection.status != .disconnected }
                    ?? ourManagers.first { $0.isEnabled }
                    ?? ourManagers.first
                if let existing = ours {
                    self.manager = existing
                    self.status = existing.connection.status
                    observeStatus(existing)

                    if let proto = existing.protocolConfiguration as? NETunnelProviderProtocol,
                       let idStr = proto.providerConfiguration?["tunnel_id"] as? String {
                        self.connectedTunnelID = UUID(uuidString: idStr)
                    }
                }
            } catch {
                NSLog("[Turbo] Failed to load VPN managers: %@", error.localizedDescription)
            }
        }
    }

    /// Finds an existing manager for the given tunnel ID, or creates a new one.
    private func loadOrCreateManager(for tunnel: TunnelConfig) async throws -> NETunnelProviderManager {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        NSLog("[Turbo] loadOrCreate: %d managers found", managers.count)

        // Find existing manager by tunnel_id in providerConfiguration
        let existing = managers.first { mgr in
            guard let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol,
                  let config = proto.providerConfiguration,
                  let idStr = config["tunnel_id"] as? String else { return false }
            return idStr == tunnel.id.uuidString
        }

        if let existing {
            NSLog("[Turbo] Reusing existing VPN manager for tunnel: %@", tunnel.name)
            self.manager = existing
            return existing
        }

        NSLog("[Turbo] Creating new VPN manager for tunnel: %@", tunnel.name)
        let mgr = NETunnelProviderManager()
        self.manager = mgr
        return mgr
    }

    // MARK: - Status Observation

    private func observeStatus(_ manager: NETunnelProviderManager) {
        if let old = statusObserver {
            NotificationCenter.default.removeObserver(old)
        }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: manager.connection,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                let newStatus = manager.connection.status
                NSLog("[Turbo] Status changed: %@ (raw=%d, userDisconnecting=%d)",
                      newStatus.displayName, newStatus.rawValue, self._userDisconnecting ? 1 : 0)
                self.status = newStatus

                switch newStatus {
                case .disconnected, .invalid:
                    if self._userDisconnecting || newStatus == .invalid {
                        self.connectedTunnelID = nil
                        self._userDisconnecting = false
                        NSLog("[Turbo] Tunnel stopped (%@)", newStatus.displayName)
                    } else {
                        // iOS killed/restarted extension — keep connectedTunnelID
                        // so UI stays correct when iOS auto-reconnects
                        NSLog("[Turbo] Extension disconnected (will auto-reconnect), keeping tunnel ID")
                    }
                    self.stopMetricsPolling()
                    self._connectLock = false

                case .connected:
                    // Restore connectedTunnelID from config if we lost it somehow
                    if self.connectedTunnelID == nil,
                       let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
                       let idStr = proto.providerConfiguration?["tunnel_id"] as? String {
                        self.connectedTunnelID = UUID(uuidString: idStr)
                        NSLog("[Turbo] Restored connectedTunnelID from config: %@", idStr)
                    }
                    self.startMetricsPolling()
                    self._connectLock = false

                case .reasserting:
                    NSLog("[Turbo] iOS is re-establishing tunnel connection")

                default:
                    break
                }
            }
        }
        self.status = manager.connection.status
        if status == .connected {
            startMetricsPolling()
            _connectLock = false
        } else if status == .disconnected || status == .invalid {
            _connectLock = false
        }
    }

    // MARK: - Metrics Polling

    private func startMetricsPolling() {
        metricsTimer?.invalidate()
        metricsTimer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            self?.fetchMetrics()
        }
        fetchMetrics() // immediate first fetch
    }

    private func stopMetricsPolling() {
        metricsTimer?.invalidate()
        metricsTimer = nil
        metrics.bytesSent = 0
        metrics.bytesReceived = 0
        metrics.uptime = 0
        metrics.activeProtocol = ""
    }

    private func fetchMetrics() {
        guard let session = manager?.connection as? NETunnelProviderSession else { return }
        do {
            try session.sendProviderMessage(Data([0x01])) { [weak self] response in
                guard let data = response,
                      let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
                else { return }
                DispatchQueue.main.async {
                    self?.metrics.bytesSent = (json["bytes_sent"] as? UInt64) ?? 0
                    self?.metrics.bytesReceived = (json["bytes_received"] as? UInt64) ?? 0
                    self?.metrics.uptime = (json["uptime"] as? Int) ?? 0
                    self?.metrics.activeProtocol = (json["active_protocol"] as? String) ?? ""
                }
            }
        } catch {
            // Extension not running or IPC failed — ignore
        }
    }

    // MARK: - Profile Management

    /// Removes the VPN profile for a deleted tunnel from iOS Settings.
    func removeVPNProfile(for tunnel: TunnelConfig) {
        Task {
            do {
                let managers = try await NETunnelProviderManager.loadAllFromPreferences()
                for mgr in managers {
                    guard let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol,
                          let config = proto.providerConfiguration,
                          let idStr = config["tunnel_id"] as? String,
                          idStr == tunnel.id.uuidString else { continue }
                    // If this tunnel is currently connected, stop it first
                    if mgr.connection.status != .disconnected {
                        mgr.connection.stopVPNTunnel()
                    }
                    try await mgr.removeFromPreferences()
                    NSLog("[Turbo] Removed VPN profile for tunnel: %@", tunnel.name)
                    if self.connectedTunnelID == tunnel.id {
                        self.connectedTunnelID = nil
                    }
                    return
                }
                NSLog("[Turbo] No VPN profile found for tunnel: %@", tunnel.name)
            } catch {
                NSLog("[Turbo] Failed to remove VPN profile: %@", error.localizedDescription)
            }
        }
    }

    /// Updates the VPN profile name in iOS Settings when a tunnel is renamed.
    func renameVPNProfile(for tunnel: TunnelConfig) {
        Task {
            do {
                let managers = try await NETunnelProviderManager.loadAllFromPreferences()
                for mgr in managers {
                    guard let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol,
                          let config = proto.providerConfiguration,
                          let idStr = config["tunnel_id"] as? String,
                          idStr == tunnel.id.uuidString else { continue }
                    mgr.localizedDescription = tunnel.name
                    try await mgr.saveToPreferences()
                    NSLog("[Turbo] Renamed VPN profile to: %@", tunnel.name)
                    return
                }
            } catch {
                NSLog("[Turbo] Failed to rename VPN profile: %@", error.localizedDescription)
            }
        }
    }

    /// Syncs the saved provider configuration (TOML snapshot) of a tunnel's
    /// VPN profile after the config was edited or a pin was inserted, so the
    /// next `startVPNTunnel()` (including an iOS on-demand auto-restart)
    /// uses the edited TOML. A tunnel that is already running is not
    /// disturbed: the extension reads its TOML once, at start.
    func syncProviderConfig(for tunnel: TunnelConfig) {
        Task {
            do {
                let managers = try await NETunnelProviderManager.loadAllFromPreferences()
                for mgr in managers {
                    guard let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol,
                          let config = proto.providerConfiguration,
                          let idStr = config["tunnel_id"] as? String,
                          idStr == tunnel.id.uuidString else { continue }
                    TurboKeychain.saveToml(tunnel.tomlContent, for: tunnel.id.uuidString)
                    proto.providerConfiguration = [
                        "tunnel_id": tunnel.id.uuidString,
                    ]
                    proto.serverAddress = tunnel.serverDisplay
                    mgr.protocolConfiguration = proto
                    try await mgr.saveToPreferences()
                    NSLog("[Turbo] Synced provider configuration for tunnel: %@", tunnel.name)
                    return
                }
            } catch {
                NSLog("[Turbo] Failed to sync provider configuration: %@",
                      error.localizedDescription)
            }
        }
    }

    /// Runs `turbo_validate_config` off the main thread; nil when valid.
    private func validateConfig(_ tunnel: TunnelConfig) async -> String? {
        let toml = tunnel.tomlContent
        return await Task.detached(priority: .utility) {
            TurboConfigBridge.validateConfig(toml)
        }.value
    }

    // MARK: - Helpers

    var isConnected: Bool { status == .connected }
    var isConnecting: Bool { status == .connecting }
    var isDisconnecting: Bool { status == .disconnecting }
    var isActive: Bool { isConnected || isConnecting }
}

/// High-frequency metrics isolated from VPNManager to prevent
/// unnecessary re-renders of views that only need connection status.
@Observable
class VPNMetrics {
    var bytesSent: UInt64 = 0
    var bytesReceived: UInt64 = 0
    var uptime: Int = 0
    var activeProtocol: String = ""
}

/// Connect was refused because the stored TOML is invalid. `message` is the
/// sanitised error text from `turbo_validate_config` (no secret values).
struct TurboConfigValidationError: LocalizedError {
    let message: String

    var errorDescription: String? { message }
}

// MARK: - Status Display Extensions

extension NEVPNStatus {
    var displayName: String {
        switch self {
        case .invalid: "Invalid"
        case .disconnected: "Disconnected"
        case .connecting: "Connecting..."
        case .connected: "Connected"
        case .reasserting: "Reconnecting..."
        case .disconnecting: "Disconnecting..."
        @unknown default: "Unknown"
        }
    }
}
