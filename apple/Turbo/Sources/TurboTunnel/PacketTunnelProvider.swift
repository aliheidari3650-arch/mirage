// Network Extension — handles the actual VPN tunnel
// Integrates with the Rust core via TurboBridge (libturbo_ffi)
import NetworkExtension
import os.log

// MARK: - Packet Write Buffer (batches downlink packets to reduce memory pressure)

/// Accumulates packets from Rust callbacks and flushes them in batches
/// to `packetFlow.writePackets()`. The flush is wrapped in `autoreleasepool`
/// because the Rust/tokio callback thread has no ObjC autorelease pool —
/// without it, bridged NSArray/NSData/NSNumber objects accumulate unboundedly.
///
/// Latency strategy: immediate flush after each append(), with a 50ms fallback timer.
/// This gives near-zero downlink latency while still coalescing bursts naturally
/// (multiple packets arrive within the same lock window → single writePackets call).
private final class PacketWriteBuffer {
    private static let afInet = NSNumber(value: AF_INET)
    private static let afInet6 = NSNumber(value: AF_INET6)
    /// Hard queue cap to prevent unbounded memory growth under iOS's 50 MB jetsam limit.
    private static let maxQueuedPackets = 256

    private let lock = NSLock()
    private var packets: [Data] = []
    private var protocols: [NSNumber] = []
    private let maxBatch = 64
    private weak var provider: PacketTunnelProvider?
    private let flushQueue = DispatchQueue(label: "com.mciart.turbo.flush", qos: .userInteractive)
    private var flushScheduled = false

    init(provider: PacketTunnelProvider) {
        self.provider = provider
        packets.reserveCapacity(maxBatch)
        protocols.reserveCapacity(maxBatch)
    }

    /// Adds a packet to the buffer (dropping oldest if at cap) and schedules a
    /// serialized flush on `flushQueue` so `writePackets` never reorders TCP segments
    /// and no idle background timer wakes the extension when quiet.
    func append(_ data: Data) {
        let proto: NSNumber
        if let firstByte = data.first {
            let version = (firstByte >> 4) & 0x0F
            proto = (version == 6) ? Self.afInet6 : Self.afInet
        } else {
            proto = Self.afInet
        }

        let shouldSchedule: Bool
        lock.lock()
        if packets.count >= Self.maxQueuedPackets {
            packets.removeFirst()
            protocols.removeFirst()
        }
        packets.append(data)
        protocols.append(proto)
        if !flushScheduled {
            flushScheduled = true
            shouldSchedule = true
        } else {
            shouldSchedule = false
        }
        lock.unlock()

        if shouldSchedule {
            flushQueue.async { [weak self] in
                self?.drainOnFlushQueue()
            }
        }
    }

    /// Triggers an immediate serialized drain on `flushQueue`.
    func flush() {
        flushQueue.async { [weak self] in
            self?.drainOnFlushQueue()
        }
    }

    /// Drains all queued packets strictly serially on `flushQueue`.
    /// Wrapped in `autoreleasepool` so bridged ObjC arrays are released immediately.
    private func drainOnFlushQueue() {
        while true {
            lock.lock()
            if packets.isEmpty {
                flushScheduled = false
                lock.unlock()
                return
            }
            let take = min(packets.count, maxBatch)
            let batch: [Data]
            let protos: [NSNumber]
            if take == packets.count {
                batch = packets
                protos = protocols
                packets = []
                protocols = []
                packets.reserveCapacity(maxBatch)
                protocols.reserveCapacity(maxBatch)
            } else {
                batch = Array(packets.prefix(take))
                protos = Array(protocols.prefix(take))
                packets.removeFirst(take)
                protocols.removeFirst(take)
            }
            lock.unlock()

            _ = autoreleasepool {
                provider?.packetFlow.writePackets(batch, withProtocols: protos)
            }
        }
    }
}

class PacketTunnelProvider: NEPacketTunnelProvider {
    private static let log = Logger(subsystem: "com.mciart.turbo.tunnel", category: "tunnel")
    private static let memLog = Logger(subsystem: "com.mciart.turbo.tunnel", category: "memory")
    private let stateLock = NSLock()
    /// Dedicated non-Tokio serial queue for stopping and deallocating
    /// `TurboBridge` so `turbo_destroy` never runs on a Tokio worker thread.
    private let teardownQueue = DispatchQueue(label: "com.mciart.turbo.teardown")
    private var bridge: TurboBridge?
    /// Batched packet writer for downlink (Rust → TUN)
    private var writeBuffer: PacketWriteBuffer?
    /// Server-assigned NE settings, populated by onTunnelConfig before completionHandler
    private var pendingSettings: NEPacketTunnelNetworkSettings?
    /// Set when the server-assigned config carried no usable address of
    /// either family: the tunnel start must fail instead of applying
    /// routeless settings.
    private var pendingSettingsError: String?
    /// Address families carried by the tunnel. The family the server did
    /// NOT assign is routed into the tunnel with a placeholder address and
    /// dropped here (`startReadingPackets`), so its traffic never leaks
    /// through the physical interface while the UI shows "Connected".
    private var carriesIPv4 = false
    private var carriesIPv6 = false
    /// Placeholder addresses for blackholed families: 192.0.2.1 is
    /// TEST-NET-1 (documentation range, never routed on real networks) and
    /// fd00:: is an unrouted ULA.
    private static let ipv4BlackholeAddress = "192.0.2.1"
    private static let ipv6BlackholeAddress = "fd00::"
    /// Memory monitoring timer
    private var memoryTimer: DispatchSourceTimer?
    /// KVO observation for defaultPath (physical network change detection)
    private var pathObservation: NSKeyValueObservation?
    /// Skip the first defaultPath KVO callback (caused by routing table setup)
    private var skipNextPathChange = false
    /// Guard against double network-change restarts
    private var networkChangeRestarting = false

    private func teardownBridgeAsync(_ bridge: TurboBridge?, then done: (() -> Void)? = nil) {
        guard let bridge else {
            done?()
            return
        }
        teardownQueue.async {
            bridge.stop()
            // `bridge` drops cleanly here on `teardownQueue` (never a Tokio thread).
            done?()
        }
    }

    private func currentBridge() -> TurboBridge? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return bridge
    }

    private func currentWriteBuffer() -> PacketWriteBuffer? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return writeBuffer
    }

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        Self.log.info("startTunnel called")
        #if os(iOS)
        let availMB = Double(os_proc_available_memory()) / 1_048_576.0
        let footprintMB = Double(Self.physicalFootprint()) / 1_048_576.0
        Self.memLog.debug("📊 INIT footprint=\(footprintMB, privacy: .public) MB avail=\(availMB, privacy: .public) MB")
        #endif

        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let config = proto.providerConfiguration
        else {
            Self.log.error("Missing tunnel configuration")
            completionHandler(NSError(
                domain: "com.mciart.turbo.tunnel",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Missing tunnel configuration"]
            ))
            return
        }

        // Prefer Keychain-backed TOML via `tunnel_id`; fall back to legacy
        // `config_toml` only during upgrade before the user reconnects.
        let toml: String?
        if let tunnelId = config["tunnel_id"] as? String,
           let keychainToml = TurboKeychain.loadToml(for: tunnelId)
        {
            toml = keychainToml
        } else {
            toml = config["config_toml"] as? String
        }

        guard let toml, !toml.isEmpty else {
            Self.log.error("Missing tunnel configuration in Keychain")
            completionHandler(NSError(
                domain: "com.mciart.turbo.tunnel",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Missing tunnel configuration"]
            ))
            return
        }

        Self.log.info("Got TOML config (\(toml.count, privacy: .public) bytes)")

        // Parse config for fallback values
        let parsed = parseTOML(toml)
        let serverHost = parsed["server.host"] ?? proto.serverAddress ?? "127.0.0.1"

        // Resolve hostname → IPv4 for NEPacketTunnelNetworkSettings
        let serverIP = resolveHostname(serverHost) ?? "0.0.0.0"
        Self.log.info("Server: \(serverHost, privacy: .public) → IP: \(serverIP, privacy: .public)")

        // ── CRITICAL ORDER ──
        // 1. Start Rust bridge FIRST (before VPN routes exist — avoids DNS loop)
        // 2. Wait for onTunnelConfig → apply NE settings with SERVER-ASSIGNED address
        // 3. Then onStatusChange(Connected) → call completionHandler

        let bridge = TurboBridge()
        stateLock.lock()
        self.bridge = bridge
        stateLock.unlock()

        do {
            try bridge.create(configToml: toml)
            Self.log.info("TurboBridge created successfully")
        } catch {
            Self.log.error("Failed to create bridge: \(error.localizedDescription, privacy: .public)")
            stateLock.lock()
            self.bridge = nil
            stateLock.unlock()
            completionHandler(NSError(
                domain: "com.mciart.turbo.tunnel",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "Failed to create bridge: \(error)"]
            ))
            return
        }

        // Track if completionHandler has been called (thread-safe)
        var completed = false
        let lock = NSLock()

        func completeOnce(_ error: Error?) {
            lock.lock()
            let shouldComplete = !completed
            completed = true
            lock.unlock()
            guard shouldComplete else { return }
            if error != nil {
                stateLock.lock()
                let staleBridge = self.bridge
                let staleBuf = self.writeBuffer
                self.bridge = nil
                self.writeBuffer = nil
                stateLock.unlock()
                staleBuf?.flush()
                self.teardownBridgeAsync(staleBridge)
            }
            completionHandler(error)
        }

        // Timeout: if Rust doesn't connect in 30s, fail
        DispatchQueue.main.asyncAfter(deadline: .now() + 30) {
            lock.lock()
            let isCompleted = completed
            lock.unlock()
            if !isCompleted {
                Self.log.error("⏰ Connection timeout")
                completeOnce(NSError(
                    domain: "com.mciart.turbo.tunnel",
                    code: 3,
                    userInfo: [NSLocalizedDescriptionKey: "Connection timeout"]
                ))
            }
        }

        bridge.start(
            onPacketWrite: { [weak self] data in
                self?.currentWriteBuffer()?.append(data)
            },
            onStatusChange: { [weak self] status, message in
                let msg = message ?? ""
                PacketTunnelProvider.log.info("🔄 Rust status: \(status.displayName, privacy: .public) - \(msg, privacy: .public)")

                if status == .connected {
                    // Rust connected! Apply NE settings (already built from onTunnelConfig)
                    // and tell the system the tunnel is up.
                    guard let self else { return }

                    // A config with no usable address of either family must
                    // fail the start: "connected" with routeless settings
                    // would be a total bypass.
                    if let settingsError = self.pendingSettingsError {
                        Self.log.error("❌ \(settingsError, privacy: .public)")
                        completeOnce(NSError(
                            domain: "com.mciart.turbo.tunnel",
                            code: 6,
                            userInfo: [NSLocalizedDescriptionKey: settingsError]
                        ))
                        return
                    }

                    guard self.pendingSettings != nil else {
                        Self.log.warning("⚠️ Connected but no tunnel config received — using fallback")
                        // Fallback: TOML-derived settings (legacy key, IPv4)
                        // with the same family-safety as the server path.
                        guard let fallbackAddress = self.ipv4Network(
                            (parsed["interface.address"] ?? "10.7.0.2") + "/32"
                        ) else {
                            // No parseable address: refuse rather than install
                            // routeless settings.
                            completeOnce(NSError(
                                domain: "com.mciart.turbo.tunnel",
                                code: 6,
                                userInfo: [NSLocalizedDescriptionKey:
                                    "No usable tunnel address in the fallback configuration"]
                            ))
                            return
                        }
                        let fallbackSettings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: serverIP)
                        self.applyFamilySettings(
                            v4: fallbackAddress,
                            v6: nil,
                            includedRoutes: [],
                            excludedRoutes: [],
                            dnsServers: [],
                            to: fallbackSettings
                        )
                        fallbackSettings.mtu = NSNumber(value: 1280)
                        self.pendingSettings = fallbackSettings
                        self.applyPendingSettingsAndComplete(completeOnce: completeOnce)
                        return
                    }

                    Self.log.info("✅ Rust connected — applying server-assigned network settings")
                    self.applyPendingSettingsAndComplete(completeOnce: completeOnce)
                } else if status == .error || status == .disconnected {
                    // Connection error — report failure
                    Self.log.error("❌ Rust connection error: \(message ?? "unknown", privacy: .public)")
                    #if os(iOS)
                    let mem = Double(os_proc_available_memory()) / 1_048_576.0
                    Self.log.info("📊 Memory at error: \(mem, privacy: .public) MB")
                    #endif
                    // If tunnel was already up, completeOnce is a no-op.
                    // In that case, tear down the tunnel so iOS can auto-restart it.
                    lock.lock()
                    let wasCompleted = completed
                    lock.unlock()
                    if wasCompleted {
                        Self.log.error("🔄 Rust died after tunnel was up — calling cancelTunnelWithError for auto-restart")
                        self?.cancelTunnelWithError(NSError(
                            domain: "com.mciart.turbo.tunnel",
                            code: 5,
                            userInfo: [NSLocalizedDescriptionKey: message ?? "Rust connection lost"]
                        ))
                    } else {
                        completeOnce(NSError(
                            domain: "com.mciart.turbo.tunnel",
                            code: 4,
                            userInfo: [NSLocalizedDescriptionKey: message ?? "Rust connection error"]
                        ))
                    }
                }
            },
            onTunnelConfig: { [weak self] config in
                // This fires BEFORE onStatusChange(Connected) with server-assigned addresses
                PacketTunnelProvider.log.info("🎯 Tunnel config from server: addr=\(config.clientAddress, privacy: .public), v6=\(config.clientAddressV6, privacy: .public), mtu=\(config.mtu, privacy: .public), excludedRoutes=\(config.excludedRoutes.description, privacy: .public)")
                guard let self else { return }
                if let settings = self.buildNetworkSettings(from: config, serverIP: serverIP) {
                    self.pendingSettings = settings
                } else {
                    // No usable address of either family: refusing beats
                    // installing settings with no routes (total bypass).
                    self.pendingSettings = nil
                    self.pendingSettingsError =
                        "The server assigned no usable tunnel address of either family"
                }
            }
        )

        Self.log.info("bridge.start() returned — waiting for Rust to connect...")
    }

    /// Applies pending NE settings and calls completionHandler.
    private func applyPendingSettingsAndComplete(completeOnce: @escaping (Error?) -> Void) {
        guard let settings = pendingSettings else {
            completeOnce(nil)
            return
        }

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error {
                Self.log.error("❌ Failed to set network settings: \(error.localizedDescription, privacy: .public)")
                completeOnce(error)
                return
            }
            Self.log.info("✅ Network settings applied — tunnel is UP")
            guard let self else { completeOnce(nil); return }
            let buf = PacketWriteBuffer(provider: self)
            self.stateLock.lock()
            self.writeBuffer = buf
            self.stateLock.unlock()
            self.startReadingPackets()
            self.startMemoryMonitoring()
            self.startDefaultPathObservation()
            completeOnce(nil)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        Self.log.info("stopTunnel called (reason: \(Self.stopReasonName(reason), privacy: .public) / \(reason.rawValue, privacy: .public))")
        #if os(iOS)
        let availMB = Double(os_proc_available_memory()) / 1_048_576.0
        Self.log.info("📊 Memory at stop: \(availMB, privacy: .public) MB")
        #endif
        memoryTimer?.cancel()
        memoryTimer = nil
        pathObservation?.invalidate()
        pathObservation = nil
        stateLock.lock()
        let buf = writeBuffer
        let activeBridge = bridge
        writeBuffer = nil
        bridge = nil
        stateLock.unlock()
        buf?.flush()
        teardownBridgeAsync(activeBridge) {
            completionHandler()
        }
    }

    // MARK: - Network Change Detection

    /// Observe `defaultPath` to detect physical network changes (WiFi ↔ Cellular).
    /// On change, cancel the tunnel so iOS restarts it fresh.
    private func startDefaultPathObservation() {
        skipNextPathChange = true
        pathObservation = observe(\.defaultPath, options: []) { [weak self] provider, _ in
            guard let self else { return }
            if self.skipNextPathChange {
                self.skipNextPathChange = false
                Self.log.info("📡 defaultPath: skipping initial change (routing setup)")
                return
            }
            guard !self.networkChangeRestarting else { return }
            guard let newPath = provider.defaultPath, newPath.status == .satisfied else {
                Self.log.info("📡 defaultPath: network unavailable")
                return
            }
            Self.log.info("📡 defaultPath changed — restarting tunnel")
            self.networkChangeRestarting = true
            self.cancelTunnelWithError(nil)
        }
        Self.log.info("📡 defaultPath observation started")
    }

    private static func stopReasonName(_ reason: NEProviderStopReason) -> String {
        switch reason {
        case .none: return "none"
        case .userInitiated: return "userInitiated"
        case .providerFailed: return "providerFailed"
        case .noNetworkAvailable: return "noNetworkAvailable"
        case .unrecoverableNetworkChange: return "unrecoverableNetworkChange"
        case .providerDisabled: return "providerDisabled"
        case .authenticationCanceled: return "authenticationCanceled"
        case .configurationFailed: return "configurationFailed"
        case .idleTimeout: return "idleTimeout"
        case .configurationDisabled: return "configurationDisabled"
        case .configurationRemoved: return "configurationRemoved"
        case .superceded: return "superceded"
        case .userLogout: return "userLogout"
        case .userSwitch: return "userSwitch"
        case .connectionFailed: return "connectionFailed"
        case .sleep: return "sleep"
        case .appUpdate: return "appUpdate"
        case .internalError: return "internalError"
        @unknown default: return "unknown(\(reason.rawValue))"
        }
    }

    // MARK: - App ↔ Extension IPC

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        // The main app sends messages to request metrics
        guard let bridge = currentBridge() else {
            completionHandler?(nil)
            return
        }
        let m = bridge.metrics
        // FFI uptime: counted by the Rust core from the tunnel-connected
        // event and reset when the connection ends — no local start date to
        // drift across extension restarts.
        let uptime = Int(m.uptimeSeconds)

        // Pack metrics as JSON
        let dict: [String: Any] = [
            "bytes_sent": m.bytesSent,
            "bytes_received": m.bytesReceived,
            "packets_sent": m.packetsSent,
            "packets_received": m.packetsReceived,
            "uptime": uptime,
            "active_protocol": m.activeProtocol,
        ]
        if let data = try? JSONSerialization.data(withJSONObject: dict) {
            completionHandler?(data)
        } else {
            completionHandler?(nil)
        }
    }

    // MARK: - Packet Forwarding

    /// Continuously reads packets from the TUN interface and sends them to Rust.
    /// Uses ARC-safe batch FFI call (`TurboBridge.sendPackets`) under lock.
    private func startReadingPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self, let bridge = self.currentBridge() else { return }

            var packetsToSend: [Data] = []
            // A family the tunnel does not carry is routed here only to be
            // blackholed: drop it before it reaches the Rust core, which
            // would otherwise forward it through the tunnel. With both
            // families carried (the common case) nothing is filtered.
            if self.carriesIPv4 && self.carriesIPv6 {
                packetsToSend = packets
            } else {
                for (index, packet) in packets.enumerated() {
                    let isIPv6 = protocols[index].int32Value == AF_INET6
                    if isIPv6 == self.carriesIPv6 {
                        packetsToSend.append(packet)
                    }
                }
            }

            if packetsToSend.count == 1 {
                // Fast path for single packet — avoid array allocation
                _ = bridge.sendPacket(packetsToSend[0])
            } else if !packetsToSend.isEmpty {
                _ = bridge.sendPackets(packetsToSend)
            }
            self.startReadingPackets()
        }
    }

    // MARK: - Memory Monitoring

    /// Monitors available memory and flushes buffers to prevent OOM kills.
    /// iOS Network Extensions have ~15MB limit; exceeding it causes silent termination.
    private func startMemoryMonitoring() {
        #if os(iOS)
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        timer.schedule(deadline: .now() + 1, repeating: 2)
        timer.setEventHandler { [weak self] in
            let available = os_proc_available_memory()
            let availMB = Double(available) / 1_048_576.0
            let footprint = Self.physicalFootprint()
            let footprintMB = Double(footprint) / 1_048_576.0
            Self.memLog.debug("MEM footprint=\(footprintMB, privacy: .public) MB avail=\(availMB, privacy: .public) MB")
            if availMB < 3.0 {
                Self.memLog.error("CRITICAL footprint=\(footprintMB, privacy: .public) MB avail=\(availMB, privacy: .public) MB")
                self?.currentWriteBuffer()?.flush()
            } else if availMB < 5.0 {
                Self.memLog.warning("LOW footprint=\(footprintMB, privacy: .public) MB avail=\(availMB, privacy: .public) MB")
                self?.currentWriteBuffer()?.flush()
            }
        }
        timer.resume()
        self.memoryTimer = timer
        #endif
    }

    /// Returns the physical footprint in bytes — this is the exact metric jetsam uses to kill.
    private static func physicalFootprint() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) { infoPtr in
            infoPtr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { ptr in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), ptr, &count)
            }
        }
        return kr == KERN_SUCCESS ? UInt64(info.phys_footprint) : 0
    }

    // MARK: - Helpers

    /// An interface address plus its prefix length parsed from a
    /// `"addr/prefix"` tunnel-config string.
    private struct TunnelAddress {
        let address: String
        let prefix: Int
    }

    /// Parses an IPv4 `"a.b.c.d/prefix"` tunnel address; nil for every other
    /// family or an unparseable value.
    private func ipv4Network(_ cidr: String) -> TunnelAddress? {
        let parts = cidr.split(separator: "/")
        guard let address = parts.first.map(String.init),
              !address.isEmpty,
              !address.contains(":") else { return nil }
        var addr = in_addr()
        guard inet_pton(AF_INET, address, &addr) == 1 else { return nil }
        let prefix = parts.count > 1 ? Int(parts[1]) ?? 32 : 32
        guard prefix >= 0, prefix <= 32 else { return nil }
        return TunnelAddress(address: address, prefix: prefix)
    }

    /// Parses an IPv6 `"x::y/prefix"` tunnel address; nil for every other
    /// family or an unparseable value.
    private func ipv6Network(_ cidr: String) -> TunnelAddress? {
        guard cidr.contains(":") else { return nil }
        let parts = cidr.split(separator: "/")
        guard let address = parts.first.map(String.init), !address.isEmpty else { return nil }
        var addr = in6_addr()
        guard inet_pton(AF_INET6, address, &addr) == 1 else { return nil }
        let prefix = parts.count > 1 ? Int(parts[1]) ?? 64 : 64
        guard prefix >= 0, prefix <= 128 else { return nil }
        return TunnelAddress(address: address, prefix: prefix)
    }

    /// Builds `NEPacketTunnelNetworkSettings` from a server-assigned tunnel
    /// config, or `nil` when neither family's address parses (the tunnel
    /// must then fail instead of applying routeless settings).
    ///
    /// `clientAddress` is the PRIMARY tunnel network and
    /// `clientAddressV6` the SECONDARY network of the opposite family (the
    /// `_v6` naming is legacy): on an IPv6-primary server the primary field
    /// holds the IPv6 address (e.g. "fd00::2/64") and the secondary the
    /// IPv4 one. Both fields are classified by family here.
    ///
    /// A family the server did NOT assign is *blackholed*: its settings get
    /// a placeholder address and a default included route, so that family's
    /// traffic flows into this extension and is dropped
    /// (`startReadingPackets`), never via the physical interface — a
    /// single-family tunnel must not leak the other family outside the VPN.
    private func buildNetworkSettings(
        from config: TurboTunnelNetworkConfig,
        serverIP: String
    ) -> NEPacketTunnelNetworkSettings? {
        // Classify both tunnel addresses by family: the primary may be IPv4
        // or IPv6, and the secondary is of the opposite family (or absent).
        let v4 = ipv4Network(config.clientAddress) ?? ipv4Network(config.clientAddressV6)
        let v6 = ipv6Network(config.clientAddress) ?? ipv6Network(config.clientAddressV6)

        guard v4 != nil || v6 != nil else {
            Self.log.error("Neither tunnel address parsed: addr=\(config.clientAddress, privacy: .public), v6=\(config.clientAddressV6, privacy: .public)")
            return nil
        }

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: serverIP)
        applyFamilySettings(
            v4: v4,
            v6: v6,
            includedRoutes: config.routes,
            excludedRoutes: config.excludedRoutes,
            dnsServers: config.dnsServers,
            to: settings
        )
        settings.mtu = NSNumber(value: config.mtu > 0 ? Int(config.mtu) : 1280)
        return settings
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        Self.log.info("System entering sleep; flushing pending packets")
        writeBuffer?.flush()
        completionHandler()
    }

    override func wake() {
        Self.log.info("System woke from sleep")
    }

    /// Applies per-family `NEIPv4Settings`/`NEIPv6Settings` to `settings`,
    /// blackholing the family that was not assigned, plus per-family DNS.
    private func applyFamilySettings(
        v4: TunnelAddress?,
        v6: TunnelAddress?,
        includedRoutes: [String],
        excludedRoutes: [String],
        dnsServers: [String],
        to settings: NEPacketTunnelNetworkSettings
    ) {
        carriesIPv4 = v4 != nil
        carriesIPv6 = v6 != nil

        // Parse configured included routes per family (if any). When empty,
        // fall back to full-tunnel default routes.
        var configuredV4Included: [NEIPv4Route] = []
        var configuredV6Included: [NEIPv6Route] = []
        for route in includedRoutes {
            let parts = route.split(separator: "/")
            guard let dest = parts.first.map(String.init),
                  let rawPrefix = parts.last.flatMap({ Int($0) })
            else { continue }
            if dest.contains(":") {
                guard carriesIPv6 else { continue }
                let prefix = min(max(rawPrefix, 0), 128)
                configuredV6Included.append(NEIPv6Route(
                    destinationAddress: dest,
                    networkPrefixLength: prefix as NSNumber
                ))
            } else {
                guard carriesIPv4 else { continue }
                let prefix = min(max(rawPrefix, 0), 32)
                let mask = prefix == 0 ? UInt32(0) : ~UInt32(0) << (32 - prefix)
                let maskStr = "\((mask >> 24) & 0xFF).\((mask >> 16) & 0xFF).\((mask >> 8) & 0xFF).\(mask & 0xFF)"
                configuredV4Included.append(NEIPv4Route(
                    destinationAddress: dest,
                    subnetMask: maskStr
                ))
            }
        }

        // Excluded routes are already family-tagged ("::/x" vs "a.b.c.d/x")
        // and only honored for a family the tunnel actually carries: an
        // exclusion on a blackholed family would leak through the underlay.
        // Prefixes are clamped before the shift below.
        var ipv4Excluded: [NEIPv4Route] = []
        var ipv6Excluded: [NEIPv6Route] = []
        for route in excludedRoutes {
            let parts = route.split(separator: "/")
            guard let dest = parts.first.map(String.init),
                  let rawPrefix = parts.last.flatMap({ Int($0) })
            else { continue }
            if dest.contains(":") {
                guard carriesIPv6 else { continue }
                let prefix = min(max(rawPrefix, 0), 128)
                ipv6Excluded.append(NEIPv6Route(
                    destinationAddress: dest,
                    networkPrefixLength: prefix as NSNumber
                ))
            } else {
                guard carriesIPv4 else { continue }
                let prefix = min(max(rawPrefix, 0), 32)
                let mask = prefix == 0 ? UInt32(0) : ~UInt32(0) << (32 - prefix)
                let maskStr = "\((mask >> 24) & 0xFF).\((mask >> 16) & 0xFF).\((mask >> 8) & 0xFF).\(mask & 0xFF)"
                ipv4Excluded.append(NEIPv4Route(
                    destinationAddress: dest,
                    subnetMask: maskStr
                ))
            }
        }

        // IPv4 family (primary or secondary).
        if let v4 = v4 {
            // Use configured routes when provided, else .default() for full tunnel.
            // DO NOT use includeAllNetworks=true in VPNManager — it creates a compulsory
            // NECP agent that ignores excludedRoutes.
            var ipv4Included: [NEIPv4Route] = configuredV4Included.isEmpty
                ? [NEIPv4Route.default()]
                : configuredV4Included

            // Use /32 on the interface to avoid creating a connected route for
            // the VPN subnet; add the VPN subnet as an explicit included route
            // instead — without this, the home network's 10.x route (more
            // specific than default) would capture VPN subnet traffic.
            let ipv4 = NEIPv4Settings(addresses: [v4.address], subnetMasks: ["255.255.255.255"])
            if v4.prefix > 0 && v4.prefix <= 32 {
                let addrParts = v4.address.split(separator: ".").compactMap { UInt32($0) }
                if addrParts.count == 4 {
                    let addrInt = (addrParts[0] << 24) | (addrParts[1] << 16) | (addrParts[2] << 8) | addrParts[3]
                    let mask = ~UInt32(0) << (32 - v4.prefix)
                    let netInt = addrInt & mask
                    let netStr = "\((netInt >> 24) & 0xFF).\((netInt >> 16) & 0xFF).\((netInt >> 8) & 0xFF).\(netInt & 0xFF)"
                    let maskStr = "\((mask >> 24) & 0xFF).\((mask >> 16) & 0xFF).\((mask >> 8) & 0xFF).\(mask & 0xFF)"
                    ipv4Included.append(NEIPv4Route(destinationAddress: netStr, subnetMask: maskStr))
                    Self.log.debug("Added VPN subnet route: \(netStr, privacy: .public)/\(v4.prefix, privacy: .public)")
                }
            }
            ipv4.includedRoutes = ipv4Included
            if !ipv4Excluded.isEmpty {
                ipv4.excludedRoutes = ipv4Excluded
            }
            Self.log.info("IPv4: addr=\(v4.address, privacy: .public) \(ipv4Included.count, privacy: .public) included + \(ipv4Excluded.count, privacy: .public) excluded routes")
            settings.ipv4Settings = ipv4
        } else {
            // No IPv4 was assigned: blackhole IPv4 instead of letting it
            // leak via the physical interface. No excluded routes here —
            // every exclusion would be an IPv4 leak.
            let blackhole = NEIPv4Settings(
                addresses: [Self.ipv4BlackholeAddress],
                subnetMasks: ["255.255.255.255"]
            )
            blackhole.includedRoutes = [NEIPv4Route.default()]
            settings.ipv4Settings = blackhole
            Self.log.info("IPv4: no IPv4 tunnel address — blackholing IPv4 (dropped in the extension)")
        }

        // IPv6 family (primary or secondary).
        if let v6 = v6 {
            let ipv6 = NEIPv6Settings(addresses: [v6.address], networkPrefixLengths: [v6.prefix as NSNumber])

            // Use configured routes when provided, else .default() + VPN subnet.
            var ipv6Included: [NEIPv6Route] = configuredV6Included.isEmpty
                ? [NEIPv6Route.default()]
                : configuredV6Included
            if v6.prefix > 0 && v6.prefix <= 128 {
                // Compute network address by zeroing host bits
                var addr = in6_addr()
                if inet_pton(AF_INET6, v6.address, &addr) == 1 {
                    var bytes = withUnsafeBytes(of: &addr) { Array($0) }
                    // Zero out host bits beyond the prefix
                    let fullBytes = v6.prefix / 8
                    let remainBits = v6.prefix % 8
                    if remainBits > 0 && fullBytes < 16 {
                        bytes[fullBytes] &= ~UInt8(0) << (8 - remainBits)
                    }
                    for i in (fullBytes + (remainBits > 0 ? 1 : 0))..<16 {
                        bytes[i] = 0
                    }
                    // Convert back to string
                    var netAddr = in6_addr()
                    _ = bytes.withUnsafeBytes { ptr in
                        memcpy(&netAddr, ptr.baseAddress!, 16)
                    }
                    var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    inet_ntop(AF_INET6, &netAddr, &buf, socklen_t(INET6_ADDRSTRLEN))
                    let netStr = String(cString: buf)
                    ipv6Included.append(NEIPv6Route(
                        destinationAddress: netStr,
                        networkPrefixLength: v6.prefix as NSNumber
                    ))
                    Self.log.debug("Added VPN IPv6 subnet route: \(netStr, privacy: .public)/\(v6.prefix, privacy: .public)")
                }
            }
            ipv6.includedRoutes = ipv6Included
            if !ipv6Excluded.isEmpty {
                ipv6.excludedRoutes = ipv6Excluded
            }
            Self.log.info("IPv6: addr=\(v6.address, privacy: .public) \(ipv6Included.count, privacy: .public) included + \(ipv6Excluded.count, privacy: .public) excluded routes")
            settings.ipv6Settings = ipv6
        } else {
            // No IPv6 was assigned: blackhole IPv6 (::/0 into the tunnel,
            // dropped in the extension) so dual-stack apps cannot bypass the
            // VPN — including their DNS-over-IPv6 lookups.
            let blackhole = NEIPv6Settings(
                addresses: [Self.ipv6BlackholeAddress],
                networkPrefixLengths: [128 as NSNumber]
            )
            blackhole.includedRoutes = [NEIPv6Route.default()]
            settings.ipv6Settings = blackhole
            Self.log.info("IPv6: no IPv6 tunnel address — blackholing IPv6 (dropped in the extension)")
        }

        // DNS servers must be reachable through the tunnel's own families:
        // a resolver of a blackholed family would either be dropped (no
        // answers) or, worse, queried via the underlay. Filter to the
        // carried families; fall back to well-known resolvers of those
        // families only.
        var dns = dnsServers.filter { server in
            server.contains(":") ? carriesIPv6 : carriesIPv4
        }
        if dns.isEmpty {
            if carriesIPv4 { dns.append(contentsOf: ["1.1.1.1", "8.8.8.8"]) }
            if carriesIPv6 {
                dns.append(contentsOf: ["2606:4700:4700::1111", "2001:4860:4860::8888"])
            }
        }
        let dnsSettings = NEDNSSettings(servers: dns)
        // Route ALL DNS queries through the tunnel rather than treating tunnel
        // DNS as supplemental split-DNS (prevents plaintext ISP/LAN DNS leaks).
        dnsSettings.matchDomains = [""]
        settings.dnsSettings = dnsSettings
    }

    /// Resolves a hostname to an IP address string (prefers IPv6 if available, falls back to IPv4).
    private func resolveHostname(_ hostname: String) -> String? {
        // Strip surrounding brackets from IPv6 literals ("[::1]" → "::1"):
        // the value can come straight from the TOML `server.host`.
        let hostname = (hostname.hasPrefix("[") && hostname.hasSuffix("]"))
            ? String(hostname.dropFirst().dropLast()) : hostname

        // Already an IPv4 literal?
        var addr4 = in_addr()
        if inet_pton(AF_INET, hostname, &addr4) == 1 { return hostname }

        // Already an IPv6 literal?
        var addr6 = in6_addr()
        if inet_pton(AF_INET6, hostname, &addr6) == 1 { return hostname }

        // Resolve: try all address families (IPv4 + IPv6)
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM

        var result: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(hostname, nil, &hints, &result)
        defer { if result != nil { freeaddrinfo(result) } }

        guard status == 0, let res = result else { return nil }

        if res.pointee.ai_family == AF_INET6 {
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            var sa = res.pointee.ai_addr!.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
            inet_ntop(AF_INET6, &sa.sin6_addr, &buf, socklen_t(INET6_ADDRSTRLEN))
            return String(cString: buf)
        } else {
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            var sa = res.pointee.ai_addr!.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            inet_ntop(AF_INET, &sa.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN))
            return String(cString: buf)
        }
    }


    /// Quick TOML key-value parser
    private func parseTOML(_ content: String) -> [String: String] {
        var result: [String: String] = [:]
        var section = ""
        for line in content.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") {
                section = String(trimmed.dropFirst().dropLast())
            } else if let eqIdx = trimmed.firstIndex(of: "=") {
                let key = trimmed[trimmed.startIndex..<eqIdx].trimmingCharacters(in: .whitespaces)
                var val = trimmed[trimmed.index(after: eqIdx)...].trimmingCharacters(in: .whitespaces)
                if val.hasPrefix("\"") && val.hasSuffix("\"") && val.count >= 2 {
                    val = String(val.dropFirst().dropLast())
                }
                let fullKey = section.isEmpty ? key : "\(section).\(key)"
                result[fullKey] = val
            }
        }
        return result
    }
}
