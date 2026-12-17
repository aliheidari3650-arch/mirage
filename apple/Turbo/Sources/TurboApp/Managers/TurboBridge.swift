// Swift-friendly wrapper around the libturbo_ffi C API
import Foundation

/// Swift wrapper for the Turbo VPN FFI layer.
/// Provides a safe, idiomatic Swift interface over the C functions.
final class TurboBridge {
    private let handleLock = NSLock()
    private var handle: OpaquePointer?

    /// The `Unmanaged.passRetained` +1 reference handed to Rust as the
    /// callback context in `start()`. Released exactly once, in `deinit`
    /// after `turbo_destroy(handle)` has returned (see `stop()` for why
    /// the release does not happen in `stop()` itself).
    private var callbackContextPtr: UnsafeMutableRawPointer?
    /// Strong reference keeping the context alive while it is registered
    /// with Rust; dropped together with the `passRetained` reference.
    private var callbackContext: CallbackContext?

    /// Current connection status
    var status: TurboVPNStatus {
        handleLock.lock()
        defer { handleLock.unlock() }
        guard let handle else { return .disconnected }
        let raw = turbo_get_status(handle)
        return TurboVPNStatus(raw)
    }

    /// Current connection metrics
    var metrics: TurboVPNMetrics {
        handleLock.lock()
        defer { handleLock.unlock() }
        guard let handle else { return .zero }
        let raw = turbo_get_metrics(handle)
        return TurboVPNMetrics(raw)
    }

    /// Creates a new Turbo client from a TOML configuration string.
    func create(configToml: String) throws {
        var err = TurboError()
        let ptr = configToml.withCString { cStr in
            turbo_create(cStr, &err)
        }
        guard let ptr else {
            throw TurboBridgeError.createFailed(
                code: Int(err.code),
                message: withUnsafePointer(to: err.message) {
                    $0.withMemoryRebound(to: CChar.self, capacity: 256) {
                        String(cString: $0)
                    }
                }
            )
        }
        handleLock.lock()
        self.handle = ptr
        handleLock.unlock()
    }

    /// Starts the VPN connection asynchronously.
    /// - Parameters:
    ///   - onPacketWrite: Called when Rust has a packet to write to the TUN
    ///   - onStatusChange: Called on status transitions
    ///   - onTunnelConfig: Called after auth with tunnel network settings
    ///
    /// One bridge instance supports one `start()`: a second call while a
    /// context is still registered is ignored (the extra closures are
    /// simply dropped, never retained). After `stop()`, create a new
    /// `TurboBridge` instead of re-starting this one — the retained
    /// context is only released when the bridge is destroyed.
    func start(
        onPacketWrite: @escaping (Data) -> Void,
        onStatusChange: @escaping (TurboVPNStatus, String?) -> Void,
        onTunnelConfig: @escaping (TurboTunnelNetworkConfig) -> Void
    ) {
        handleLock.lock()
        defer { handleLock.unlock() }
        guard let handle else { return }
        guard callbackContextPtr == nil else { return }

        // Store callbacks in a context object that survives across FFI calls.
        // The +1 from passRetained is balanced exactly once in deinit,
        // after turbo_destroy(handle) — see releaseCallbackContextOnce().
        let ctx = CallbackContext(
            onPacketWrite: onPacketWrite,
            onStatusChange: onStatusChange,
            onTunnelConfig: onTunnelConfig
        )
        callbackContext = ctx
        let ctxPtr = Unmanaged.passRetained(ctx).toOpaque()
        callbackContextPtr = ctxPtr

        turbo_start(
            handle,
            // write_cb: Rust → Swift single-packet delivery
            { dataPtr, len, context in
                guard let dataPtr, let context else { return }
                let data = Data(bytes: dataPtr, count: Int(len))
                let ctx = Unmanaged<CallbackContext>.fromOpaque(context).takeUnretainedValue()
                ctx.dispatchPacketWrite(data)
            },
            // status_cb: status change notification
            { rawStatus, messagePtr, context in
                guard let context else { return }
                let ctx = Unmanaged<CallbackContext>.fromOpaque(context).takeUnretainedValue()
                let status = TurboVPNStatus(rawStatus)
                let message = messagePtr.map { String(cString: $0) }
                ctx.dispatchStatusChange(status, message)
            },
            // tunnel_config_cb: tunnel configuration after auth
            { configPtr, context in
                guard let configPtr, let context else { return }
                let ctx = Unmanaged<CallbackContext>.fromOpaque(context).takeUnretainedValue()
                let config = TurboTunnelNetworkConfig(configPtr.pointee)
                ctx.dispatchTunnelConfig(config)
            },
            ctxPtr
        )
    }

    /// Sends a single packet from Swift into the Rust VPN tunnel.
    func sendPacket(_ data: Data) -> Bool {
        handleLock.lock()
        defer { handleLock.unlock() }
        guard let handle else { return false }
        return data.withUnsafeBytes { buffer in
            guard let ptr = buffer.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return false
            }
            return turbo_send_packet(handle, ptr, UInt(buffer.count))
        }
    }

    /// Sends a batch of packets from Swift into the Rust VPN tunnel in one
    /// FFI call, keeping all bridged `NSData` backing buffers alive across
    /// the call under Swift ARC release optimization (`withExtendedLifetime`).
    func sendPackets(_ packets: [Data]) -> Int {
        guard !packets.isEmpty else { return 0 }
        handleLock.lock()
        defer { handleLock.unlock() }
        guard let handle else { return 0 }

        let nsPackets = packets.map { $0 as NSData }
        return withExtendedLifetime(nsPackets) {
            var ptrs: [UnsafePointer<UInt8>?] = nsPackets.map { nsd in
                nsd.length > 0 ? nsd.bytes.assumingMemoryBound(to: UInt8.self) : nil
            }
            var lens = nsPackets.map { UInt($0.length) }
            return ptrs.withUnsafeMutableBufferPointer { ptrsBuf in
                lens.withUnsafeMutableBufferPointer { lensBuf in
                    Int(turbo_send_packets(
                        handle,
                        ptrsBuf.baseAddress,
                        lensBuf.baseAddress,
                        UInt(nsPackets.count)
                    ))
                }
            }
        }
    }

    /// Stops the VPN connection gracefully.
    func stop() {
        handleLock.lock()
        let ctx = callbackContext
        let currentHandle = handle
        handleLock.unlock()

        ctx?.invalidate()

        handleLock.lock()
        defer { handleLock.unlock() }
        guard let h = currentHandle, handle == h else { return }
        turbo_stop(h)
    }

    /// Releases the `passRetained` callback-context reference exactly once.
    /// Must only be called after `turbo_destroy(handle)` has returned, so
    /// no Rust callback can still be running against the context.
    private func releaseCallbackContextOnce() {
        callbackContext?.invalidate()
        if let callbackContextPtr {
            Unmanaged<CallbackContext>.fromOpaque(callbackContextPtr).release()
            self.callbackContextPtr = nil
        }
        callbackContext = nil
    }

    deinit {
        callbackContext?.invalidate()
        handleLock.lock()
        let h = handle
        handle = nil
        handleLock.unlock()
        if let h {
            turbo_stop(h)
            turbo_destroy(h)
        }
        releaseCallbackContextOnce()
    }
}

// MARK: - Callback Context

/// Holds Swift closures that are invoked from C callbacks.
///
/// Callbacks arrive on Rust/Tokio worker threads while `TurboBridge`
/// may concurrently stop from another thread. Every dispatch therefore
/// runs under a recursive lock with a stopped flag: `invalidate()` waits
/// for an in-flight callback to finish (recursive, because a callback's
/// own user closure may re-enter `stop()` on the same thread) and causes
/// all later callbacks to be dropped instead of touching the closures.
private final class CallbackContext {
    let onPacketWrite: (Data) -> Void
    let onStatusChange: (TurboVPNStatus, String?) -> Void
    let onTunnelConfig: (TurboTunnelNetworkConfig) -> Void

    private let lock = NSRecursiveLock()
    private var isStopped = false

    init(
        onPacketWrite: @escaping (Data) -> Void,
        onStatusChange: @escaping (TurboVPNStatus, String?) -> Void,
        onTunnelConfig: @escaping (TurboTunnelNetworkConfig) -> Void
    ) {
        self.onPacketWrite = onPacketWrite
        self.onStatusChange = onStatusChange
        self.onTunnelConfig = onTunnelConfig
    }

    /// Drops all subsequent callbacks; waits for an in-flight callback
    /// (running on another thread) to complete first.
    func invalidate() {
        lock.lock()
        defer { lock.unlock() }
        isStopped = true
    }

    func dispatchPacketWrite(_ data: Data) {
        lock.lock()
        defer { lock.unlock() }
        guard !isStopped else { return }
        onPacketWrite(data)
    }

    func dispatchStatusChange(_ status: TurboVPNStatus, _ message: String?) {
        lock.lock()
        defer { lock.unlock() }
        guard !isStopped else { return }
        onStatusChange(status, message)
    }

    func dispatchTunnelConfig(_ config: TurboTunnelNetworkConfig) {
        lock.lock()
        defer { lock.unlock() }
        guard !isStopped else { return }
        onTunnelConfig(config)
    }
}

// MARK: - Swift Types

enum TurboVPNStatus: Int {
    case disconnected = 0
    case connecting = 1
    case connected = 2
    case error = 3

    init(_ raw: TurboStatus) {
        self = TurboVPNStatus(rawValue: Int(raw.rawValue)) ?? .disconnected
    }

    var displayName: String {
        switch self {
        case .disconnected: "Disconnected"
        case .connecting: "Connecting..."
        case .connected: "Connected"
        case .error: "Error"
        }
    }

    var isActive: Bool {
        self == .connecting || self == .connected
    }
}

struct TurboVPNMetrics {
    let bytesSent: UInt64
    let bytesReceived: UInt64
    let packetsSent: UInt64
    let packetsReceived: UInt64
    let uptimeSeconds: UInt64
    let activeProtocol: String

    static let zero = TurboVPNMetrics(
        bytesSent: 0, bytesReceived: 0,
        packetsSent: 0, packetsReceived: 0,
        uptimeSeconds: 0, activeProtocol: ""
    )

    init(_ raw: TurboMetrics) {
        self.bytesSent = raw.bytes_sent
        self.bytesReceived = raw.bytes_received
        self.packetsSent = raw.packets_sent
        self.packetsReceived = raw.packets_received
        self.uptimeSeconds = raw.uptime_seconds
        self.activeProtocol = withUnsafePointer(to: raw.active_protocol) {
            $0.withMemoryRebound(to: CChar.self, capacity: 16) { String(cString: $0) }
        }
    }

    init(bytesSent: UInt64, bytesReceived: UInt64,
         packetsSent: UInt64, packetsReceived: UInt64,
         uptimeSeconds: UInt64, activeProtocol: String = "") {
        self.bytesSent = bytesSent
        self.bytesReceived = bytesReceived
        self.packetsSent = packetsSent
        self.packetsReceived = packetsReceived
        self.uptimeSeconds = uptimeSeconds
        self.activeProtocol = activeProtocol
    }

    var formattedUptime: String {
        let h = uptimeSeconds / 3600
        let m = (uptimeSeconds % 3600) / 60
        let s = uptimeSeconds % 60
        return String(format: "%02d:%02d:%02d", h, m, s)
    }

    var formattedBytesSent: String { Self.formatBytes(bytesSent) }
    var formattedBytesReceived: String { Self.formatBytes(bytesReceived) }

    private static func formatBytes(_ bytes: UInt64) -> String {
        let formatter = ByteCountFormatter()
        formatter.countStyle = .binary
        return formatter.string(fromByteCount: Int64(bytes))
    }
}

struct TurboTunnelNetworkConfig {
    /// Address families: `clientAddress`/`serverAddress` are the *primary*
    /// tunnel network and `clientAddressV6`/`serverAddressV6` the
    /// *secondary* network of the opposite family (legacy `_V6` naming).
    /// Either family may be primary — detect IPv6 by `:` in the string
    /// instead of assuming IPv4. Secondary fields are empty when absent.
    let clientAddress: String
    let clientAddressV6: String
    let serverAddress: String
    let serverAddressV6: String
    let mtu: UInt16
    let dnsServers: [String]
    let routes: [String]
    let excludedRoutes: [String]

    init(_ raw: TurboTunnelConfig) {
        self.clientAddress = withUnsafePointer(to: raw.client_address) {
            $0.withMemoryRebound(to: CChar.self, capacity: 64) { String(cString: $0) }
        }
        self.clientAddressV6 = withUnsafePointer(to: raw.client_address_v6) {
            $0.withMemoryRebound(to: CChar.self, capacity: 64) { String(cString: $0) }
        }
        self.serverAddress = withUnsafePointer(to: raw.server_address) {
            $0.withMemoryRebound(to: CChar.self, capacity: 64) { String(cString: $0) }
        }
        self.serverAddressV6 = withUnsafePointer(to: raw.server_address_v6) {
            $0.withMemoryRebound(to: CChar.self, capacity: 64) { String(cString: $0) }
        }
        self.mtu = raw.mtu

        // Parse JSON arrays
        let dnsJson = withUnsafePointer(to: raw.dns_servers_json) {
            $0.withMemoryRebound(to: CChar.self, capacity: 512) { String(cString: $0) }
        }
        let routesJson = withUnsafePointer(to: raw.routes_json) {
            $0.withMemoryRebound(to: CChar.self, capacity: 2048) { String(cString: $0) }
        }

        self.dnsServers = (try? JSONDecoder().decode(
            [String].self, from: Data(dnsJson.utf8)
        )) ?? []
        self.routes = (try? JSONDecoder().decode(
            [String].self, from: Data(routesJson.utf8)
        )) ?? []

        let excludedJson = withUnsafePointer(to: raw.excluded_routes_json) {
            $0.withMemoryRebound(to: CChar.self, capacity: 2048) { String(cString: $0) }
        }
        self.excludedRoutes = (try? JSONDecoder().decode(
            [String].self, from: Data(excludedJson.utf8)
        )) ?? []
    }
}

enum TurboBridgeError: LocalizedError {
    case createFailed(code: Int, message: String)

    var errorDescription: String? {
        switch self {
        case .createFailed(_, let message): message
        }
    }
}
