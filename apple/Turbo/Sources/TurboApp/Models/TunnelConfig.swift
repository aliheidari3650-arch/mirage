// Tunnel configuration model — represents a saved TOML config
import Foundation

/// A single VPN tunnel configuration.
struct TunnelConfig: Identifiable, Codable, Hashable {
    let id: UUID
    var name: String
    var tomlContent: String
    var createdAt: Date

    // Parsed fields (computed from TOML for display)
    var serverHost: String {
        parseTOMLValue(key: "host", section: "server") ?? "unknown"
    }

    var serverPort: Int {
        Int(parseTOMLValue(key: "port", section: "server") ?? "443") ?? 443
    }

    var serverDisplay: String {
        serverHost
    }

    /// "host:port" display form; IPv6 literals are bracketed (and never
    /// double-bracketed) so the port separator stays unambiguous.
    var serverHostPort: String {
        let host = serverHost
        if host.contains(":") && !host.hasPrefix("[") {
            return "[\(host)]:\(serverPort)"
        }
        return "\(host):\(serverPort)"
    }

    /// Transport protocols in priority order, e.g. "tcp, udp, websocket, grpc".
    var protocols: String {
        let raw = parseTOMLValue(key: "protocols", section: "transport") ?? "tcp"
        // Strip TOML array formatting: ["udp", "tcp"] → udp, tcp
        return raw
            .replacingOccurrences(of: "[", with: "")
            .replacingOccurrences(of: "]", with: "")
            .replacingOccurrences(of: "\"", with: "")
            .replacingOccurrences(of: "'", with: "")
            .trimmingCharacters(in: .whitespaces)
    }

    var mtu: Int {
        Int(parseTOMLValue(key: "mtu", section: "connection") ?? "1280") ?? 1280
    }

    var camouflageMode: String {
        parseTOMLValue(key: "mode", section: "camouflage") ?? "none"
    }

    // MARK: - New client-config display fields (values never shown)

    /// Per-protocol CDN/WebPKI opt-in, e.g. "websocket: off, grpc: on".
    var cdnDisplay: String {
        "websocket: \(onOff(websocketCDN)), grpc: \(onOff(grpcCDN))"
    }

    var websocketCDN: Bool {
        parseBool(tomlValue("transport.websocket.cdn"))
    }

    var grpcCDN: Bool {
        parseBool(tomlValue("transport.grpc.cdn"))
    }

    /// Only reports whether `camouflage.secret` is set — the secret value
    /// itself is never exposed anywhere in the UI.
    var secretConfigured: Bool {
        !(tomlValue("camouflage.secret") ?? "").isEmpty
    }

    var secretDisplay: String {
        secretConfigured ? "Configured" : "Not configured"
    }

    /// Number of configured `camouflage.server_pins` entries. Pins are public
    /// key hashes, but the UI only ever shows the count.
    var pinCount: Int {
        guard let pins = tomlValue("camouflage.server_pins") else { return 0 }
        return pins.components(separatedBy: "sha256/").count - 1
    }

    var pinsDisplay: String {
        switch pinCount {
        case 0: "None configured"
        case 1: "1 pin configured"
        default: "\(pinCount) pins configured"
        }
    }

    init(
        id: UUID = UUID(),
        name: String,
        tomlContent: String,
        createdAt: Date = Date()
    ) {
        self.id = id
        self.name = name
        self.tomlContent = tomlContent
        self.createdAt = createdAt
    }

    // MARK: - TOML value lookup

    /// Simple TOML value parser (extracts value for key in section).
    private func parseTOMLValue(key: String, section: String) -> String? {
        tomlValue("\(section).\(key)")
    }

    /// Line-based lookup of a dotted key path (`"camouflage.secret"`,
    /// `"transport.websocket.cdn"`) supporting the TOML shapes Turbo
    /// configs use: `[section]` headers (quoted or not), dotted keys,
    /// quoted keys, one-level inline tables, and arrays spanning multiple
    /// lines. Lines inside multiline strings are skipped so a fake
    /// `secret = "..."` inside a value is never mistaken for a key.
    ///
    /// Heuristic parser for display only — correctness is enforced by
    /// `turbo_validate_config` / `turbo_insert_pin` on the Rust side.
    private func tomlValue(_ path: String) -> String? {
        let leaf = path.split(separator: ".").last.map(String.init) ?? path
        let lines = tomlContent.components(separatedBy: .newlines)
        var section = ""
        var multiline: String?

        var index = 0
        while index < lines.count {
            let line = lines[index].trimmingCharacters(in: .whitespaces)
            index += 1

            // Inside a multiline string: everything is value content until
            // the closing delimiter.
            if let delimiter = multiline {
                if line.hasSuffix(delimiter) { multiline = nil }
                continue
            }
            if line.isEmpty || line.hasPrefix("#") { continue }

            // Section header ([name], ["name"]; a table with an = is an
            // inline-table assignment handled below).
            if line.hasPrefix("["), line.hasSuffix("]"), !line.contains("=") {
                section = unquote(
                    String(line.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
                )
                continue
            }

            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = unquote(String(line[..<eq]).trimmingCharacters(in: .whitespaces))
            var value = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespaces)

            // A multiline string value: swallow following lines.
            if value.hasPrefix("\"\"\"") && !value.dropFirst(3).hasSuffix("\"\"\"") {
                multiline = "\"\"\""
            } else if value.hasPrefix("'''") && !value.dropFirst(3).hasSuffix("'''") {
                multiline = "'''"
            }

            let fullKey = section.isEmpty ? key : "\(section).\(key)"
            if fullKey == path {
                // A multiline array value: keep consuming lines until the
                // brackets balance (pins are often written across lines).
                if value.hasPrefix("[") {
                    while !bracketsBalanced(value), index < lines.count {
                        value += " " + lines[index].trimmingCharacters(in: .whitespaces)
                        index += 1
                    }
                }
                return strippedValue(value)
            }
            // One-level inline table: `camouflage = { secret = "x", ... }`.
            if value.hasPrefix("{"), value.hasSuffix("}"), "\(fullKey).\(leaf)" == path {
                return inlineTableValue(in: value, key: leaf).map(strippedValue)
            }
        }
        return nil
    }

    /// True when "[" and "]" occurrences in `value` balance (display
    /// heuristic — Turbo array entries never contain quoted brackets).
    private func bracketsBalanced(_ value: String) -> Bool {
        var depth = 0
        for ch in value {
            if ch == "[" { depth += 1 } else if ch == "]" { depth -= 1 }
        }
        return depth == 0
    }

    /// Extracts `key`'s value from the contents of a `{ ... }` inline table.
    private func inlineTableValue(in table: String, key: String) -> String? {
        let inner = table.dropFirst().dropLast()
        for pair in inner.split(separator: ",") {
            guard let eq = pair.firstIndex(of: "=") else { continue }
            let pairKey = unquote(String(pair[..<eq]).trimmingCharacters(in: .whitespaces))
            if pairKey == key {
                return String(pair[pair.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }

    /// Strips outer quotes and (outside quotes) a trailing comment.
    private func strippedValue(_ value: String) -> String {
        var v = value
        if !v.hasPrefix("\"") && !v.hasPrefix("'"), let hash = v.firstIndex(of: "#") {
            v = String(v[..<hash]).trimmingCharacters(in: .whitespaces)
        }
        if v.count >= 2,
           (v.hasPrefix("\"") && v.hasSuffix("\"")) || (v.hasPrefix("'") && v.hasSuffix("'")) {
            v = String(v.dropFirst().dropLast())
        }
        return v
    }

    /// Strips one level of surrounding quotes from a TOML key.
    private func unquote(_ key: String) -> String {
        var k = key.trimmingCharacters(in: .whitespaces)
        if k.count >= 2,
           (k.hasPrefix("\"") && k.hasSuffix("\"")) || (k.hasPrefix("'") && k.hasSuffix("'")) {
            k = String(k.dropFirst().dropLast())
        }
        return k
    }

    private func parseBool(_ raw: String?) -> Bool {
        guard let raw = raw?.trimmingCharacters(in: .whitespaces).lowercased() else { return false }
        return raw == "true" || raw == "1"
    }

    private func onOff(_ value: Bool) -> String {
        value ? "on" : "off"
    }
}
