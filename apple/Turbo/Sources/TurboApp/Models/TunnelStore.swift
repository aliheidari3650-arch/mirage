// Persistent tunnel configuration storage
import Foundation

/// Manages saving/loading tunnel configurations.
@Observable
class TunnelStore {
    var tunnels: [TunnelConfig] = []

    private let storageKey = "turbo.tunnels"

    init() {
        load()
    }

    // MARK: - CRUD

    func add(_ tunnel: TunnelConfig) {
        if !TurboKeychain.saveToml(tunnel.tomlContent, for: tunnel.id.uuidString) {
            NSLog("[TunnelStore] Warning: Keychain save failed when adding tunnel %@", tunnel.id.uuidString)
        }
        tunnels.append(tunnel)
        save()
    }

    func remove(at offsets: IndexSet) {
        for idx in offsets where tunnels.indices.contains(idx) {
            TurboKeychain.deleteToml(for: tunnels[idx].id.uuidString)
        }
        tunnels.remove(atOffsets: offsets)
        save()
    }

    func remove(_ tunnel: TunnelConfig) {
        TurboKeychain.deleteToml(for: tunnel.id.uuidString)
        tunnels.removeAll { $0.id == tunnel.id }
        save()
    }

    func update(_ tunnel: TunnelConfig) {
        if let index = tunnels.firstIndex(where: { $0.id == tunnel.id }) {
            if !TurboKeychain.saveToml(tunnel.tomlContent, for: tunnel.id.uuidString) {
                NSLog("[TunnelStore] Warning: Keychain save failed when updating tunnel %@", tunnel.id.uuidString)
            }
            tunnels[index] = tunnel
            save()
        }
    }

    // MARK: - Import

    /// Imports a tunnel from a TOML file URL.
    func importFromFile(_ url: URL) throws -> TunnelConfig {
        // Security-scoped resource access required on iOS for sandboxed file picker URLs
        let accessing = url.startAccessingSecurityScopedResource()
        defer { if accessing { url.stopAccessingSecurityScopedResource() } }

        let content = try String(contentsOf: url, encoding: .utf8)
        let name = url.deletingPathExtension().lastPathComponent
        let tunnel = TunnelConfig(name: name, tomlContent: content)
        add(tunnel)
        return tunnel
    }

    // MARK: - Persistence

    private func save() {
        // Store TOML secrets strictly in Keychain; persist scrubbed metadata
        // (empty tomlContent) in App Group UserDefaults ONLY when Keychain write
        // succeeds, so unsigned/locked-keychain sessions never wipe user configs.
        let persisted = tunnels.map { tunnel -> TunnelConfig in
            let savedInKeychain = TurboKeychain.saveToml(tunnel.tomlContent, for: tunnel.id.uuidString)
            if !savedInKeychain {
                NSLog("[TunnelStore] Keychain save failed for %@; preserving config in storage", tunnel.id.uuidString)
            }
            return TunnelConfig(
                id: tunnel.id,
                name: tunnel.name,
                tomlContent: savedInKeychain ? "" : tunnel.tomlContent,
                createdAt: tunnel.createdAt
            )
        }
        guard let data = try? JSONEncoder().encode(persisted) else { return }
        TurboConstants.sharedDefaults.set(data, forKey: storageKey)
    }

    private func load() {
        let defaults = TurboConstants.sharedDefaults
        guard let data = defaults.data(forKey: storageKey),
              let loaded = try? JSONDecoder().decode([TunnelConfig].self, from: data)
        else {
            return
        }

        var needsMigrationScrub = false
        tunnels = loaded.map { item in
            let idStr = item.id.uuidString
            if let secretToml = TurboKeychain.loadToml(for: idStr) {
                if !item.tomlContent.isEmpty {
                    needsMigrationScrub = true
                }
                return TunnelConfig(
                    id: item.id,
                    name: item.name,
                    tomlContent: secretToml,
                    createdAt: item.createdAt
                )
            } else if !item.tomlContent.isEmpty {
                // Legacy plaintext record in UserDefaults: migrate to Keychain
                // and scrub UserDefaults only if Keychain write succeeds.
                if TurboKeychain.saveToml(item.tomlContent, for: idStr) {
                    needsMigrationScrub = true
                }
                return item
            } else {
                return item
            }
        }

        if needsMigrationScrub {
            save()
        }
    }
}
