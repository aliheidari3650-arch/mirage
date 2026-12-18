// Shared constants and Keychain storage between the main app and the Network Extension
import Foundation
import Security

enum TurboConstants {
    /// App Group identifier for sharing non-sensitive metadata between app and extension
    static let appGroupID = "group.com.mciart.turbo"

    /// Bundle identifier for the Network Extension
    static let tunnelBundleID = "com.mciart.turbo.tunnel"

    /// Shared Keychain service identifier for encrypted tunnel TOML configs
    static let keychainService = "com.mciart.turbo.tunnels"

    /// Resolved Keychain Access Group (`$(AppIdentifierPrefix)group.com.mciart.turbo`)
    /// when signed with an Apple Development/Distribution team so the main app
    /// and the Network Extension share Keychain items cleanly. Returns `nil` in
    /// unsigned/simulator builds where `AppIdentifierPrefix` is unset.
    static var keychainAccessGroup: String? {
        guard let prefix = Bundle.main.object(forInfoDictionaryKey: "AppIdentifierPrefix") as? String else {
            return nil
        }
        let trimmed = prefix.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("$") else { return nil }
        return trimmed + appGroupID
    }

    /// UserDefaults suite shared between app and extension (metadata only; NO secrets)
    static var sharedDefaults: UserDefaults {
        UserDefaults(suiteName: appGroupID) ?? .standard
    }

    /// Directory for storing non-sensitive tunnel metadata
    static var configDirectory: URL {
        let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: appGroupID
        ) ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let dir = container.appendingPathComponent("Tunnels", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }
}

/// Keychain storage for tunnel TOML configurations containing passwords and
/// camouflage secrets. Protected with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`
/// so on-demand VPN reconnects work after unlock without leaking secrets into
/// iCloud/Finder backups or unencrypted App Group plist files.
enum TurboKeychain {
    private static func baseQuery(for tunnelID: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: TurboConstants.keychainService,
            kSecAttrAccount as String: tunnelID,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let accessGroup = TurboConstants.keychainAccessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    static func saveToml(_ toml: String, for tunnelID: String) -> Bool {
        guard let data = toml.data(using: .utf8) else { return false }
        var query = baseQuery(for: tunnelID)
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]

        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            for (k, v) in attributes {
                query[k] = v
            }
            let addStatus = SecItemAdd(query as CFDictionary, nil)
            if addStatus != errSecSuccess {
                NSLog("[TurboKeychain] SecItemAdd failed for %@: OSStatus=%d", tunnelID, addStatus)
            }
            return addStatus == errSecSuccess
        }
        if status != errSecSuccess {
            NSLog("[TurboKeychain] SecItemUpdate failed for %@: OSStatus=%d", tunnelID, status)
        }
        return status == errSecSuccess
    }

    static func loadToml(for tunnelID: String) -> String? {
        var query = baseQuery(for: tunnelID)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            if status != errSecItemNotFound {
                NSLog("[TurboKeychain] SecItemCopyMatching failed for %@: OSStatus=%d", tunnelID, status)
            }
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    static func deleteToml(for tunnelID: String) {
        let query = baseQuery(for: tunnelID)
        let status = SecItemDelete(query as CFDictionary)
        if status != errSecSuccess && status != errSecItemNotFound {
            NSLog("[TurboKeychain] SecItemDelete failed for %@: OSStatus=%d", tunnelID, status)
        }
    }
}
