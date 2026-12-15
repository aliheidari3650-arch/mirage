// Swift-friendly wrapper around the one-shot libmirage_ffi config helpers.
//
// Unlike MirageBridge (extension-only: tunnel instance, packet callbacks),
// these helpers need no handle and never touch a tunnel: the app target
// links libmirage_ffi solely for them, so validation, the TOFU pin fetch and
// pin insertion all work while no VPN tunnel is running.
//
// All calls are synchronous and can block (the pin fetch for up to its
// timeout) — call them from a background context, e.g. inside
// `Task.detached`. Error texts are sanitised by the library: they never
// contain the camouflage secret, the password or a rejected pin value, and
// are safe to show in the UI and safe to log.
import Foundation

// MARK: - One-shot config helpers

enum MirageConfigBridge {
    /// A fetched server pin plus the sanitised certificate summary returned
    /// by the library. The summary is attacker-controlled text already
    /// neutralised by mirage (no control/bidi characters, length-capped).
    struct FetchedPin {
        let pin: String
        let summary: String
    }

    /// Error thrown by the FFI helpers; `message` is sanitised (secret-free).
    struct ConfigError: LocalizedError {
        let code: Int
        let message: String

        var errorDescription: String? { message }
    }

    /// Validates a TOML client configuration with mirage's real loader
    /// (parse + `ClientConfig::validate`), exactly like `mirage_create()`
    /// will at tunnel start.
    ///
    /// - Returns: `nil` when the configuration is valid, otherwise the
    ///   sanitised error text to show next to the editor.
    static func validateConfig(_ toml: String) -> String? {
        var err = MirageError()
        let valid = toml.withCString { cStr in
            mirage_validate_config(cStr, &err)
        }
        if valid { return nil }
        return message(from: err)
    }

    /// Fetches the server's public-key pin over TLS, using host/port/SNI and
    /// the camouflage settings from the config.
    ///
    /// The config is parsed but not validated, so a mirage config without
    /// pins can bootstrap itself. In mirage mode the fetch authenticates
    /// with `camouflage.secret` like a real client; a missing secret is
    /// refused before any connection is opened.
    ///
    /// The result is trust-on-first-use: show the TOFU warning and the
    /// sanitised summary, and only insert the pin after the user confirms.
    static func fetchServerPin(_ toml: String, timeoutMs: UInt32 = 10_000) throws -> FetchedPin {
        var err = MirageError()
        // A pin is always "sha256/" + 44 base64 chars (51 bytes + NUL = 52);
        // 64 leaves margin. The sanitised summary is capped by the library
        // (~700 chars, up to 4 bytes each in UTF-8), so 4096 always fits.
        var pinBuf = [CChar](repeating: 0, count: 64)
        var summaryBuf = [CChar](repeating: 0, count: 4096)
        let ok = toml.withCString { cStr in
            pinBuf.withUnsafeMutableBufferPointer { pinPtr in
                summaryBuf.withUnsafeMutableBufferPointer { summaryPtr in
                    mirage_fetch_server_pin(
                        cStr,
                        timeoutMs,
                        pinPtr.baseAddress,
                        UInt(pinPtr.count),
                        summaryPtr.baseAddress,
                        UInt(summaryPtr.count),
                        &err
                    )
                }
            }
        }
        guard ok else {
            throw ConfigError(code: Int(err.code), message: message(from: err))
        }
        return FetchedPin(pin: string(from: pinBuf), summary: string(from: summaryBuf))
    }

    /// Inserts a pin into `camouflage.server_pins`, preserving comments and
    /// formatting, and returns the edited TOML.
    ///
    /// The pin is validated (`sha256/<base64>`), the result is re-validated
    /// as a whole config, and a too-small buffer is an error — the output is
    /// never truncated. The input size plus 256 bytes always suffices.
    static func insertPin(_ toml: String, pin: String) throws -> String {
        var err = MirageError()
        let capacity = max(toml.utf8.count + pin.utf8.count + 256, 1)
        var outBuf = [CChar](repeating: 0, count: capacity)
        let ok = toml.withCString { tomlC in
            pin.withCString { pinC in
                outBuf.withUnsafeMutableBufferPointer { outPtr in
                    mirage_insert_pin(
                        tomlC,
                        pinC,
                        outPtr.baseAddress,
                        UInt(outPtr.count),
                        &err
                    )
                }
            }
        }
        guard ok else {
            throw ConfigError(code: Int(err.code), message: message(from: err))
        }
        return string(from: outBuf)
    }

    // MARK: - C buffer helpers

    /// Decodes the NUL-terminated message of a `MirageError`.
    private static func message(from err: MirageError) -> String {
        withUnsafePointer(to: err.message) {
            $0.withMemoryRebound(to: CChar.self, capacity: 256) {
                String(cString: $0)
            }
        }
    }

    /// Decodes a NUL-terminated C buffer as a string.
    private static func string(from buffer: [CChar]) -> String {
        buffer.withUnsafeBufferPointer { ptr in
            guard let base = ptr.baseAddress else { return "" }
            return String(cString: base)
        }
    }
}
