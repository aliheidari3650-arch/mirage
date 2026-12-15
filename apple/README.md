# Turbo for Apple (macOS + iOS)

Native Turbo VPN client for macOS and iOS, built on the same Rust core as
the CLI and the desktop GUI. The app lives in `apple/Turbo` and contains two
targets:

| Target | Role |
| --- | --- |
| **Turbo** (app) | SwiftUI UI: import/edit whole TOML configs, validate them, fetch or paste server pins, start/stop tunnels via `NETunnelProviderManager`. |
| **TurboTunnel** (Network Extension) | `NEPacketTunnelProvider` that runs the Rust core (`libturbo_ffi.a`) and bridges packets to `packetFlow`. |

## Build

```sh
# 1. Rust static library for all Apple platforms
#    (also regenerates turbo-ffi/include/turbo_ffi.h via cbindgen)
./resources/scripts/build-apple.sh          # release, all 4 targets
./resources/scripts/build-apple.sh --debug

# 2. Xcode project (optional; the committed project.pbxproj also works)
cd apple/Turbo && xcodegen generate

# 3. Open apple/Turbo/Turbo.xcodeproj, pick a signing team, ⌘R
```

`apple/Turbo/build.sh` runs a plain host `cargo build -p turbo-ffi` (host
architecture only; it does not populate the per-triple iOS device/simulator
library paths that `CrossPlatform.xcconfig` expects — use
`resources/scripts/build-apple.sh` for those) and, when `xcodegen` is
available, regenerates the Xcode project. Note `build-apple.sh` exports
`MACOSX_DEPLOYMENT_TARGET=13.0` while `project.yml` and the macOS packager
target 14.0. The per-SDK library
search paths live in `CrossPlatform.xcconfig`; keep `project.yml` and the
committed `project.pbxproj` in sync when targets change.

## Configuration management (stage 6D-apple)

The app edits **whole TOML configs** and exposes everything the new client
config allows, mirroring the desktop GUI:

- **Validation on save/import/connect** via `turbo_validate_config` (parse +
  `ClientConfig::validate`). The error text is sanitised by the library — it
  never contains the password or `camouflage.secret` — and is shown inline in
  the tunnel's detail view.
- **Detail view** shows protocols (including `websocket`/`grpc`), the
  per-protocol CDN opt-in (`transport.websocket.cdn`,
  `transport.grpc.cdn`), the camouflage mode, whether `camouflage.secret` is
  configured (never its value) and the number of `camouflage.server_pins`
  entries (pins are public key hashes, but only the count is shown).
- **Fetch server pin** opens a TLS connection to the configured server and
  reports its public-key pin (`sha256/<base64>`) plus a sanitised certificate
  subject. The confirmation dialog shows the TOFU warning *first*: a fetched
  pin is trust-on-first-use and must be compared with the operator's
  `turbo pin --cert <server_cert.pem>` output before it is inserted into
  `camouflage.server_pins`. In turbo mode the fetch authenticates with
  `camouflage.secret`, exactly like a real client connection.
- **Paste pin** validates and inserts a pin printed by the server operator;
  both insertion paths use `turbo_insert_pin`, which preserves comments and
  formatting and re-validates the edited config.
- Pin and TOML edits are disabled while the tunnel is running; the stored VPN
  profile is re-synced after an edit so the next start uses the new TOML.

The three helpers are one-shot FFI calls that need no tunnel instance, so the
**app target links `libturbo_ffi.a`** (through `TurboConfigBridge.swift`).
`TurboBridge.swift` (full tunnel instance) remains extension-only: the
extension process does not exist while the tunnel is disconnected, so the
app cannot use `NETunnelProviderSession` IPC for validation or pin fetches.

## Tunnel address families

`TurboTunnelConfig.client_address` is the *primary* tunnel network and
`client_address_v6` the *secondary* network of the opposite family (`_v6` is
a legacy field name): an IPv6-primary server puts e.g. `fd00::2/64` in the
primary field and `10.9.8.17/24` in the secondary. The provider classifies
both fields by family and configures `NEIPv6Settings`/`NEIPv4Settings`
accordingly, with default routes per family.

**Single-family tunnels blackhole the other family**: when the server assigns
only an IPv4 address, the provider still installs IPv6 settings — a placeholder
ULA (`fd00::/128`) with an included `::/0` default route — so IPv6 traffic
(including DNS-over-IPv6) flows *into* the extension and is dropped there in
`startReadingPackets`, instead of following the physical default route while
the UI shows "Connected". The IPv6-only case is symmetric (placeholder
`192.0.2.1` (TEST-NET-1) with `0.0.0.0/0`). The included route is a default
route, so a more-specific route on the physical interface (a connected LAN
prefix, link-local, multicast) can still win for those destinations. If
neither family's address parses, the tunnel start fails with an error instead
of applying routeless settings. DNS servers are filtered to the carried
families (a resolver of the blackholed family would be dropped or leak via the
underlay); if the filtered list is empty (no servers configured, or all of them
belong to the blackholed family), public resolvers of the carried family are
used (`1.1.1.1`/`8.8.8.8` or `2606:4700:4700::1111`/`2001:4860:4860::8888`), so
configured servers are not necessarily the ones used. Excluded routes are only
honored for a carried family — an exclusion on a blackholed family would be a
leak. macOS/iOS CI must verify NetworkExtension accepts these placeholder
settings.

Uptime in the app's statistics comes from the Rust core
(`turbo_get_metrics().uptime_seconds`), which counts from the
tunnel-connected event and resets when the connection ends.

## Clean-break identifiers & migration from Mirage

Turbo uses clean-break Apple identifiers:

- App bundle ID: `com.mciart.turbo` (was `com.mciart.mirage`)
- Network Extension bundle ID: `com.mciart.turbo.tunnel` (was `com.mciart.mirage.tunnel`)
- App Group ID: `group.com.mciart.turbo` (was `group.com.mciart.mirage`)

Changing the bundle IDs and App Group ID creates a new macOS/iOS sandbox and
App Group container, so existing Mirage users should re-import their `.toml`
tunnel profiles into Turbo and remove the old Mirage VPN profile in System
Settings / iOS Settings. Profiles are not migrated automatically: the old
`group.com.mciart.mirage` App Group container is not readable by the new app.

## What macOS CI must verify (Swift cannot be compiled off-Apple)

1. `xcodebuild` builds the **Turbo** app and **TurboTunnel** extension for
   macOS (arm64 + x86_64) and iOS (device + simulator), with the app target
   linking `-lturbo_ffi` (see `OTHER_LDFLAGS` in `project.pbxproj` /
   `project.yml`).
2. `xcodegen generate` from `project.yml` reproduces the committed
   `project.pbxproj` semantics (per-SDK `LIBRARY_SEARCH_PATHS`, both
   deployment targets, `SUPPORTED_PLATFORMS`), and the regenerated project
   still builds.
3. UI: import a TOML file → validation error is shown if invalid; edit the
   TOML via "Edit Configuration…" → save → the sanitised error appears
   inline; the detail view shows protocols incl. websocket/grpc, the CDN
   per-protocol flags, camouflage mode, secret configured (yes/no) and the
   pin count.
4. "Fetch server pin" against a test server: TOFU warning first, then
   host:port, pin and sanitised subject; **Cancel is the default button**
   (Return must not insert); "Insert into Config" persists the pin (comments
   preserved) and the pin count increases. "Paste pin" rejects a malformed
   pin without echoing it.
5. IPv6-primary server: the provider applies `NEIPv6Settings` from the
   primary address and `NEIPv4Settings` from the secondary. Single-family
   servers: the unassigned family is blackholed (placeholder address +
   default route, packets dropped in the extension) — verify with
   NetworkExtension that dual-stack apps cannot bypass an IPv4-only tunnel,
   that DNS of the blackholed family is filtered, and that a config with no
   parseable address of either family fails the start. Uptime is non-zero
   while connected.
6. Secrets never appear in logs, alerts or the UI (manual review of Console
   output while fetching/validating configs containing secrets — config
   errors are rendered by Turbo's `user_safe_config_error`, which reports
   only location/kind/key-path, never source text).

## Layout

```
apple/Turbo/
├── project.yml                 # XcodeGen spec (mirrors the committed .xcodeproj)
├── CrossPlatform.xcconfig      # per-SDK libturbo_ffi.a search paths
├── BridgingHeader.h           # imports turbo_ffi.h
├── Sources/TurboApp/          # app target (UI + config helpers)
│   ├── Models/                # TunnelConfig (TOML display fields), TunnelStore
│   ├── Views/                 # list/detail/menu-bar/editor + pin sheets
│   └── Managers/              # VPNManager (NE manager), TurboConfigBridge (FFI)
├── Sources/TurboTunnel/       # PacketTunnelProvider (Rust core ↔ packetFlow)
└── Sources/Shared/            # Constants (app group, bundle IDs)
```
