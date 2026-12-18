<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="resources/common/icon@2x.png">
    <source media="(prefers-color-scheme: light)" srcset="resources/common/icon-light.png">
    <img src="resources/common/icon@2x.png" alt="Turbo VPN Logo" width="168">
  </picture>
</p>

<h1 align="center">Turbo VPN</h1>

<p align="center">
  <a href="https://crates.io/crates/turbo-vpn"><img src="https://img.shields.io/crates/v/turbo-vpn.svg" alt="Crates.io"></a>
  <a href="https://docs.rs/turbo-vpn/"><img src="https://docs.rs/turbo-vpn/badge.svg" alt="Documentation"></a>
  <a href="LICENCE"><img src="https://img.shields.io/badge/License-AGPLv3-blue.svg" alt="License: AGPL-3.0"></a>
</p>

> **A stealth L3 VPN written in Rust, built to blend in with ordinary HTTPS traffic.** 🕶️

**English** | [فارسی](README.fa.md) | [简体中文](README.zh-CN.md)

<img src="resources/docs/gui.png" alt="Turbo desktop GUI" width="800">

---

## Contents

1. [What is Turbo?](#what-is-turbo)
2. [How it works](#how-it-works)
3. [Supported platforms and installation](#supported-platforms-and-installation)
4. [Quick start](#quick-start)
5. [Configuration guide](#configuration-guide)
6. [Server network setup](#server-network-setup)
7. [Migrating from Mirage](#migrating-from-mirage)
8. [FAQ](#faq)
9. [Security notes](#security-notes)
10. [Roadmap](#roadmap)
11. [License and credits](#license-and-credits)

---

## What is Turbo?

Turbo is a next-generation, stealth **layer-3 VPN** (real ICMP/TCP/UDP through a TUN device, not just a SOCKS proxy) built for networks that actively look for VPN traffic.

> [!NOTE]
> Turbo is **under development and testing**. It was formerly called **Mirage**; the GitHub repository URL (`aliheidari3650-arch/mirage`) is unchanged. Expect rough edges and read [Security notes](#security-notes) before trusting it with anything important.

The highlights:

- 🛡️ **BoringSSL, Chrome's own TLS stack.** The TLS fingerprint is not imitated (the uTLS approach), it *is* the Chrome library, with GREASE and extension shuffling built in.
- 🎭 **Camouflage authentication.** Clients prove who they are with an HMAC hidden inside the TLS ClientHello. Everyone else (scanners, censors, curious people) is quietly forwarded to a real website.
- 🚀 **Two transports, plus CDN modes.** TCP+TLS and QUIC, with ordered fallback (`protocols = ["udp", "tcp"]`). WebSocket and gRPC can carry the tunnel through a CDN or reverse proxy (explicit opt-in).
- 🌊 **Traffic shaping.** Padding, TLS record padding, jitter and heartbeats blur the size and timing patterns that fingerprint VPNs.
- 🔐 **Inner encryption.** An optional ChaCha20-Poly1305 layer inside the tunnel, so data stays encrypted even if a CDN terminates the outer TLS.
- 🌐 **Dual stack.** IPv4 and IPv6 tunnels, IPv6-primary networks, and no leaking of the address family the tunnel does not carry (with documented limits).

### Why does it exist?

Plain VPN protocols have recognizable handshakes. Many TLS-based proxies copy a browser fingerprint, but a copy can drift from the original, and published research (*Killing the Parrot*) shows several ways to tell them apart. Turbo tries a different recipe: use the real thing (BoringSSL), authenticate in a field every TLS 1.3 client already fills with random bytes, and answer anyone who cannot authenticate with the real site they were hoping to see.

### How does it compare?

| Feature | Turbo | Xray (Reality) | NaiveProxy | AnyTLS | OpenVPN |
|---|---|---|---|---|---|
| **Transport** | TCP/TLS + QUIC + WS/gRPC + ordered fallback | TCP/TLS, QUIC, WS, gRPC | Chromium HTTP/2 | Custom TLS | TCP/UDP (custom) |
| **TLS library** | **BoringSSL** (Chrome's) | uTLS (Go imitation) | Chromium (native) | OpenSSL | OpenSSL |
| **TCP camouflage** | SNI + active-probe resistance | Reality | Native Chromium | Custom handshake | None (obvious) |
| **QUIC camouflage** | **JLS** (no certificate for the impersonated site, no extra round trip) | None | None | None | None |
| **VPN layer** | **L3 VPN** (native ICMP/TCP/UDP) | L4 proxy (SOCKS/HTTP) | L4 proxy | L4 proxy | L3 VPN |
| **Obfuscation** | Padding + Jitter + Heartbeat + **Inner Encryption** | Vision flow control | None | None | None (plugins needed) |
| **CDN support** | Yes (WS/gRPC, explicit opt-in) | Yes (WS/gRPC) | Yes (needs a cert) | Yes | No |

This table is the project's own comparison and reflects its design goals; it is not a benchmark.

---

## How it works

Think of the server as a very polite bouncer standing in front of a perfectly normal website. 🚪

```text
                          TLS ClientHello
                  SNI = www.microsoft.com (target_sni)
              legacy_session_id = token(camouflage.secret)
   ┌────────┐ ───────────────────────────────────────────▶ ┌──────────────┐
   │ Client │                                              │ Turbo server │
   └────────┘                                              └──────┬───────┘
        ▲                                                         │
        │            HMAC valid?                                  │
        │   yes ──▶ Turbo handshake with the server's own         │
        │           certificate (client checks the pin),          │
        │           then an encrypted L3 tunnel                   │
        │                                                         │
        │   no  ──▶ connection is forwarded to the real           │
        │           target_sni:443 (probers see the real site)    │
```

### Camouflage authentication

- The client connects using `camouflage.target_sni` (for example `www.microsoft.com`) as its SNI and Chrome's BoringSSL fingerprint.
- Authentication is a **32-byte token** (random nonce, masked timestamp, 12-byte HMAC-SHA256 tag keyed by HKDF(`camouflage.secret`)) carried in the ClientHello `legacy_session_id` (a field ordinary TLS 1.3 clients fill with 32 random bytes). The server checks it in constant time, with a replay cache and a +/-120 second time window. No non-standard ALPN token is sent.
- If the token is missing or wrong, the connection is **forwarded to the real `target_sni:443`**, so an active prober sees the genuine site. This fallback uses a shared, bounded connection pool: DNS is resolved at startup and refreshed in the background (no DNS lookups on the probe path), connections are pre-warmed, with a global limit of 256 concurrent connections, 60 s idle / 300 s absolute timeouts and a 64 MiB per-connection cap. These are constants in the code and are not configurable.
- `camouflage.short_ids` is **deprecated and ignored** (it only prints a warning). The old design put a ShortID in the ALPN, which could be spotted passively.
- Relevant code: `turbo/src/protocol/camouflage/` and `turbo/src/server/dispatcher.rs`.

### Certificate pinning

The SNI says "microsoft.com" but the server presents its **own** certificate, so normal chain and hostname checks cannot pass. Instead the client pins the server's public key:

- `camouflage.server_pins = ["sha256/<base64 SPKI>"]` (HPKP style: SHA-256 of the leaf certificate's DER SubjectPublicKeyInfo).
- You can list several pins to rotate keys smoothly.
- Get a pin with `turbo pin --cert server_cert.pem` on the server, or fetch it from a running server with `turbo pin --fetch host:port` (trust-on-first-use, so always compare it with the operator's value).
- A self-signed certificate works fine. No certificate for the impersonated site is needed.

### Transports

- **TCP mode:** length-prefixed frames, BBR congestion control, `TCP_QUICKACK` and smart batching.
- **QUIC mode:** JLS camouflage (rustls-jls) authenticated inside the normal QUIC/TLS 1.3 handshake (the server presents its own certificate, which the client checks against the pins when they are set; no extra round trips) with optional port hopping (`transport.port_hopping_interval_s`).
- **WebSocket / gRPC:** the tunnel can ride through a CDN or reverse proxy, behind an explicit `cdn` opt-in.
- **Ordered fallback:** `protocols = ["udp", "tcp"]` tries QUIC first and falls back to TCP.

### Traffic obfuscation and padding

- **TLS record padding** rounds writes up to size buckets (256 / 512 / 1024 / 1400 / 4096 / 16384 bytes) to blur record-size fingerprints.
- **Weighted padding:** padding lengths follow a weighted (`triangular` by default, or `uniform`) distribution within `padding_min`..`padding_max` instead of plain uniform noise.
- **Symmetric padding:** asymmetric transfers are detected and padding is boosted.
- **Adaptive jitter** randomizes send timing (wider when idle, tighter under load).
- **Application-layer heartbeat** keeps idle connections alive, avoiding the "long connection, zero throughput" signature.
- **Connection rotation** (`connection.max_lifetime_s`) quietly replaces long-lived connections; the TUN address does not change, so your session survives.

### Inner encryption

With `obfuscation.inner_encryption = true` and a shared `camouflage.inner_key` (at least 32 bytes), every DATA frame is sealed with ChaCha20-Poly1305 *inside* the tunnel. Keys are derived per connection (nonce exchange from both sides plus HKDF), so parallel and rotated connections never reuse a key. Peers without the key are rejected, MUX included. There is never a plaintext fallback. This helps keep your data private even when a CDN strips the outer TLS.

### WebSocket and gRPC over a CDN

- Add `"websocket"` and/or `"grpc"` to the client `protocols`; the order is the priority.
- With `cdn = false` (the default) the trust rules are exactly those of TCP: turbo mode means pin + camouflage session id.
- With `cdn = true` (explicit opt-in) you must also set `host` (WebSocket) or `authority` (gRPC). TLS is verified against that CDN host with standard WebPKI; no pin and no camouflage session id are used.
- The default gRPC path is `/mirage.MirageTunnel/Stream`. It still carries the old name on purpose, to stay wire-compatible with existing deployments.

> [!WARNING]
> A CDN that terminates TLS can see plaintext, including the username and password in the authentication exchange. Use `cdn = true` only with a CDN you trust.

### IPv6 and dual stack

- `tunnel_network` can be IPv4 or IPv6 (the primary network). For an IPv6-primary tunnel, `tunnel_network_v4` adds an optional IPv4 secondary network.
- `transport.dual_stack = true` aggregates IPv4 and IPv6 connections; `transport.parallel_connections` (1 or more; 2-4 is plenty in practice) adds more.
- A full tunnel that only carries one address family captures the other family's default route (two `/1` routes into the TUN, then dropped) so it does not leak. See [IPv6 primary network](#ipv6-primary-network) for the limits.

---

## Supported platforms and installation

| Platform | Architecture | Release Packages & Apps |
|---|---|---|
| Linux (Debian / Ubuntu / Fedora / RHEL) | x86_64 (release packages); aarch64 builds from source | `.deb`, `.rpm`, `.AppImage`, `.tar.gz` — CLI (`turbo`), `turbo-ctl`, Web Panel, Desktop GUI (Iced) |
| macOS | arm64 (Apple Silicon) + Universal SwiftUI | `turbo-<tag>-macos-arm64.dmg` (Iced GUI), `Mirage-<tag>-macos-swiftui.dmg` (native SwiftUI, unsigned without signing secrets), `.tar.gz` |
| Windows | x86_64 | `turbo-<tag>-windows-x86_64-setup.exe` + `.zip` (Desktop GUI + CLI + Wintun) |
| iPhone / iPad | arm64 | `Mirage-<tag>-ios-arm64.ipa` (native SwiftUI + Network Extension; unsigned in CI — re-sign with your own Apple Developer Team / Xcode / AltStore / SideStore) |
| Android | arm64-v8a, armeabi-v7a | Universal `.apk` (`*-android-debug-preview.apk` when no release keystore secret is set; signed release `.apk`/`.aab` when keystore secrets are configured) |
| FreeBSD | x86_64, aarch64 | **Experimental.** No native route backend on non-Linux/macOS Unix targets (route lookups and installs fail closed with an error rather than running unrouted), no CI or release builds |

### Linux

**One-command Server + Web Admin Panel installer:**

```bash
curl -fsSL https://raw.githubusercontent.com/aliheidari3650-arch/mirage/main/resources/scripts/install-server.sh | sudo bash
```

**Release packages:** release builds attach `.deb` (Debian/Ubuntu), `.rpm` (Fedora/RHEL), `.AppImage`, and `.tar.gz` for Linux x86_64 to each GitHub Release, alongside `SHA256SUMS.txt` and SLSA provenance attestations.

**From source:**

```bash
git clone https://github.com/aliheidari3650-arch/mirage
cd mirage
cargo build --release
cargo install --path turbo
```

### macOS

Release builds ship `turbo-<tag>-macos-arm64.dmg` (Iced desktop GUI + daemon), `Mirage-<tag>-macos-swiftui.dmg` (native SwiftUI app, unsigned when no Apple Developer signing secrets are configured), and `.tar.gz`.

### Windows

Release builds ship `turbo-<tag>-windows-x86_64-setup.exe` and a `.zip`. The tunnel uses [Wintun](https://www.wintun.net/).

### iPhone, iPad and the native macOS app

Release builds attach unsigned `Mirage-<tag>-ios-arm64.ipa` and `Mirage-<tag>-macos-swiftui.dmg` artifacts built on macOS CI. Because **there is no App Store release** and Apple requires code signing for Network Extensions, re-sign the `.ipa`/`.app` with your own Apple Developer team or build from source in Xcode:

```bash
# 1. Build the Rust static libraries for all Apple platforms
zsh resources/scripts/build-apple.sh          # release; add --debug for a debug build

# 2. Open the project, pick your Signing Team, then Clean Build Folder and Run
open apple/Turbo/Turbo.xcodeproj
# Cmd+Shift+K (Clean Build Folder), then Cmd+R (Run)
```

The app has two targets: **Turbo** (SwiftUI app: import/edit TOML configs, validate them, fetch or paste server pins, start/stop tunnels) and **TurboTunnel** (a Network Extension that runs the Rust core). More detail is in [apple/README.md](apple/README.md).

### Android

Release builds attach a universal Android APK built with Jetpack Compose + `libturbo_ffi.so` (`arm64-v8a` + `armeabi-v7a`). When repository keystore secrets are not configured, the CI attaches a clearly labeled debug preview APK (`*-android-debug-preview.apk`). See [android/README.md](android/README.md) for local and signed release builds.

### Docker

The image runs as the non-root user `turbo`. The binary only carries the `cap_net_admin` and `cap_net_bind_service` file capabilities. The `ENTRYPOINT` is `/usr/local/bin/turbo` and the default `CMD` is `server --config /etc/turbo/server.toml`.

```bash
docker run --rm \
  --cap-add=NET_ADMIN --device=/dev/net/tun \
  -p 443:443/tcp -p 443:443/udp \
  -v $(pwd)/config:/etc/turbo \
  ghcr.io/aliheidari3650-arch/turbo-vpn:latest
```

- `--cap-add=NET_ADMIN` and `--device=/dev/net/tun` let it create the TUN interface; `cap_net_bind_service` lets the non-root process bind port 443.
- Put `server.toml` (plus the certificate, private key and users file) in the mounted `config/` directory; inside the container it appears at `/etc/turbo/`.
- To run a client instead, override the command: `ghcr.io/aliheidari3650-arch/turbo-vpn:latest client --config /etc/turbo/client.toml`.
- Inside the image, `/etc/turbo` is `root:turbo` with mode `0750`, and the service reads its config read-only. Mounted files must be readable by the `turbo` user in the container (see its uid/gid with `docker run --rm --entrypoint id ghcr.io/aliheidari3650-arch/turbo-vpn:latest turbo`).
- Admin commands that need to write config, such as `turbo users`, should run as root: `docker exec -u root <container> turbo users ...`.

---

## Quick start

Five minutes, one server, one client. ⚡

### 1. Generate secrets and a certificate (server)

```bash
# Shared camouflage secret (>= 32 bytes). Both sides must use the same value.
openssl rand -hex 32

# Optional: a separate key for inner encryption
openssl rand -hex 32
```

You also need a TLS certificate and key for the server. A self-signed one is fine, because clients pin it. The repository ships a **test-only** pair in `examples/cert/`; never use it for real. Then print the pin:

```bash
turbo pin --cert /etc/turbo/server_cert.pem
# prints something like: sha256/<44 base64 characters>=
```

> [!WARNING]
> `examples/cert/` contains a public test key pair used by the test suite. Never use it for a real server; generate your own certificate and key.

### 2. Create a user (server)

Passwords are stored hashed with Argon2.

```bash
turbo users --add /etc/turbo/users      # add a user (prompts for details)
turbo users --delete /etc/turbo/users   # remove a user
```

The users file path is a positional argument and defaults to `./users`.

Usernames must be non-empty and cannot contain `:` or control characters. The users file keeps one `username:hash` line per user, so those characters would corrupt it, and `turbo users --add` refuses them.

### 3. Write the server config and start it

Use the server example from the [configuration guide](#minimal-server-and-client) (or `examples/server.toml`), then:

```bash
turbo server --config /etc/turbo/server.toml
```

Don't forget the [network setup](#server-network-setup) (forwarding + NAT) so clients can reach the internet through the server.

### 4. Write the client config and connect

Put the user, the same `camouflage.secret`, and the pin into `client.toml`, then:

```bash
turbo client --config client.toml
```

Both `client` and `server` default to `--config client.toml` / `--config server.toml` in the current directory, and accept `--env-prefix` (default `TURBO_`).

### 5. Or use a GUI

- **Desktop (Linux / macOS / Windows):** run `turbo-client-gui` (daemon: `turbo-client-daemon`). It offers "Fetch server pin" and "Paste pin" buttons.
- **macOS / iPhone / iPad:** the native SwiftUI app from [apple/Turbo](#iphone-ipad-and-the-native-macos-app).

### Command reference

```bash
turbo client --config client.toml                 # run the client
turbo server --config server.toml                 # run the server
turbo users --add [users_file]                    # add a user (default file: ./users)
turbo users --delete [users_file]                 # delete a user
turbo pin --cert server_cert.pem                  # print a certificate's pin
turbo pin --fetch vpn.example.com:443             # fetch a pin from a running server (TOFU, verify it!)
turbo pin --fetch --config client.toml            # read host/port/SNI/camouflage from a client config
turbo pin --fetch host:port --sni www.example.com # override the SNI used for the fetch
```

---

## Configuration guide

Full, commented examples live in [`examples/`](examples/) (`server.toml`, `client.toml`, `users`, and test-only certificates). When you upgrade from an older version (breaking config changes!), read **[MIGRATION.md](MIGRATION.md)**.

> [!TIP]
> **Global routing:** split the default route into `0.0.0.0/1` + `128.0.0.0/1`. Longest-prefix matching then reliably captures all traffic without touching the real default route.

If your config fails to load or validate, the error shows only the location, error kind and field path. It never echoes secrets or values (passwords, `camouflage.secret`, pins). Some validation errors may legitimately mention a file path you configured. The CLI, desktop GUI/daemon and Apple apps all use the same sanitizer (`user_safe_config_error`).

### Minimal server and client

Server:

```toml
name = "turbo0"
certificate_file = "/etc/turbo/server_cert.pem"
certificate_key_file = "/etc/turbo/server_key.pem"
bind_address = "0.0.0.0"
bind_port = 443
tunnel_network = "10.11.12.1/24"

[authentication]
users_file = "/etc/turbo/users"

[camouflage]
mode = "turbo"
target_sni = "www.microsoft.com"
secret = "<output of: openssl rand -hex 32>"

[log]
level = "info"
```

Client (pins are a client-side concept; the server needs none):

```toml
[server]
host = "vpn.example.com"
port = 443

[authentication]
username = "user"
password = "<your-password>"

[transport]
protocols = ["tcp"]

[camouflage]
mode = "turbo"
target_sni = "www.microsoft.com"
secret = "<output of: openssl rand -hex 32>"
server_pins = ["sha256/<your-server-pin>"]

[log]
level = "info"
```

> [!WARNING]
> `<output of: openssl rand -hex 32>` is a placeholder. That literal string is public, so replace it with a freshly generated value.

### Camouflage secret and pins

- `camouflage.secret` is the shared camouflage key (at least 32 bytes, identical on both ends; `openssl rand -hex 32` gives 64). The server always needs it in turbo mode. The client needs it whenever it uses `tcp`, or `websocket`/`grpc` without an explicit `cdn = true`.
- `camouflage.server_pins` is how the client trusts the server. In turbo mode a client needs **at least one pin** if its protocol list contains `tcp`, or a `websocket`/`grpc` without explicit `cdn = true`, and `transport.insecure = false`. Otherwise startup fails (fail closed). Pins are validated at load time, and error messages never echo them.
- Clients where every stream protocol is an explicit `cdn = true` do not need pins. UDP-only clients pass load-time validation without pins, but QUIC then verifies against WebPKI, so a self-signed server needs a pin (or `transport.insecure = true`, testing only).
- Pin rotation: keep both old and new pins in the list while you swap server keys.

Fetching a pin from a running server:

- `turbo pin --fetch host:port [--sni <name>]` connects and prints the pin (IPv6 targets are written `[addr]:port`). Without `--config` it carries no camouflage settings, so in turbo mode you may get the pin of the impersonated site. Always double-check.
- `turbo pin --fetch --config client.toml` reads `server.host`/`server.port`, the SNI and the `[camouflage]` settings from the client config (an explicit `host:port` wins; `--config` and `--sni` require `--fetch`).
- In turbo mode the fetch authenticates with `camouflage.secret` like a real client, so you get Turbo's certificate. Without a secret it refuses before connecting.
- A fetched pin is **trust on first use**. Compare it with the output of `turbo pin --cert <server_cert.pem>` from the operator before using it.

> [!WARNING]
> `transport.insecure = true` disables certificate verification (with a warning on every connection). It is for testing only: a man in the middle can impersonate the server and read passwords in the authentication exchange.

### Inner encryption

Set `inner_encryption = true` under `[obfuscation]` and use the same `camouflage.inner_key` (at least 32 bytes) on both ends. Older peers are rejected when it is on, and MUX never accepts a keyless connection.

Client:

```toml
[server]
host = "vpn.example.com"
port = 443

[authentication]
username = "user"
password = "<your-password>"

[transport]
protocols = ["tcp"]

[camouflage]
mode = "turbo"
target_sni = "www.microsoft.com"
secret = "<output of: openssl rand -hex 32>"
inner_key = "<output of: openssl rand -hex 32>"
server_pins = ["sha256/<your-server-pin>"]

[obfuscation]
inner_encryption = true
tls_record_padding = true

[log]
level = "info"
```

Server:

```toml
name = "turbo0"
certificate_file = "/etc/turbo/server_cert.pem"
certificate_key_file = "/etc/turbo/server_key.pem"
bind_address = "0.0.0.0"
bind_port = 443
tunnel_network = "10.11.12.1/24"

[authentication]
users_file = "/etc/turbo/users"

[camouflage]
mode = "turbo"
target_sni = "www.microsoft.com"
secret = "<output of: openssl rand -hex 32>"
inner_key = "<output of: openssl rand -hex 32>"

[obfuscation]
inner_encryption = true

[log]
level = "info"
```

### QUIC (UDP) and JLS

QUIC uses JLS camouflage. On the server, `quic_enabled = true` and `quic_bind_port = 443` enable the listener. To enable JLS on UDP (turbo mode only), set `camouflage.jls_password` and `camouflage.jls_iv` identically on client and server (see the commented lines in `examples/*.toml`). When `camouflage.server_pins` is set, QUIC checks the server's SPKI against them, as TCP does. Without pins, QUIC verifies the certificate against the WebPKI roots, so a self-signed server is rejected unless `transport.insecure = true`. The server caps unauthenticated QUIC connections: the QUIC handshake and the first stream must arrive within `connection.timeout_s` clamped to 1 to 10 seconds; the whole login exchange (TCP and QUIC) must finish within 2 × that + 2 seconds (22 seconds at the default `timeout_s = 30`); each unauthenticated QUIC connection holds one pre-auth stream at a time; and connections that fail to authenticate are closed. On the client, `protocols = ["udp", "tcp"]` tries QUIC first. `transport.port_hopping_interval_s` (seconds, `0` = off, default `0`) rotates the UDP port periodically.

### WebSocket and gRPC transport

On the client, add `"websocket"` / `"grpc"` to `protocols` (the order is priority; keep `"tcp"` as a fallback if you like) and configure `[transport.websocket]` / `[transport.grpc]`. The client ignores `enabled`; `transport.protocols` decides which transports it uses. On the server, switch listeners on with `[websocket] enabled` / `[grpc] enabled`. `[fallback]` controls the page returned for unmatched requests. `cdn_server_names` lists the SNIs your CDN uses to reach the origin (it requires websocket or grpc to be enabled, cannot equal `camouflage.target_sni`, and empty or dot-terminated entries are ignored with a warning).

Connections that match `cdn_server_names` serve **only** WebSocket/gRPC: anything else, including a plain Turbo TCP authentication frame, gets the `[fallback]` page and never reaches Turbo authentication. The fallback page has no `Server`/`Date`/version headers. A mismatched gRPC path currently returns a fixed `text/plain` response and only uses `fallback.status` (not `content_type`/`body`). Plain TCP clients on non-CDN names are unaffected and coexist with WS/gRPC.

Client (non-CDN, pinned like TCP):

```toml
[server]
host = "vpn.example.com"
port = 443

[authentication]
username = "user"
password = "<your-password>"

[transport]
protocols = ["websocket", "grpc", "tcp"]

[transport.websocket]
path = "/ws"
host = "vpn.example.com"

[transport.grpc]
path = "/mirage.MirageTunnel/Stream"
authority = "vpn.example.com"

[camouflage]
mode = "turbo"
target_sni = "www.microsoft.com"
secret = "<output of: openssl rand -hex 32>"
server_pins = ["sha256/<your-server-pin>"]

[log]
level = "info"
```

Server:

```toml
name = "turbo0"
certificate_file = "/etc/turbo/server_cert.pem"
certificate_key_file = "/etc/turbo/server_key.pem"
bind_address = "0.0.0.0"
bind_port = 443
tunnel_network = "10.11.12.1/24"
cdn_server_names = ["cdn.example.com"]

[authentication]
users_file = "/etc/turbo/users"

[camouflage]
mode = "turbo"
target_sni = "www.microsoft.com"
secret = "<output of: openssl rand -hex 32>"

[websocket]
enabled = true
path = "/ws"

[grpc]
enabled = true
path = "/mirage.MirageTunnel/Stream"

[fallback]
status = 200
content_type = "text/html; charset=utf-8"
body = "<html><head><title>Welcome</title></head><body>OK</body></html>"

[log]
level = "info"
```

Explicit CDN client (when every turbo stream is terminated by the CDN, no pin or secret is needed):

```toml
[server]
host = "vpn.example.com"
port = 443

[authentication]
username = "user"
password = "<your-password>"

[transport]
protocols = ["websocket"]

[transport.websocket]
host = "cdn.example.com"
cdn = true

[camouflage]
mode = "turbo"
target_sni = "www.microsoft.com"

[log]
level = "info"
```

> [!WARNING]
> The protocol list doubles as the trust list, because failures fall back to the next protocol in order. Do not mix explicit-CDN (`cdn = true`) protocols and pinned protocols in the same list.

### IPv6 primary network

`tunnel_network` can be IPv4 or IPv6 (the primary network). With an IPv6 primary, `tunnel_network_v4` configures an optional IPv4 secondary network. `tunnel_network_v6` is the legacy spelling: with a V4 primary it is the IPv6 secondary; with a V6 primary, an IPv4 value there means the same IPv4 secondary (it cannot be combined with `tunnel_network_v4`). A secondary network of the same family as the primary is rejected.

Old clients that do not declare IPv6-primary capability get the IPv4 secondary as their only address. If no IPv4 secondary is configured, their authentication is rejected.

In the client's `[server] host`, an IPv6 address can be written bare or bracketed (`fd00::1` / `[fd00::1]`). The connection string always prints `[addr]:port`, no IP literal is used as SNI (the certificate is then checked against the IP SAN), and `turbo pin --fetch` targets are written `[addr]:port`.

```toml
name = "turbo0"
certificate_file = "/etc/turbo/server_cert.pem"
certificate_key_file = "/etc/turbo/server_key.pem"
bind_address = "::"
bind_port = 443
tunnel_network = "fd00::1/64"
tunnel_network_v4 = "10.11.12.1/24"

[authentication]
users_file = "/etc/turbo/users"

[camouflage]
mode = "none"

[log]
level = "info"
```

#### Single-stack tunnels capturing the other family (with limits)

Picture a tunnel that only carries IPv4. Without this fix, IPv6 would quietly take the old road outside it, so here is how Turbo closes that gap.

If a full tunnel carries only one address family, the other family's traffic would otherwise leave through the physical default route even though the UI says "connected". Turbo now captures that default route:

- **Desktop (Linux, macOS CLI/daemon, Windows):** for a full-tunnel config (a `/0`, or a complete pair of `/1` routes, in either family), `ClientRoutePlan` adds two override routes for the missing family pointing at the TUN (`::/1` + `8000::/1` for an IPv4-only tunnel; `0.0.0.0/1` + `128.0.0.0/1` for an IPv6-only tunnel).
- **Replacing a /0:** A configured `/0` of that family is replaced by the `/1` pair (independent of metrics, and without deleting the system default route). The TUN read path drops that family's packets before forwarding, and the routes it added are removed on disconnect.
- **Route conflicts:** If any tunnel or fail-closed `/1` route prefix already exists in the routing table, the client refuses to start with an error naming that prefix, rolls back any routes it just added, and leaves the pre-existing route untouched.
- **Exclusion routes:** For exclusion routes (`excluded_routes` and Windows server host exclusions), a pre-existing route that does not match the physical target also fails startup, while a matching pre-existing exclusion route is left in place and is never deleted by Turbo. With only split routes (no `/0` or full `/1` pair), nothing changes: no synthetic routes, no filtering. Dual-stack tunnels are unchanged.
- **The limits:** two `/1` routes do not override more specific routes. Connected LAN subnets on the physical interface, link-local (`fe80::/10`, `169.254/16`) and multicast (such as `ff02::fb` mDNS) have longer prefixes, so that family's traffic to those destinations still leaves via the physical interface. Prefixes listed in the desktop `excluded_routes` (either family) are also added back via the physical gateway and bypass the tunnel.
- **Server and pool addresses:** Turbo tries to keep the connection to the server off the tunnel. On desktop, outbound sockets to the server (including MUX rotation and self-healing connections) try to bind the physical interface. For every address family where that binding can't be set up, Turbo installs host exclusion routes for the server and pool IPs of that family that the tunnel routes would capture. Windows has no socket binding and always does this. If the physical route for the family the connection actually uses can't be set up (no physical gateway, a failed route add, or a conflicting route), connecting fails closed.
- **Apple (macOS/iOS):** the Network Extension installs placeholder settings for the missing family (`fd00::/128` + `::/0`, or `192.0.2.1/32` + `0.0.0.0/0`) and drops that family inside the extension. If neither address can be resolved, startup fails. On iOS, Android and the macOS Network Extension, routes are applied declaratively by the OS VPN API; Turbo doesn't edit the routing table there. See [apple/README.md](apple/README.md).
- **DNS:** all platforms install only resolvers of the family the tunnel carries, and fall back to public resolvers of that family when all configured resolvers belong to the uncarried family. Desktop keeps the system DNS unchanged when no servers are configured; the Apple apps use public resolvers of the carried family when the filtered list is empty.

Hosts with IPv6 disabled are detected (Linux reads `disable_ipv6`, macOS probes a socket, Windows queries `GetIpForwardTable2(AF_INET6)`), and IPv6 route failures there do not abort the connection. The Windows return values still need CI confirmation.

Still needs CI or real-device verification: the Linux netns test (needs root and `/dev/net/tun`; `cargo test -p turbo-vpn --lib linux_full_tunnel_blackhole_routes_in_private_netns -- --ignored`) only covers the IPv4-only direction today. On macOS, confirm that the routing socket accepts on-link `/1` routes on a utun with no address of that family, that traffic is really captured and dropped, and that routes are removed and connectivity returns after disconnect. On Windows, confirm Wintun / `CreateIpForwardEntry2` accepts `/1` pairs with an unspecified next hop, metric 5 applies, routes are removed on disconnect, cross-family server exclusion works, and what the query returns with IPv6 disabled. macOS/iOS CI must confirm NetworkExtension accepts Apple's placeholder settings.

### Routing, `excluded_routes` and fail-closed behaviour

Think of routes as road signs. A wrong sign sends traffic down a shortcut you never meant to take, so Turbo would rather stop than guess.

On desktop, Turbo edits your routing table, so it is deliberately strict about it. The short version: if Turbo can't keep your traffic and the server's traffic where they belong, it stops instead of quietly running unrouted.

```toml
[network]
routes = ["0.0.0.0/1", "128.0.0.0/1"]                 # send everything through the tunnel
excluded_routes = ["192.168.0.0/16", "10.0.0.0/8"]    # keep these on the physical network
```

- **Excluded routes go around the tunnel.** Each `excluded_routes` prefix gets a route via your physical gateway. Duplicate entries are merged. `0.0.0.0/0` and `::/0` are rejected, so connecting fails with an error.
- **No CAP_NET_RAW on Linux.** If the client can't bind sockets to the physical interface (SO_BINDTODEVICE needs CAP_NET_RAW), Turbo logs a warning and uses host exclusion routes for that address family instead. Grant CAP_NET_RAW if you want socket binding.
- **Some excluded routes are skipped on purpose.** An entry in the IP family the tunnel doesn't carry (the blackholed family of a single-stack full tunnel) is skipped with a warning, because sending it out the physical interface would leak that traffic. IPv6 entries are skipped on hosts without IPv6.
- **`excluded_routes` never carves holes in `routes`.** It only adds physical exceptions. If a route the tunnel needs already exists, or is shadowed by a route with a lower metric, connecting fails closed. Delete the conflicting route or change `routes`; `excluded_routes` cannot fix that.
- **Metrics and cleanup.** On Linux, IPv6 tunnel and blackhole routes use metric 1, and IPv4 routes use metric 0. Turbo only ever deletes routes it created itself. A matching exclusion route that already existed is left in place.
- **Mobile and the Apple Network Extension.** iOS, Android and the macOS Network Extension apply routes declaratively through the OS VPN API. Turbo doesn't edit the routing table there.

### Obfuscation and padding validation

`[obfuscation]` is validated at startup:

- `padding_probability` must be between 0.0 and 1.0.
- `padding_min >= 1` and `padding_min <= padding_max`.
- `padding_max` must not exceed 16000 (or a smaller frame limit).
- `jitter_min_ms <= jitter_max_ms` and `jitter_max_ms <= 1000`.
- `padding_distribution` is `"uniform"` or `"triangular"` (default: triangular).

Built-in defaults: `enabled = true`, `padding_probability = 0.15`, `padding_min = 40`, `padding_max = 1200`, `padding_distribution = "triangular"`, `jitter_min_ms = 0`, `jitter_max_ms = 20`. The values in `examples/*.toml` are examples, not necessarily the defaults (the examples set `jitter_max_ms = 0`).

`tls_record_padding = true` pads each write up to the next 16 KB-record bucket (256 / 512 / 1024 / 1400 / 4096 / 16384 bytes). Writes that are already exactly on a bucket, within 3 bytes below 16384, or larger than 16 KiB are not padded. A write within 3 bytes below any other bucket is padded to the next bucket instead (a padding frame needs at least 4 bytes). You pay bandwidth for more uniform record sizes.

### Connection and transport options

From `examples/client.toml` (note: `examples/client.toml` sets `protocols = ["udp", "tcp"]`, while the built-in default when `protocols` is omitted is `["tcp"]`):

```toml
[transport]
protocols = ["udp", "tcp"]       # ordered; first is preferred (code default: ["tcp"])
parallel_connections = 1         # 1 or more
dual_stack = false               # aggregate IPv4 + IPv6 connections
insecure = false                 # testing only!
tcp_nodelay = true
port_hopping_interval_s = 0      # 0 = off (UDP/QUIC only)

[connection]
mtu = 1280
outer_mtu = 1420
timeout_s = 30
retry_interval_s = 5
keep_alive_interval_s = 25
max_lifetime_s = 300             # rotate connections; 0 = off
lifetime_jitter_s = 60
mux_mode = "round_robin"         # or "active_standby"
```

The server clamps `connection.timeout_s` to the range 1 to 300 seconds and logs a warning when it has to adjust the value. Pre-authentication deadlines are capped at 10 seconds (see [QUIC (UDP) and JLS](#quic-udp-and-jls)).

Server-side extras in `examples/server.toml`: `isolate_clients = true` (clients cannot reach each other), `[connection] tcp_nodelay`, and `interface_name` (below). A client can request a fixed address with `static_client_ip` / `static_client_ip_v6` as **top-level** client keys (before any `[section]`, not under `[server]`); if the address is taken, the connection is refused.

### Environment variable overrides

Any config key can be overridden by an environment variable with the `TURBO_` prefix, using `__` between nesting levels:

```bash
TURBO_LOG__LEVEL=debug turbo server --config server.toml
```

The prefix is configurable with `--env-prefix` (default `TURBO_`). The old `MIRAGE_*` variables are still read with a deprecation warning and will be removed in Turbo 1.0.0.

### Lifecycle hooks and `interface_name`

`post_up` and `post_down` run commands after the tunnel interface is created and before it is destroyed, just like WireGuard's PostUp/PostDown. `%i` is replaced by the TUN interface name (the `interface_name` you set; without it the OS assigns one, so set `interface_name` when you use `%i`). Names that are empty, longer than 15 characters, start with `-`, are `.` or `..`, or contain anything but letters, digits, `_`, `.`, `-` are rejected and no hooks run. Without them, Turbo does no automatic network setup. Both must sit at the **top level** of the TOML, before any `[section]`.

Hooks are locked down for safety:

- The interface name must be on an allowlist (at most 15 characters, only letters, digits, `_`, `.`, `-`, and not starting with `-`). Otherwise **no hooks run at all**.
- Each command has a 10 second timeout (the whole process group is killed on timeout).
- stdout and stderr are each truncated to 64 KiB.

---

## Server network setup

For the server to route client traffic, it needs IP forwarding and NAT. Configure it with `post_up` / `post_down` so it comes and goes with the tunnel.

### iptables (Debian 12 and earlier / Ubuntu 20.04)

```toml
# Name of the TUN interface (optional)
interface_name = "turbo0"

post_up = [
    "sysctl -w net.ipv4.ip_forward=1",
    "sysctl -w net.ipv6.conf.all.forwarding=1",
    "iptables -A FORWARD -i %i -j ACCEPT",
    "iptables -A FORWARD -o %i -j ACCEPT",
    "iptables -t nat -A POSTROUTING -s 10.11.12.0/24 -o eth0 -j MASQUERADE",
    "ip6tables -A FORWARD -i %i -j ACCEPT",
    "ip6tables -A FORWARD -o %i -j ACCEPT",
    "ip6tables -t nat -A POSTROUTING -s fd00::/64 -o eth0 -j MASQUERADE",
]
post_down = [
    "iptables -D FORWARD -i %i -j ACCEPT",
    "iptables -D FORWARD -o %i -j ACCEPT",
    "iptables -t nat -D POSTROUTING -s 10.11.12.0/24 -o eth0 -j MASQUERADE",
    "ip6tables -D FORWARD -i %i -j ACCEPT",
    "ip6tables -D FORWARD -o %i -j ACCEPT",
    "ip6tables -t nat -D POSTROUTING -s fd00::/64 -o eth0 -j MASQUERADE",
]
```

### nftables (Debian 13+ / Ubuntu 22.04+ / RHEL 9+)

```toml
interface_name = "turbo0"

post_up = [
    "sysctl -w net.ipv4.ip_forward=1",
    "sysctl -w net.ipv6.conf.all.forwarding=1",
    "nft add table inet turbo",
    "nft add chain inet turbo forward { type filter hook forward priority 0 \\; policy accept \\; }",
    "nft add rule inet turbo forward iifname %i accept",
    "nft add rule inet turbo forward oifname %i accept",
    "nft add chain inet turbo postrouting { type nat hook postrouting priority 100 \\; }",
    "nft add rule inet turbo postrouting ip saddr 10.11.12.0/24 oifname eth0 masquerade",
    "nft add rule inet turbo postrouting ip6 saddr fd00::/64 oifname eth0 masquerade",
]
post_down = [
    "nft delete table inet turbo",
]
```

> [!TIP]
> Adjust `-s 10.11.12.0/24` / `ip saddr 10.11.12.0/24`, `fd00::/64` and `eth0` to match your `tunnel_network` and your real outbound interface. nftables cleanup is a single command, which is neater than iptables.

---

## Migrating from Mirage

Turbo is the new name of Mirage. In short:

- Crate `mirage` is now `turbo-vpn` (`cargo install turbo-vpn`); the binary is `turbo`. The GUI binaries are `turbo-client-gui` and `turbo-client-daemon`.
- Server config directory `/etc/mirage/` is now `/etc/turbo/`; desktop GUI config moves from `~/.config/mirage` to `~/.config/turbo` (legacy fallbacks work until `1.0.0`).
- Environment variables move from `MIRAGE_*` to `TURBO_*` (the old ones still work with a warning until `1.0.0`).
- Apple bundle IDs changed (`com.mciart.turbo`, `com.mciart.turbo.tunnel`, App Group `group.com.mciart.turbo`), so you re-add or re-import your tunnels.
- Version `0.1.0` also brings breaking security and transport changes: session-id camouflage authentication, mandatory server pins in turbo mode, per-connection inner keys, WebSocket/gRPC/CDN transports, IPv6-primary tunnels and single-stack no-leak routing.

The full guide, with the complete mapping table and step-by-step instructions, is in **[MIGRATION.md](MIGRATION.md)** (Persian: [MIGRATION.fa.md](MIGRATION.fa.md)).

---

## FAQ

**Why does probing my server show a real website (for example Microsoft's)?**
That is the point. 🎭 A connection that does not carry a valid HMAC token in the ClientHello `legacy_session_id` is forwarded to `camouflage.target_sni:443`. A scanner, a censor or a curious browser sees the genuine site. If you see it while testing your own client, check that `camouflage.secret` matches on both sides and that the system clocks are close (the token has a +/-120 s window).

**I get a certificate or pin mismatch error. What now?**
The client pins the server's public key. Run `turbo pin --cert <server_cert.pem>` on the server and put the output into the client's `camouflage.server_pins`. If you regenerated the certificate key, the pin changed. During key rotation, keep both the old and new pins in the list. Be careful with `turbo pin --fetch`: it is trust-on-first-use, so compare it with the operator's value.

**Startup fails saying a pin or secret is required. Why?**
In turbo mode, clients using `tcp` (or `websocket`/`grpc` without `cdn = true`) must have `camouflage.secret` and at least one `server_pins` entry, unless `transport.insecure = true` (testing only). The failure is deliberate: Turbo refuses to run unprotected against man-in-the-middle attacks.

**TCP or QUIC?**
TCP+TLS works almost everywhere and is the best-camouflaged on networks that allow 443/TCP. QUIC (UDP, JLS) has lower latency (no TCP+TLS handshake stack), but some networks throttle or block long UDP flows (port hopping helps). A good default is `protocols = ["udp", "tcp"]`: QUIC first, TCP as fallback.

**How do I put Turbo behind a CDN?**
Enable `[websocket]` and/or `[grpc]` on the server, list the CDN origin names in `cdn_server_names`, and on the client use `protocols = ["websocket"]` with `[transport.websocket] host = "<cdn domain>"` and `cdn = true` (or `authority` for gRPC). See [WebSocket and gRPC transport](#websocket-and-grpc-transport). Remember the CDN sees plaintext authentication unless you trust it. Inner encryption protects the data stream, not the login exchange.

**Why is the gRPC path still `/mirage.MirageTunnel/Stream`?**
It is kept for wire compatibility with existing deployments. Renaming it would break old clients and servers, so it stays.

**Does it work on iPhone and iPad?**
Yes, through the native SwiftUI app in `apple/Turbo`, but you have to build it yourself with Xcode and your own signing team. There is no App Store version. See [iPhone, iPad and the native macOS app](#iphone-ipad-and-the-native-macos-app).

**Does the Docker image run as root?**
No. It runs as the `turbo` user with only `cap_net_admin` and `cap_net_bind_service`. `/etc/turbo` is `root:turbo` mode `0750`, so make sure mounted config files are readable by that user. For admin commands that write files, use `docker exec -u root <container> turbo users ...`.

**Where are the logs?**
The CLI (`turbo client` / `turbo server`) logs to the terminal; control the verbosity with `[log] level` (`trace`, `debug`, `info`, `warn`, `error`) or `TURBO_LOG__LEVEL`. The desktop daemon writes `turbo-<instance>.log` in `$XDG_STATE_HOME`, else `$XDG_RUNTIME_DIR`, else `<tmp>/turbo-<uid>/` (directory mode 0700, log mode 0600; the log is root-owned when the elevated daemon creates it, so read it with `sudo`). See [MIGRATION.md](MIGRATION.md). On macOS, the Apple/FFI tunnel writes `turbo_tunnel.log` into the directory named by `TURBO_LOG_DIR` (default `/tmp`). On iOS, Rust `tracing` file logging is disabled to stay within the Network Extension memory limit, so diagnostics come from Swift system logging (`Logger` / `NSLog`).

**The server starts but clients have no internet.**
You probably need forwarding and NAT. See [Server network setup](#server-network-setup), and check that `post_up` sits at the top level of the TOML and the interface name passes the allowlist.

---

## Security notes

> [!NOTE]
> The full analysis, known issues, improvement plan and detection-countermeasure matrix are in **[SECURITY_ANALYSIS.md](SECURITY_ANALYSIS.md)** (written in Chinese). To report a vulnerability, follow **[SECURITY.md](SECURITY.md)**: use a [GitHub private security advisory](https://github.com/aliheidari3650-arch/mirage/security/advisories/new), not a public issue.

**Against the attacks in *Killing the Parrot*:**

| Attack | Reality (Go/uTLS) | **Turbo** |
|---|---|---|
| JA3/JA4 fingerprint | uTLS imitation | BoringSSL, native |
| CCS counter threshold | Fatal (16 vs 32) | Resists (32 end to end) |
| Warning alert counter | Exposed | Native behavior |
| Injection attacks (4.5) | Go behaves differently | BoringSSL handles this differently |
| ECH GREASE leak | uTLS bug | BoringSSL, native |
| Replay attacks (4.4) | Go TLS differs from the real server | Mitigated by proxy fallback |

**Protections in this version:**

- **Camouflage authentication:** HMAC-SHA256 in the ClientHello `legacy_session_id`, constant-time check, replay cache, +/-120 s window.
- **Certificate pinning is required for turbo-mode clients** (unless `transport.insecure = true` or all stream protocols are explicit `cdn = true`; a UDP-only client is not checked at load time, but its QUIC handshake still needs a pin or `transport.insecure = true` for a self-signed server). Self-signed certificates are fine here, as long as you got the pin through a trusted channel (the pin is what stops a MITM).
- **Per-connection inner keys:** nonce exchange plus HKDF; peers lacking the key or nonce are rejected, and there is never a plaintext fallback.
- **Bounded camouflage fallback:** shared pool, startup DNS, pre-warmed connections, global 256 concurrency limit, 60 s idle / 300 s absolute timeouts, 64 MiB per-connection cap.
- **Hardened lifecycle hooks:** interface-name allowlist, 10 s timeout with process-group kill, 64 KiB output cap.
- **Single-stack tunnels are designed not to leak** the other family (with the limits described above).
- **Fail-closed routing:** if the server's addresses can't be kept off the tunnel, or a route the tunnel needs is already taken, connecting stops rather than running unrouted. Turbo only removes routes it created itself. Details are in [Routing, `excluded_routes` and fail-closed behaviour](#routing-excluded_routes-and-fail-closed-behaviour).
- **Sanitized config errors:** no secrets echoed.

**Practical advice:**

- Keep `camouflage.secret` and `camouflage.inner_key` at **32 bytes or more** and generate them yourself (`openssl rand -hex 32` gives 64). Never use the placeholder text from the examples, and never reuse the `examples/cert/` test certificate.
- Run the server **as a non-root user** (the Docker image already does).
- Verify every fetched pin against the operator's `turbo pin --cert` output.
- Use `cdn = true` only with a CDN you trust: it terminates TLS and can see credentials.
- Treat `transport.insecure = true` as a test switch only.

**Known open items (honest list):**

- Proxy fallback has a timing difference from a genuine origin (medium risk, priority P1 in `SECURITY_ANALYSIS.md`).
- Several routing behaviors still need CI or real-device verification (macOS, Windows, Apple Network Extension; see [above](#single-stack-tunnels-capturing-the-other-family-with-limits)).
- The Swift side of the Apple app needs macOS CI verification.
- The project is in development and testing; it has not had an independent security audit that we can point to.

---

## Roadmap

- [x] **Phase 1:** TCP/TLS tunnel
- [x] **Phase 2:** Turbo camouflage protocol (TCP-layer SNI camouflage + active-probe resistance)
- [x] **Phase 3:** Traffic obfuscation (padding, jitter, heartbeat)
- [x] **Phase 4:** QUIC transport (h3 camouflage, port hopping)
- [x] **Phase 5:** Dual-stack aggregation + connection rotation
- [x] **Phase 6:** **JLS integration** (QUIC-layer Turbo camouflage: no certificate, no extra round trips, active-probe resistance)
- [x] **Phase 7:** **Native Apple GUI** (SwiftUI for macOS and iOS/iPadOS, with a Network Extension)
- [x] **Phase 7.5:** **Defense in depth** (application-layer ChaCha20-Poly1305, TLS record padding, symmetric padding)
- [x] **Phase 8:** CDN support (WebSocket, gRPC)
- [ ] Close the open items from [SECURITY_ANALYSIS.md](SECURITY_ANALYSIS.md), starting with the fallback timing difference
- [ ] CI/real-device verification of the routing and Apple Network Extension behaviors listed above
- [ ] Android client (the `android/` skeleton is frozen and not shipped)

---

## License and credits

Turbo is licensed under **AGPL-3.0-or-later**; see [LICENCE](LICENCE).

Turbo grew out of the Mirage project (authors listed in `Cargo.toml`: `mciart`), which itself started as a fork of [Quincy](https://github.com/quincy-rs/quincy) by Jakub Kubík. It builds on BoringSSL, rustls-jls (JLS) and the wider Rust networking ecosystem. Thank you to everyone whose work made this possible. 💙

Other languages: [فارسی](README.fa.md) | [简体中文](README.zh-CN.md)
