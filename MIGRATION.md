**English** | [فارسی](MIGRATION.fa.md)

# Upgrading to 0.1.0 (Turbo)

This guide covers two things in the `0.1.0` release:

1. **Project Rename: Mirage → Turbo** (new crate/binary/config names, back-compat shims until `1.0.0`, and migration steps).
2. **0.1.0 Security & Transport Breaking Changes** (session-id camouflage authentication, server certificate pinning, per-connection inner keys, WebSocket/gRPC/CDN transports, IPv6-primary tunnels, and single-stack no-leak routing).

---

## Project Rename: Mirage → Turbo

The project has been renamed from **Mirage** to **Turbo** (the GitHub repository URL `https://github.com/aliheidari3650-arch/mirage` is unchanged).

### Quick Mapping Table

| Surface | Old (Mirage) | New (Turbo) | Notes |
|---|---|---|---|
| **Core crate (crates.io / dir / lib)** | `mirage` (`mirage/`, `use mirage::...`) | `turbo-vpn` (`turbo/`, `use turbo::...`) | `turbo` is taken on crates.io; `[lib] name = "turbo"` |
| **Desktop GUI crate (crates.io / dir / lib)** | `mirage-gui` (`mirage-gui/`, `mirage_gui`) | `turbo-vpn-gui` (`turbo-gui/`, `turbo_gui`) | Explicit `[lib] name = "turbo_gui"` |
| **FFI crate (unpublished)** | `mirage-ffi` (`mirage-ffi/`, `mirage_ffi`) | `turbo-ffi` (`turbo-ffi/`, `turbo_ffi`) | Produces `libturbo_ffi.{a,so,dylib}` |
| **Integration tests crate (unpublished)** | `mirage-tests` (`mirage-tests/`) | `turbo-tests` (`turbo-tests/`) | `publish = false` |
| **CLI / server binary** | `mirage` (`mirage.exe`) | `turbo` (`turbo.exe`) | `cargo install turbo-vpn` |
| **Desktop GUI & daemon binaries** | `mirage-client-gui`, `mirage-client-daemon` | `turbo-client-gui`, `turbo-client-daemon` | `.exe` on Windows |
| **Server config directory (Linux / Docker)** | `/etc/mirage/` | `/etc/turbo/` | Legacy fallback until `1.0.0` |
| **Docker data/state directories** | `/var/lib/mirage`, `/usr/srv/mirage` | `/var/lib/turbo`, `/usr/srv/turbo` | Empty `/etc/mirage` kept for mount compat |
| **Desktop GUI config dir (Unix)** | `~/.config/mirage` | `~/.config/turbo` | Legacy fallback until `1.0.0` |
| **Desktop GUI config dir (Windows)** | `%AppData%/mirage` | `%AppData%/turbo` | Legacy fallback until `1.0.0` |
| **IPC socket / named pipe & daemon log** | `$XDG_RUNTIME_DIR/mirage-{instance}.sock`, `\\.\pipe\mirage-{instance}.sock`, `$XDG_STATE_HOME/mirage-{instance}.log` | `turbo-{instance}.sock`, `turbo-{instance}.log` | GUI & daemon upgrade together. Without `$XDG_RUNTIME_DIR` the socket now lives in a private per-user directory, `<tmp>/turbo-<uid>/` (mode `0700`), instead of directly in the temp dir (`$TMPDIR`, default `/tmp`); the daemon log there is root-owned `0600`, so read it with `sudo` |
| **Env var prefix (CLI, GUI, daemon)** | `MIRAGE_*` (e.g. `MIRAGE_LOG__LEVEL`) | `TURBO_*` (default `--env-prefix TURBO_`) | `MIRAGE_*` read with warning until `1.0.0` |
| **FFI log directory env var & file** | `MIRAGE_LOG_DIR`, `mirage_tunnel.log` | `TURBO_LOG_DIR`, `turbo_tunnel.log` | `MIRAGE_LOG_DIR` fallback until `1.0.0` |
| **TOML `camouflage.mode`** | `"mirage"` | `"turbo"` (default) | `"mirage"` accepted with warning until `1.0.0` |
| **Example TUN interface / server name** | `mirage0` | `turbo0` | Examples & docs |
| **Docker image & user** | `mirage` image, user `mirage`, `/usr/local/bin/mirage` | `ghcr.io/aliheidari3650-arch/turbo-vpn`, user `turbo`, `/usr/local/bin/turbo` | `/usr/local/bin/mirage` wrapper kept until `1.0.0` |
| **Apple Xcode project & targets** | `apple/Mirage/Mirage.xcodeproj`, `Mirage` / `MirageTunnel` | `apple/Turbo/Turbo.xcodeproj`, `Turbo` / `TurboTunnel` | Clean break (D5) |
| **Apple Bundle IDs & App Group** | `com.mciart.mirage`, `com.mciart.mirage.tunnel`, `group.com.mciart.mirage` | `com.mciart.turbo`, `com.mciart.turbo.tunnel`, `group.com.mciart.turbo` | Clean break; users re-add/re-import tunnels |
| **Desktop packager identifier / publisher** | `rs.mirage.mirage` / `mirage-rs` | `com.mciart.turbo` / `mciart` | `packager.{linux,macos,windows}.toml` |

### C FFI Symbol Rename (For Embedders)

If you embed the Rust core via `turbo-ffi`, update your header, linker flags, and C symbols:

- **Header & include guard**: `mirage-ffi/include/mirage_ffi.h` (`MIRAGE_FFI_H`) → `turbo-ffi/include/turbo_ffi.h` (`TURBO_FFI_H`)
- **Static / shared library**: `libmirage_ffi.{a,so,dylib}` (`-lmirage_ffi`) → `libturbo_ffi.{a,so,dylib}` (`-lturbo_ffi`)
- **Types & enums**: `MirageHandle` → `TurboHandle`, `MirageStatus` (`MIRAGE_STATUS_DISCONNECTED`, `MIRAGE_STATUS_CONNECTING`, `MIRAGE_STATUS_CONNECTED`, `MIRAGE_STATUS_ERROR`) → `TurboStatus` (`TURBO_STATUS_DISCONNECTED`, `TURBO_STATUS_CONNECTING`, `TURBO_STATUS_CONNECTED`, `TURBO_STATUS_ERROR`), `MirageError` → `TurboError`, `MirageMetrics` → `TurboMetrics`, `MirageTunnelConfig` → `TurboTunnelConfig`
- **Callbacks**: `MiragePacketWriteCallback` → `TurboPacketWriteCallback`, `MirageStatusCallback` → `TurboStatusCallback`, `MirageTunnelConfigCallback` → `TurboTunnelConfigCallback` (the Rust-only `TurboPacketWriteBatchCallback` type is not part of the C header)
- **Exported functions (12)**: `mirage_create` → `turbo_create`, `mirage_start` → `turbo_start`, `mirage_send_packet` → `turbo_send_packet`, `mirage_send_packets` → `turbo_send_packets`, `mirage_stop` → `turbo_stop`, `mirage_destroy` → `turbo_destroy`, `mirage_get_status` → `turbo_get_status`, `mirage_get_metrics` → `turbo_get_metrics`, `mirage_free_string` → `turbo_free_string`, `mirage_validate_config` → `turbo_validate_config`, `mirage_fetch_server_pin` → `turbo_fetch_server_pin`, `mirage_insert_pin` → `turbo_insert_pin`
- **Android JNI note**: The unshipped `android/` skeleton is frozen; `turbo-ffi` keeps the existing `Java_com_mciart_mirage_MirageNative_*` symbols and `com/mciart/mirage/MirageException` class name unchanged.

### What Still Works Automatically (Until Turbo 1.0.0)

All legacy compatibility shims below remain active through `0.1.x` and `0.2.x` with deprecation warnings, and will be **removed in Turbo 1.0.0**:

- **Environment variables (`MIRAGE_*`)**: When `--env-prefix` is the default `TURBO_`, the config loader also reads `MIRAGE_*` variables at lower precedence (`TURBO_*` always wins on conflict) and logs a warning listing only the variable names (never values).
- **FFI log directory (`MIRAGE_LOG_DIR`)**: `turbo-ffi` checks `TURBO_LOG_DIR` first and falls back to `MIRAGE_LOG_DIR` with a deprecation warning.
- **CLI `--config` path fallback**: If a requested `/etc/turbo/<file>` or `~/.config/turbo/<file>` file does not exist, `turbo` checks `/etc/mirage/<file>` or `~/.config/mirage/<file>` and loads it with a deprecation warning (explicit custom paths elsewhere are not rewritten).
- **Desktop GUI config directory**: When `--config-dir` is not explicitly passed and `~/.config/turbo` (Unix) or `%AppData%/turbo` (Windows) is missing or has no `.toml` files while `~/.config/mirage` (`%AppData%/mirage`) contains `.toml` files, `turbo-client-gui` reads from the legacy directory and logs a warning. User files are never moved or deleted automatically.
- **TOML `camouflage.mode = "mirage"`**: Accepted identically to `mode = "turbo"` with a deprecation warning during config validation.
- **Docker container compatibility**: The image keeps an empty `/etc/mirage` directory (`root:turbo`, mode `0750`, like `/etc/turbo`; mounted config must be readable by the container's `turbo` user) (so `-v ./config:/etc/mirage` continues to work via the CLI fallback) and ships `/usr/local/bin/mirage` (a wrapper script without `setcap` that warns on stderr and `exec`s `/usr/local/bin/turbo "$@"`).

### Wire Compatibility Kept

- All HKDF/HMAC domain-separation constants (`mirage-camouflage-v1`, `mirage-secret-v1`, `mirage-inner-v2`, `mirage-c2s`, `mirage-s2c`, which never appear in plaintext on the wire) and the default gRPC `:path` (`"/mirage.MirageTunnel/Stream"`) are **kept unchanged**.
- **Old Mirage clients/servers and new Turbo clients/servers at the same protocol version interoperate.** The rename itself introduces no wire break. (However, the `0.1.0` security upgrades below — `camouflage.secret`, `camouflage.server_pins`, and per-connection inner keys — do require upgrading server and clients together for `0.1.0`.)

### Step-by-Step Migration Recipes

#### 1. Linux Server + `systemd`

1. Copy your config directory and update internal paths (`certificate_file`, `certificate_key_file`, `users_file`) in `/etc/turbo/server.toml` and `mode = "turbo"`:
   ```bash
   sudo cp -a /etc/mirage /etc/turbo
   ```
2. Replace `mirage.service` with a hardened `/etc/systemd/system/turbo.service` (keep `Alias=mirage.service` during transition if scripts still run `systemctl restart mirage`):
   ```ini
   [Unit]
   Description=Turbo VPN Server
   After=network-online.target
   Wants=network-online.target

   [Service]
   ExecStart=/usr/local/bin/turbo server --config /etc/turbo/server.toml
   Restart=on-failure
   RestartSec=5s
   User=turbo
   Group=turbo
   CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
   AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
   NoNewPrivileges=true
   ProtectSystem=full
   ProtectHome=true
   PrivateTmp=true

   [Install]
   WantedBy=multi-user.target
   Alias=mirage.service
   ```
   The unit runs as an unprivileged `turbo` user with only the two capabilities it needs (as in the Docker image). Create the user and give it the config, for example `sudo useradd --system --no-create-home --shell /usr/sbin/nologin turbo && sudo chown -R root:turbo /etc/turbo && sudo chmod -R g+rX,o-rwx /etc/turbo`. Hooks run as the same user: the example `post_up` hooks (`sysctl -w net.ipv4.ip_forward=1`, `iptables` NAT rules) fail as `turbo`, and a failing hook is only logged as a warning, so clients would connect without internet access. Either move that setup out of `post_up`/`post_down` into root-run lines such as `ExecStartPre=+/usr/sbin/sysctl -w net.ipv4.ip_forward=1` (or `/etc/sysctl.d/` and a root-owned nftables ruleset), or, if the hooks must keep running as root, delete the `User=`, `Group=`, `NoNewPrivileges=`, `CapabilityBoundingSet=` and `AmbientCapabilities=` lines.
3. Switch services. The repository ships no unit file, so the unit above is an example. `Alias=mirage.service` only works once no real `mirage.service` unit file is left, so move the old unit out of the way first. The commands stop at the first failure:
   ```bash
   FRAG=$(systemctl show -p FragmentPath --value mirage.service)
   echo "old unit: $FRAG"   # expect /etc/systemd/system/mirage.service
   sudo systemctl disable --now mirage.service \
     && sudo mv "$FRAG" "$FRAG.bak" \
     && sudo systemctl daemon-reload \
     && sudo systemctl enable --now turbo.service
   ```

#### 2. Docker

Existing `-v ./config:/etc/mirage` mounts keep working until `1.0.0` with a deprecation warning. Update your compose/run command to the new image, mount path, and `turbo` command:

```bash
docker run --rm \
  --cap-add=NET_ADMIN --device=/dev/net/tun \
  -p 443:443/tcp -p 443:443/udp \
  -v $(pwd)/config:/etc/turbo \
  ghcr.io/aliheidari3650-arch/turbo-vpn:latest
```

#### 3. Desktop GUI

Move your `.toml` profiles from the legacy directory into the new one:

- **Linux / macOS**: `mkdir -p ~/.config/turbo && mv ~/.config/mirage/*.toml ~/.config/turbo/`
- **Windows (PowerShell)**: `New-Item -ItemType Directory -Force "$env:APPDATA\turbo"; Move-Item "$env:APPDATA\mirage\*.toml" "$env:APPDATA\turbo\"`

#### 4. Apple App (macOS / iOS — Clean Break)

Because the bundle IDs (`com.mciart.turbo` / `com.mciart.turbo.tunnel`) and App Group (`group.com.mciart.turbo`) changed, macOS and iOS give the Turbo app a new sandbox container:

1. Export or copy your `.toml` tunnel profiles from the old Mirage app.
2. Install the new Turbo app and re-import / re-add your tunnels.
3. Remove the old Mirage VPN configuration from **System Settings → VPN** (macOS) or **Settings → VPN** (iOS).

#### 5. Optional CLI Symlink for Existing Scripts

Native installs (`cargo install turbo-vpn` and release tarballs) ship only the `turbo` binary (no duplicate `mirage` binary). If local scripts still invoke `mirage`, create a temporary symlink:

```bash
sudo ln -s "$(command -v turbo)" /usr/local/bin/mirage
```

---

## Upgrading to 0.1.0 (Security & Transport Changes)

The `0.1.0` release also contains breaking configuration changes:

- camouflage authentication moved from ALPN short IDs to an HMAC token in the
  ClientHello session ID (`camouflage.secret` replaces `camouflage.short_ids`);
- `turbo`-mode clients (including legacy `mode = "mirage"`) must pin the server certificate (`camouflage.server_pins`)
  unless they explicitly disable verification or terminate every stream
  protocol at a CDN (`cdn = true` for websocket/grpc);
- inner encryption derives per-connection keys (both peers must run this
  version);
- the server can be IPv6-primary, and WebSocket/gRPC transports are available;
- a full tunnel which carries only one address family now captures the other
  family's default route and drops it inside the tunnel instead of letting it
  bypass; traffic to more-specific physical routes (connected LAN, link-local,
  multicast) and to prefixes in `excluded_routes` is still not captured.
- on desktop, the server address and its connection-pool addresses stay off the
  tunnel: where interface binding cannot protect an address family, Turbo
  installs host exclusion routes for it, and connecting fails closed if the
  route for the family in use cannot be set up.

Upgrade the server and all clients together: in camouflage mode an old pre-0.1.0 peer cannot
authenticate against a `0.1.0` peer. With `inner_encryption = true` a peer without
per-connection keys is refused, never silently continued in plaintext.

## What changed

| Change | Before | Now |
|---|---|---|
| Camouflage authentication | `camouflage.short_ids` (ALPN token) | `camouflage.secret` (>= 32 bytes, HMAC in `legacy_session_id`) |
| Server verification (client) | None — any certificate accepted (`SslVerifyMode::NONE`) | `camouflage.server_pins` (`sha256/<base64 SPKI>`), unless `transport.insecure = true` or every configured stream is websocket/grpc with `cdn = true` |
| Inner encryption keys | One shared key | Per-connection keys from exchanged nonces (both peers must run this version) |
| Transports | TCP / QUIC | Also WebSocket and gRPC, with an explicit per-protocol `cdn` opt-in |
| Tunnel network | IPv4 primary | Either family primary, optional opposite-family secondary |
| Single-stack full tunnel | The missing family followed the physical default route | Captured by two `/1` routes and dropped inside the tunnel (desktop; the Apple app uses a placeholder address). More-specific physical routes (connected LAN, link-local, multicast) and `excluded_routes` prefixes still bypass. |
| Configuration errors | A raw TOML error could echo the offending source line, including a secret value | Sanitised: location, error kind and key path only, never values |
| Lifecycle hooks | `interface_name` used as-is | `interface_name` must match the allowlist, otherwise all `post_up`/`post_down` hooks are skipped (fail closed; startup continues) |
| Obfuscation bounds | Not validated | Invalid padding/jitter values now fail startup (`padding_min = 0`, `padding_max > 16000`, `jitter_max_ms > 1000`, inverted ranges, …) |

`camouflage.short_ids` is still accepted but ignored (a warning is logged).

The old mirage-mode client did not verify the server certificate at all
(`SslVerifyMode::NONE`): an active man-in-the-middle could impersonate the
server and read the username and password sent during authentication. Pinning
is what closes that hole; `transport.insecure = true` keeps the old, unsafe
behaviour (a man-in-the-middle can read the password).

## Client

Before:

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
mode = "mirage"
target_sni = "www.microsoft.com"
short_ids = ["abcd1234"]

[log]
level = "info"
```

After (shared secret and server pin):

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

Generate the values:

- `openssl rand -hex 32` for `camouflage.secret` (the same value goes on the
  server).
- On the server, `turbo pin --cert server_cert.pem` prints
  `sha256/...`; copy it into `camouflage.server_pins`. Keep the previous pin
  alongside the new one while rotating the certificate.
- Without the operator's pin, `turbo pin --fetch host:port` fetches it from a
  running server. A fetched pin is trust-on-first-use (TOFU): compare it with
  the operator's `turbo pin --cert server_cert.pem` output before trusting it.
  `turbo pin --fetch --config client.toml` reads host, port, SNI and the
  camouflage settings from the config; in `turbo` mode it needs
  `camouflage.secret` to be set already, otherwise the fetch is refused before
  connecting. The desktop GUI ("Fetch server pin" / "Paste pin") and the Apple
  app offer the same helpers (Apple builds need macOS CI).

## Server

Before:

```toml
name = "mirage0"
certificate_file = "/etc/mirage/server_cert.pem"
certificate_key_file = "/etc/mirage/server_key.pem"
bind_address = "0.0.0.0"
bind_port = 443
tunnel_network = "10.11.12.1/24"

[authentication]
users_file = "/etc/mirage/users"

[camouflage]
mode = "mirage"
target_sni = "www.microsoft.com"
short_ids = ["abcd1234"]

[log]
level = "info"
```

After:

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

The server never needs `server_pins`; it only checks their format if present.

## Optional: WebSocket / gRPC

Server (enable the listeners; `cdn_server_names` lists the SNIs a CDN uses to
reach the origin; those names serve only WebSocket/gRPC, everything else gets
the `[fallback]` page (the gRPC mismatch path still returns a fixed `text/plain` response using only `fallback.status`, not `content_type`/`body`), while plain TCP keeps working on non-CDN names):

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

Client:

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

`cdn = false` (the default) keeps the TCP trust rules: pin plus camouflage
session ID. Set `cdn = true` only when a CDN terminates TLS; it requires
`host` / `authority` and uses WebPKI instead of a pin and the session ID:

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

The CDN sees the TLS plaintext, including the authentication exchange: only
use `cdn = true` with a CDN you trust.

## Optional: inner encryption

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

`camouflage.inner_key` must be identical on both sides and at least 32 bytes.
Every connection derives its own keys, and MUX never falls back to plaintext.

## Optional: IPv6-primary server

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

`tunnel_network` may be IPv6; `tunnel_network_v4` is the optional IPv4
secondary. A V4 value in `tunnel_network_v6` is the legacy spelling of the same
secondary (do not set both). Clients without IPv6-primary support receive the
IPv4 secondary as their primary address, or are rejected when no IPv4
secondary is configured.

IPv6 host literals may be written bare or in brackets (`fd00::1` /
`[fd00::1]`): connection strings are `[addr]:port`, IP literals are never sent
as SNI (certificates are checked against IP SANs), and `turbo pin --fetch`
takes `[addr]:port`.

## Behaviour change: single-stack tunnels capture the other family

Before, a full tunnel which carried only IPv4 (or only IPv6) left the other
family on the physical default route: applications kept using it directly
while the client showed "connected". Now the missing family's default route is
routed into the tunnel and dropped there; more-specific physical routes and
`excluded_routes` are not captured:

- On Linux, the macOS daemon and Windows, a full tunnel gets two covering
  routes for the missing family (`::/1` + `8000::/1` for an IPv4-only tunnel,
  `0.0.0.0/1` + `128.0.0.0/1` for an IPv6-only one). A configured `/0` of that
  family is replaced by the pair. Packets are dropped inside the tunnel and the
  routes are removed on disconnect. Split-route-only configurations (no `/0`
  and no complete `/1` pair) and dual-stack tunnels are unchanged. The two
  `/1` routes do not override more-specific routes: connected LAN subnets,
  link-local (`fe80::/10`, `169.254/16`), multicast (e.g. `ff02::fb` mDNS) and
  any other longer prefix on the physical interface still leave via it, and
  prefixes listed in desktop `excluded_routes` (either family) are added back
  to the physical gateway and bypass the tunnel too.
- The server address and every connection-pool address which the planned
  routes would capture stay on the physical network. On desktop, sockets try to
  bind the physical interface (including rotation and self-healing connections).
  For each address family where that binding cannot be set up, Turbo installs
  host exclusion routes for that family's captured server and pool addresses
  (Windows always does this). If the route for the family actually in use cannot
  be set up, connecting fails closed.
- The Apple app does the same with a placeholder address plus a default route
  for the missing family, drops the packets in the extension and filters DNS
  per carried family (see `apple/README.md`).

DNS servers are filtered to the carried families on every platform: only
resolvers of a family the tunnel carries are installed, and if every configured
resolver belongs to the other family, well-known public resolvers of the
carried family are used instead. On desktop, no configured DNS servers leaves
the system DNS unchanged; the Apple app uses public resolvers of the carried
family whenever the filtered list is empty (nothing configured or everything
filtered out).

If you relied on IPv6 bypassing an IPv4-only tunnel (or IPv4 bypassing an
IPv6-only tunnel), that traffic is gone now. Use a dual-stack tunnel or an
explicit split route if you need it. What still has to be verified on CI and
real devices (routing-socket/Wintun acceptance of the `/1` routes, route
removal, NetworkExtension settings) is listed in `README.md`.

## Routing rules: server exclusions, `excluded_routes` and fail-closed

These rules apply to every `0.1.0` client. They are summarised from the
[routing section of the README](README.md#routing-excluded_routes-and-fail-closed-behaviour):

- `excluded_routes` entries go through the physical gateway. Duplicates are
  merged, `0.0.0.0/0` and `::/0` are rejected (connecting fails with an error),
  entries in the family the tunnel does not carry are skipped with a warning,
  and IPv6 entries are skipped on hosts without IPv6.
- `excluded_routes` never removes prefixes from `routes`. If a route the tunnel
  needs already exists, or is shadowed by a lower-metric route, connecting fails
  closed: delete the conflicting route or change `routes`.
- On Linux, IPv6 tunnel and blackhole routes use metric 1 and IPv4 routes use
  metric 0. Turbo only ever deletes routes it created itself.
- The server clamps `connection.timeout_s` to the range 1 to 300 seconds.
- On iOS, Android and the macOS Network Extension, routes are applied
  declaratively by the OS VPN API; Turbo does not edit the routing table there.

## Checklist

- [ ] Upgrade the server and every client to the same release.
- [ ] Migrate `/etc/mirage` → `/etc/turbo`, `~/.config/mirage` (`%AppData%/mirage`) → `~/.config/turbo` (`%AppData%/turbo`), `MIRAGE_*` → `TURBO_*`, `MIRAGE_LOG_DIR` → `TURBO_LOG_DIR`, and `camouflage.mode = "mirage"` → `"turbo"` before Turbo `1.0.0` removes the compatibility shims.
- [ ] Apple (macOS/iOS): re-import `.toml` profiles into the new Turbo app and delete the old Mirage VPN profile from System Settings / iOS Settings.
- [ ] Generate one `camouflage.secret` (`openssl rand -hex 32`) and put it in
      the server and in every client config (every client that uses a non-CDN
      `tcp`/`websocket`/`grpc` stream; UDP-only and all-CDN clients need
      neither secret nor pin).
- [ ] Remove `camouflage.short_ids` (it is ignored with a warning).
- [ ] Run `turbo pin --cert <server_cert.pem>` (or fetch it with
      `turbo pin --fetch host:port`, which is TOFU: compare it with the
      operator's output) and add the pin to every `turbo`-mode client that is
      not fully CDN-terminated; keep old pins during certificate rotation.
- [ ] Do not set `transport.insecure = true` outside testing: it disables pin
      verification, warns on every connection, and lets a man-in-the-middle
      impersonate the server and read the password.
- [ ] Check `interface_name` against the allowlist (≤ 15 chars,
      `[A-Za-z0-9_.-]`, not starting with `-`, not `.`/`..`): a disallowed name
      silently skips all `post_up`/`post_down` hooks (fail closed).
- [ ] If you use inner encryption: set the same `camouflage.inner_key` on both
      sides and upgrade both peers (older peers are refused).
- [ ] If you use WebSocket/gRPC: enable `[websocket]` / `[grpc]` on the server,
      add the protocols on the client, and use `cdn = true` with
      `host`/`authority` only behind a trusted CDN (CDN SNIs serve only
      WebSocket/gRPC; plain TCP clients keep using non-CDN names).
- [ ] If the server tunnel network is IPv6: configure `tunnel_network_v4` or
      accept that older clients are rejected.
- [ ] If you run a single-stack full tunnel: check that nothing relied on the
      other family bypassing the tunnel (default-route traffic is now captured
      and dropped; traffic to more-specific physical routes such as connected
      LAN, link-local or multicast destinations, and prefixes in
      `excluded_routes`, still bypasses). Split-only and dual-stack
      configurations are unchanged. DNS servers are filtered to the carried
      family (public resolvers of that family are used if all configured ones
      belong to the other family; on desktop no configured servers leaves
      system DNS unchanged, on Apple an empty filtered list uses public
      resolvers).
- [ ] Re-check **all** existing obfuscation values (not only the ones you
      changed): `padding_probability` 0.0–1.0, `padding_min ≥ 1`,
      `padding_min ≤ padding_max`, `padding_max ≤ 16000`,
      `jitter_min_ms ≤ jitter_max_ms ≤ 1000`; invalid values now fail startup.
- [ ] Check every username: `turbo users --add` now requires a non-empty name
      with no `:` or control characters, and a `:` in a name corrupts the users
      file.
- [ ] If you set `excluded_routes`, review it against the routing rules above
      (entries in the family the tunnel does not carry are skipped, and
      `0.0.0.0/0` / `::/0` are rejected).
- [ ] Docker: update image to `ghcr.io/aliheidari3650-arch/turbo-vpn:latest` and migrate config mounts from `/etc/mirage` to `/etc/turbo`; use the image's default `server --config /etc/turbo/server.toml` command and do not append the old `mirage server --config …` argument after the image name (with `ENTRYPOINT` set to `/usr/local/bin/turbo`, it is read as a subcommand argument).
