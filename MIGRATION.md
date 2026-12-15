# Upgrading to 0.1.0 (next release)

The next release (0.1.0) contains breaking configuration changes:

- camouflage authentication moved from ALPN short IDs to an HMAC token in the
  ClientHello session ID (`camouflage.secret` replaces `camouflage.short_ids`);
- mirage-mode clients must pin the server certificate (`camouflage.server_pins`)
  unless they explicitly disable verification or terminate every stream
  protocol at a CDN (`cdn = true` for websocket/grpc);
- inner encryption derives per-connection keys (both peers must run this
  version);
- the server can be IPv6-primary, and WebSocket/gRPC transports are available;
- a full tunnel which carries only one address family now captures the other
  family's default route and drops it inside the tunnel instead of letting it
  bypass; traffic to more-specific physical routes (connected LAN, link-local,
  multicast) and to prefixes in `excluded_routes` is still not captured.

Upgrade the server and all clients together: in mirage mode an old peer cannot
authenticate against a new one. With `inner_encryption = true` a peer without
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
password = "password"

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
password = "password"

[transport]
protocols = ["tcp"]

[camouflage]
mode = "mirage"
target_sni = "www.microsoft.com"
secret = "<output of: openssl rand -hex 32>"
server_pins = ["sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA="]

[log]
level = "info"
```

Generate the values:

- `openssl rand -hex 32` for `camouflage.secret` (the same value goes on the
  server).
- On the server, `mirage pin --cert server_cert.pem` prints
  `sha256/...`; copy it into `camouflage.server_pins`. Keep the previous pin
  alongside the new one while rotating the certificate.
- Without the operator's pin, `mirage pin --fetch host:port` fetches it from a
  running server. A fetched pin is trust-on-first-use (TOFU): compare it with
  the operator's `mirage pin --cert server_cert.pem` output before trusting it.
  `mirage pin --fetch --config client.toml` reads host, port, SNI and the
  camouflage settings from the config; in mirage mode it needs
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
name = "mirage0"
certificate_file = "/etc/mirage/server_cert.pem"
certificate_key_file = "/etc/mirage/server_key.pem"
bind_address = "0.0.0.0"
bind_port = 443
tunnel_network = "10.11.12.1/24"
cdn_server_names = ["cdn.example.com"]

[authentication]
users_file = "/etc/mirage/users"

[camouflage]
mode = "mirage"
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
password = "password"

[transport]
protocols = ["websocket", "grpc", "tcp"]

[transport.websocket]
path = "/ws"
host = "vpn.example.com"

[transport.grpc]
path = "/mirage.MirageTunnel/Stream"
authority = "vpn.example.com"

[camouflage]
mode = "mirage"
target_sni = "www.microsoft.com"
secret = "<output of: openssl rand -hex 32>"
server_pins = ["sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA="]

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
password = "password"

[transport]
protocols = ["websocket"]

[transport.websocket]
host = "cdn.example.com"
cdn = true

[camouflage]
mode = "mirage"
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
password = "password"

[transport]
protocols = ["tcp"]

[camouflage]
mode = "mirage"
target_sni = "www.microsoft.com"
secret = "<output of: openssl rand -hex 32>"
inner_key = "<output of: openssl rand -hex 32>"
server_pins = ["sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA="]

[obfuscation]
inner_encryption = true
tls_record_padding = true

[log]
level = "info"
```

Server:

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
name = "mirage0"
certificate_file = "/etc/mirage/server_cert.pem"
certificate_key_file = "/etc/mirage/server_key.pem"
bind_address = "::"
bind_port = 443
tunnel_network = "fd00::1/64"
tunnel_network_v4 = "10.11.12.1/24"

[authentication]
users_file = "/etc/mirage/users"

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
as SNI (certificates are checked against IP SANs), and `mirage pin --fetch`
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
  routes would capture stay on the physical network (Windows host routes;
  Linux/macOS socket binding, including rotation/heal connections, is
  best-effort: a failed interface probe or bind only logs a warning and
  continues).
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

## Checklist

- [ ] Upgrade the server and every client to the same release.
- [ ] Generate one `camouflage.secret` (`openssl rand -hex 32`) and put it in
      the server and in every client config (every client that uses a non-CDN
      `tcp`/`websocket`/`grpc` stream; UDP-only and all-CDN clients need
      neither secret nor pin).
- [ ] Remove `camouflage.short_ids` (it is ignored with a warning).
- [ ] Run `mirage pin --cert <server_cert.pem>` (or fetch it with
      `mirage pin --fetch host:port`, which is TOFU: compare it with the
      operator's output) and add the pin to every mirage-mode client that is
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
- [ ] Docker: mount the config directory at `/etc/mirage` and use the image's
      default `server --config /etc/mirage/server.toml` command; do not append
      the old `mirage server --config …` argument after the image name (with
      the new ENTRYPOINT it is read as a subcommand argument).
