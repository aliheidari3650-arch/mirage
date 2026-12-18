<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="resources/common/icon@2x.png">
    <source media="(prefers-color-scheme: light)" srcset="resources/common/icon-light.png">
    <img src="resources/common/icon@2x.png" alt="Turbo VPN Logo" width="168">
  </picture>
</p>

# Turbo VPN（开发测试中）

[English](README.md) | [فارسی](README.fa.md) | **简体中文**

> 这是精简译文；如有出入，以英文 README 为准。

[![Crates.io](https://img.shields.io/crates/v/turbo-vpn.svg)](https://crates.io/crates/turbo-vpn)
[![Documentation](https://docs.rs/turbo-vpn/badge.svg)](https://docs.rs/turbo-vpn/)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPLv3-blue.svg)](LICENCE)

> **Turbo** 是一款基于 Rust 开发的下一代隐匿 L3 VPN，集成 **BoringSSL** (Chrome 同源)、**Turbo 伪装协议** (TCP SNI 伪装 + 抗主动探测)、**JLS** (QUIC 层伪装)，以及智能流量混淆。

<img src="resources/docs/gui.png" alt="GUI" width="800">

---

## 核心特性

### 🛡️ BoringSSL — 原生 Chrome TLS 指纹
集成 Google Chrome 同源的 **BoringSSL**，原生支持 GREASE、TLS 扩展随机排列。
不是"模拟"Chrome 指纹 (uTLS 的做法)，**就是 Chrome 的 TLS 栈本身**。
针对论文 *Killing the Parrot* 揭示的 CCS 阈值攻击、注入式探测、ECH GREASE 泄露等问题**完全免疫**。

### 🎭 Turbo 伪装协议
TCP 和 QUIC 双协议均具备完整伪装能力，探测者只能看到合法流量：
- **TCP 层**: BoringSSL (Chrome 指纹) + SNI 伪装 + 认证，验证失败反向代理到真实网站
- **QUIC 层**: JLS 伪装 (rustls-jls)，在常规 QUIC/TLS 1.3 握手中完成认证（无额外往返），未认证连接自动转发到上游真实网站
- **伪装认证**: `camouflage.secret` (≥ 32 字节) 派生的 HMAC 令牌放在 ClientHello `legacy_session_id` 中，服务端常量时间校验 + 重放缓存 + 时间窗；`short_ids` 已废弃
- **证书 pin**: `camouflage.server_pins` (`sha256/<base64 SPKI>`) 防止中间人，`turbo pin --cert <pem>` 生成；无需目标网站证书即可伪装任意域名，抗主动探测

### 🚀 高性能双协议传输
- **TCP 模式**: Length-Prefixed 帧协议 + BBR 拥塞控制 + TCP_QUICKACK + Smart Batching
- **QUIC 模式**: JLS 伪装（常规 QUIC/TLS 1.3 握手中完成认证，无额外往返）+ 端口跳跃 (Port Hopping)
- **WebSocket / gRPC 模式**: 可经 CDN 或反向代理承载隧道，显式 `cdn` opt-in；与 TCP 同时启用时按 `protocols` 顺序回退
- **协议优先级回退**: `protocols = ["udp", "tcp"]`，先尝试 QUIC，失败自动回退 TCP

### 🌊 流量混淆与纵深加密
- **应用层加密 (Inner Encryption，`inner_encryption = true` 时)**: ChaCha20-Poly1305 AEAD 独立加密 DATA 帧，即使外层 TLS 被 CDN 剥离，内层数据仍为密文；密钥按连接派生（双方 nonce 交换 + HKDF），并行/轮换连接不复用密钥，MUX 不会回退明文
- **TLS 记录填充**: 按 256B–16KB 档位填充 TLS 记录，对抗记录大小指纹
- **加权拟态轮廓**: 模拟真实 HTTPS 的三态分布 (控制帧 / 头部 / 数据块)
- **双向填充对称**: 检测非对称传输并自动增强填充
- **智能时序抖动 (Jitter)**: 自适应随机化发包间隔，空闲放大、高流量缩小
- **应用层心跳 (Heartbeat)**: 空闲时自动保活，防止"长连接零吞吐"特征

### 🌐 全双工双栈聚合
- IPv4/IPv6 并发聚合带宽
- IPv6 主网络: `tunnel_network` 可为 IPv6，`tunnel_network_v4` 提供可选 IPv4 辅助网络
- 单栈不泄漏（有限制）: 全隧道单栈时未承载的地址族的默认路由被两条 `/1` 路由送入 TUN 并丢弃；更具体的物理路由（连接的 LAN 子网、链路本地、组播）与 `excluded_routes` 中的前缀仍走物理网络，服务器/连接池地址也走物理网络
- 多连接池 (1-4 并行连接)
- 连接轮换 (max_lifetime) 对抗长连接指纹

---

## 架构对比

| 特性 | Turbo | Xray (Reality) | NaiveProxy | AnyTLS | OpenVPN |
|------|--------|----------------|------------|--------|---------|
| **传输层** | TCP/TLS + QUIC + WS/gRPC + 优先级回退 | TCP/TLS, QUIC, WS, gRPC | Chromium HTTP/2 | 自定义 TLS | TCP/UDP (自定义) |
| **TLS 库** | **BoringSSL** (Chrome 同源) | uTLS (Go 模拟) | Chromium (原生) | OpenSSL | OpenSSL |
| **TCP 伪装** | SNI + 抗主动探测 | Reality | Chromium 原生 | 自定义握手 | 无 (特征明显) |
| **QUIC 伪装** | **JLS** (无需目标站点证书，无额外往返) | 无 | 无 | 无 | 无 |
| **VPN 层级** | **L3 VPN** (原生 ICMP/TCP/UDP) | L4 代理 (SOCKS/HTTP) | L4 代理 | L4 代理 | L3 VPN |
| **流量混淆** | Padding + Jitter + Heartbeat + **Inner Encryption** | Vision 流控 | 无 | 无 | 无 (需插件) |
| **CDN 支持** | ✅ (WS/gRPC, 显式 opt-in) | ✅ (WS/gRPC) | ✅ (需要证书) | ✅ | 无 |

---

## 安全分析

> [!NOTE]
> 完整的安全分析、已知问题、改进计划和检测对策矩阵请参阅 **[SECURITY_ANALYSIS.md](SECURITY_ANALYSIS.md)**。

**核心安全能力：**

| 论文攻击方式 | Reality (Go/uTLS) | **Turbo** |
|---|---|---|
| JA3/JA4 指纹 | ⚠️ uTLS 模拟 | ✅ BoringSSL 原生 |
| CCS 计数器阈值 | ❌ 致命 (16 vs 32) | ✅ 免疫 (32 全链路) |
| Warning Alert 计数器 | ❌ 暴露 | ✅ 原生行为 |
| 注入式攻击 (4.5) | ❌ Go 行为不同 | ✅ BoringSSL 行为正确 |
| ECH GREASE 泄露 | ❌ uTLS 漏洞 | ✅ BoringSSL 原生 |
| 重放攻击 (4.4) | ❌ Go TLS ≠ 真实服务器 | ⚠️ 代理回落缓解 |

**已知待改进：**

| 问题 | 风险 | 优先级 |
|---|---|---|
| 代理回落存在时序差异 | 中 | 🟡 P1 |

**本版本新增的防护：**

- **伪装认证**: ClientHello `legacy_session_id` 中的 HMAC-SHA256 令牌（由 `camouflage.secret` 派生），常量时间校验、重放缓存、±120 秒时间窗；`short_ids` 已废弃并忽略。
- **证书 pin**: turbo 模式客户端默认必须配置 `camouflage.server_pins`（除非显式 `transport.insecure = true`、所有流协议都 `cdn = true` 由 CDN 终止，或协议只有 UDP），自签名证书也能防中间人；pin 在加载时校验格式且错误信息不回显内容。
- **每连接内层密钥**: 双方每次连接交换 nonce，经 HKDF 派生独立密钥；启用内层加密时，缺少密钥或 nonce 的旧对端会被拒绝（MUX 同样拒绝），绝不回退明文。
- **有界伪装回落**: 未认证连接转发到 `target_sni` 时使用共享连接池：启动时解析 DNS 并后台刷新（探测路径无 DNS 查询）、预热连接、全局 256 并发上限、60 秒空闲 / 300 秒绝对超时、每连接 64 MiB 上限。
- **生命周期钩子加固**: 接口名白名单（≤ 15 字符，仅字母数字与 `_ . -`），单条命令 10 秒超时并终止整个进程组，stdout/stderr 各截断到 64 KiB。
- **单栈隧道不泄漏（有限制）**: 全隧道单栈客户端把未承载地址族的两条 `/1` 路由指向 TUN 并在隧道内丢弃（Apple 应用使用占位地址 + 默认路由）；但更具体的物理路由（连接的 LAN 子网、链路本地、组播）与 `excluded_routes` 中的前缀仍走物理网络。服务器与连接池地址保留在物理网络：桌面端尝试绑定物理接口；无法为某地址族完成绑定时，会为该族中被隧道路由捕获的服务器/连接池地址安装主机排除路由（Windows 始终安装）；若无法为实际使用的地址族建立该路由，则 fail-closed 中止连接。DNS 服务器按承载的地址族过滤：桌面端未配置服务器时保持系统 DNS 不变，Apple 应用在过滤后列表为空（未配置或全部被过滤）时使用承载地址族的公共解析器。
- **配置错误脱敏**: 配置加载/校验错误由 `user_safe_config_error` 渲染，只保留位置、错误类型与字段路径，绝不回显密码、`camouflage.secret` 等配置值；CLI、桌面 GUI/daemon 与 Apple 应用都使用它。

> 详细的改进计划和待办事项请参阅 [SECURITY_ANALYSIS.md](SECURITY_ANALYSIS.md) 第二节。

---

## 快速开始

### 支持平台

| 平台 | 架构 | 方式 |
|------|------|------|
| Windows | x86_64 | 桌面 GUI (Iced) + CLI (Wintun) |
| Linux | x86_64, aarch64 | 桌面 GUI (Iced) + CLI |
| macOS | aarch64（发布 `.dmg` + `.tar.gz`）；x86_64 需自行编译 | **原生 SwiftUI GUI**（未签名，需自签）+ 桌面 GUI (Iced) + CLI |
| iOS / iPadOS | arm64（发布未签名 `.ipa`，需用个人开发者团队重签） | **原生 SwiftUI GUI** (Network Extension) |
| Android | arm64-v8a, armeabi-v7a（发布 `.apk`；未配置签名密钥时为 `debug-preview.apk`） | **Jetpack Compose GUI** + `libturbo_ffi.so` (`VpnService`) |
| FreeBSD | x86_64, aarch64 | 实验性：非 Linux/macOS 的 Unix 目标没有原生路由后端（路由查询与添加会 fail-closed 报错中止，而非静默无操作），无 CI/发布构建 |

### 编译安装

**CLI (命令行)**:

```bash
cargo build --release
cargo install --path turbo
```

**macOS / iOS GUI**:

```bash
# 一键编译所有 Apple 平台 Rust FFI 库
zsh resources/scripts/build-apple.sh

# 用 Xcode 打开并构建
open apple/Turbo/Turbo.xcodeproj
# ⌘⇧K (Clean Build Folder) → ⌘R (Run)
```

### 使用

```bash
turbo client --config client.toml   # 运行客户端
turbo server --config server.toml   # 运行服务端
turbo users --add users             # 管理用户
turbo pin --cert server_cert.pem    # 打印证书公钥 pin（填入客户端的 camouflage.server_pins）
turbo pin --fetch vpn.example.com:443          # 从运行中的服务器获取 pin（TOFU，需核对）
turbo pin --fetch --config client.toml         # 从客户端配置读取 host/port/SNI/伪装设置
```

### Docker

镜像以非 root 用户 `turbo` 运行，二进制仅带 `cap_net_admin` 与 `cap_net_bind_service` 文件能力；
`ENTRYPOINT` 为 `/usr/local/bin/turbo`，默认 `CMD` 为 `server --config /etc/turbo/server.toml`：

```bash
docker run --rm \
  --cap-add=NET_ADMIN --device=/dev/net/tun \
  -p 443:443/tcp -p 443:443/udp \
  -v $(pwd)/config:/etc/turbo \
  ghcr.io/aliheidari3650-arch/turbo-vpn:latest
```

- `--cap-add=NET_ADMIN` 与 `--device=/dev/net/tun` 用于创建 TUN 接口；`cap_net_bind_service` 让非 root 进程可以绑定 443。
- 把 `server.toml`（以及证书、私钥、users 文件）放在挂载的 `config/` 目录，容器内路径为 `/etc/turbo/`。
- 运行客户端时覆盖默认命令：`ghcr.io/aliheidari3650-arch/turbo-vpn:latest client --config /etc/turbo/client.toml`。
- 镜像内 `/etc/turbo` 为 `root:turbo` `0750`，服务进程只读配置；挂载的文件必须能被容器内的 `turbo` 用户读取（用 `docker run --rm --entrypoint id ghcr.io/aliheidari3650-arch/turbo-vpn:latest turbo` 查看其 uid/gid）。需要写配置的管理命令（如 `turbo users`）请以 root 运行：`docker exec -u root <容器> turbo users ...`。

---

## 配置指南

> [!TIP]
> **全局路由**: 建议使用 `0.0.0.0/1` + `128.0.0.0/1` 拆分路由，利用最长前缀匹配原则稳定接管流量。

示例请参考 [`examples/`](examples/) 目录。从旧版本升级（破坏性配置变更）请阅读 **[MIGRATION.md](MIGRATION.md)**。

配置加载或校验失败时，错误信息只包含位置、错误类型与字段路径，不回显任何密钥或配置值（密码、`camouflage.secret`、pin 等；部分校验错误会合法地指出配置中给出的文件路径）：CLI、桌面 GUI/daemon 与 Apple 应用都通过 `user_safe_config_error` 输出。

### 伪装认证与证书 pin

`camouflage.secret` 是客户端与服务端共享的伪装密钥（至少 32 字节，两端必须一致）。服务端在 turbo 模式下始终需要它；客户端在有 `tcp` 或未显式 `cdn = true` 的 `websocket`/`grpc` 时需要。用 `openssl rand -hex 32` 生成。示例配置中的 `<output of: openssl rand -hex 32>` 只是占位符，必须替换为实际生成的值（该字面量本身是公开的，不能直接使用）。

`camouflage.short_ids` 已废弃并被忽略（仅打印警告）：旧实现把 ShortID 放在 ALPN 中，可被被动识别；现在改为在 ClientHello `legacy_session_id` 中携带 HMAC 令牌。

`camouflage.server_pins` 是客户端信任服务端的方式，格式为 `sha256/<base64 SPKI>`（HPKP 风格，对叶证书 DER SubjectPublicKeyInfo 做 SHA-256）。turbo 模式下，只要协议列表里有 `tcp`，或有未显式 `cdn = true` 的 `websocket`/`grpc`，且 `transport.insecure = false`，就至少需要一个 pin，否则启动失败（fail closed）。可同时配置多个 pin 以支持密钥轮换。在服务端运行 `turbo pin --cert <certificate_file>` 获取。

也可以直接从运行中的服务器获取 pin：

- `turbo pin --fetch host:port [--sni <name>]`：连接服务器并打印 pin（`--sni` 覆盖默认 SNI；IPv6 目标写作 `[addr]:port`）。不带 `--config` 时不会携带伪装设置，turbo 模式下可能拿到伪装目标站点的 pin，必须核对。
- `turbo pin --fetch --config client.toml`：从客户端配置读取 `server.host`/`server.port`、SNI 与 `[camouflage]` 设置（显式 `host:port` 优先；`--config`/`--sni` 必须与 `--fetch` 一起使用）。
- turbo 模式下 fetch 会像真实客户端一样使用 `camouflage.secret` 做 session-id 认证，因此拿到的是 Turbo 服务端证书；没有 secret 时会在连接前拒绝（否则只会得到伪装目标站点的 pin）。
- 获取到的 pin 是 TOFU（首次使用即信任）：必须与服务端运维执行 `turbo pin --cert <server_cert.pem>` 的输出核对后再使用。

桌面 GUI 提供 “Fetch server pin” / “Paste pin”。Apple 原生应用（macOS/iOS）也提供相同的 pin 获取/粘贴与 IPv6 主网络支持，Swift 部分需 macOS CI 验证（详见 [apple/README.md](apple/README.md)）。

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

服务端（pin 是客户端概念，服务端无需配置）：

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

> [!WARNING]
> `transport.insecure = true` 会禁用证书校验（每次连接都会告警），仅用于测试：中间人可以冒充服务端，并读取认证交换中的密码。

未通过伪装认证的连接会被转发到 `target_sni:443`（伪装回落）。回落使用共享连接池：启动时解析目标 DNS 并后台刷新（探测路径不做 DNS 查询）、预热连接、全局 256 并发上限、60 秒空闲 / 300 秒绝对超时、每连接 64 MiB 上限；这些是代码内常量，目前不可配置。

### 内层加密 (Inner Encryption)

在 `[obfuscation]` 中设置 `inner_encryption = true`，并在两端配置相同的 `camouflage.inner_key`（至少 32 字节）。双方每次连接交换 nonce 并派生独立密钥；启用后旧版本对端会被拒绝，MUX 也不会接受无密钥连接（绝无明文回退）。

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

服务端对应配置：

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

### WebSocket / gRPC 传输

客户端在 `protocols` 中加入 `"websocket"` / `"grpc"`（顺序即优先级，可继续保留 `"tcp"` 作为回退；客户端不使用 `enabled` 字段），并用 `[transport.websocket]` / `[transport.grpc]` 配置路径与名字。服务端用 `[websocket] enabled` / `[grpc] enabled` 开启监听，`[fallback]` 控制未匹配请求返回的页面，`cdn_server_names` 列出 CDN 回源使用的 SNI（要求启用 websocket 或 grpc，且不能等于 `camouflage.target_sni`；空项或以点结尾的项会被忽略并记录警告）。

命中 `cdn_server_names` 的连接只提供 WebSocket/gRPC：其他请求（包括普通 Turbo TCP 认证帧）一律返回 `[fallback]` 页面，绝不进入 Turbo 认证。`[fallback]` 是未匹配请求的回落页面（不含 `Server`/`Date`/版本头），WebSocket 握手不匹配、非 WS/gRPC 的 HTTP 请求以及 CDN SNI 上的其他流量使用它；注意 gRPC 路径的不匹配响应目前仍是固定的 `text/plain` 响应，只使用 `fallback.status`，不使用 `content_type`/`body`；非 CDN 域名上的普通 TCP 客户端不受影响，仍与 WS/gRPC 共存。

`cdn = false`（默认）时信任规则与 TCP 完全一致：turbo 模式 = pin + 伪装 session id。`cdn = true` 是显式 opt-in：必须同时设置 `host`（WebSocket）或 `authority`（gRPC），TLS 由该 CDN 主机以标准 WebPKI 校验，不再使用 pin，也不发送伪装 session id。

客户端：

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

服务端：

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

显式 CDN 的客户端（所有 turbo 流都由 CDN 终止时不需要 pin/secret）：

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
> CDN 终止 TLS 后能看到明文，包括认证交换中的用户名/密码：仅在信任该 CDN 时使用 `cdn = true`。

### IPv6 主网络

`tunnel_network` 可以是 IPv4 或 IPv6（主网络）。IPv6 主网络时，`tunnel_network_v4` 配置可选的 IPv4 辅助网络；`tunnel_network_v6` 是旧拼写：V4 主网络时表示 IPv6 辅助网络，V6 主网络时填入 IPv4 值表示同一种 V4 辅助网络（不能与 `tunnel_network_v4` 同时设置）。同家族的辅助网络会被拒绝。

旧客户端（未声明 IPv6-primary 能力）会拿到 IPv4 辅助网络作为其唯一地址；如果没有配置 IPv4 辅助网络，认证会被拒绝。

客户端 `[server] host` 中的 IPv6 地址可写裸地址或方括号形式（`fd00::1` / `[fd00::1]`）：连接字符串始终输出 `[addr]:port`，SNI 不会使用 IP 字面量（此时证书按 IP SAN 校验），`turbo pin --fetch` 的目标写作 `[addr]:port`。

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

### 单栈隧道捕获另一地址族（有限制）

全隧道只承载一个地址族时，另一地址族原本会沿物理默认路由离开隧道（例如 IPv4-only 隧道下的 IPv6 流量），即使界面显示已连接。现在，该地址族的默认路由被捕获：

- **桌面端（Linux、macOS CLI/daemon、Windows）**: `ClientRoutePlan` 在全隧道配置（任一地址族配置了 `/0` 或完整的一对 `/1`）下，为缺失地址族追加两条覆盖路由（IPv4-only 隧道为 `::/1` + `8000::/1`，IPv6-only 隧道为 `0.0.0.0/1` + `128.0.0.0/1`）并指向 TUN。已配置的该地址族 `/0` 会被这对 `/1` 替换（不依赖 metric，也不会删除系统默认路由）。TUN 读取路径在转发前丢弃该地址族的包，路由在断开时删除。仅配置拆分路由（没有 `/0` 或完整 `/1` 对）时行为不变：不安装合成路由，也不过滤；双栈隧道同样不变。两条 `/1` 不会覆盖更具体的路由：物理接口上已连接的 LAN 子网、链路本地（`fe80::/10`、`169.254/16`）、组播（如 `ff02::fb` mDNS）等前缀更长，发往这些目的地的该地址族流量仍从物理接口离开；桌面端 `excluded_routes` 中列出的前缀（不论地址族）也会被加回物理网关而绕过隧道。
- **服务器与连接池地址**: 桌面端的出站 socket（包括 MUX 轮换/自愈连接）尝试绑定物理接口。对无法完成绑定的地址族，Turbo 会为该族中被计划路由捕获的服务器/连接池地址安装物理主机排除路由（Windows 始终如此）。若无法为实际使用的地址族建立物理路由（无法探测物理网关、添加路由失败或存在冲突的既有路由），则 fail-closed 并中止连接。
- **Linux 无 CAP_NET_RAW**: 若客户端无法把 socket 绑定到物理接口（SO_BINDTODEVICE 需要 CAP_NET_RAW），Turbo 会记录告警，并改为对该地址族使用主机排除路由。若需要 socket 绑定，请授予 CAP_NET_RAW。
- **Apple（macOS/iOS）**: Network Extension 为缺失地址族安装占位设置（`fd00::/128` + `::/0` 或 `192.0.2.1/32` + `0.0.0.0/0`），在扩展内丢弃该地址族；两个地址都无法解析时启动失败。详见 [apple/README.md](apple/README.md)。
- **`excluded_routes`**: 条目经物理网关绕行。未承载地址族（单栈全隧道中被黑洞的族）的条目会被跳过并告警，IPv6 条目在无 IPv6 的主机上跳过，重复条目合并，`0.0.0.0/0` 与 `::/0` 会被拒绝（连接失败）。它不会从隧道 `routes` 中挖洞：若隧道所需路由已存在或被更低 metric 的路由遮蔽，连接会 fail-closed，需删除冲突路由或修改 `routes`。Linux 上 IPv6 隧道与黑洞路由使用 metric 1，IPv4 使用 metric 0；Turbo 只删除自己创建的路由。iOS、Android 与 macOS Network Extension 通过系统 VPN API 声明式地应用路由，Turbo 不编辑其路由表。
- **DNS 服务器**: 所有平台都只安装被隧道承载地址族的解析器，并在配置的解析器全部属于未承载地址族时改用承载地址族的公共解析器。桌面端没有配置 DNS 服务器时保持系统 DNS 不变；Apple 应用在过滤后列表为空（未配置或全部被过滤）时使用承载地址族的公共解析器。

IPv6 被禁用的主机会被识别（Linux 读取 `disable_ipv6`，macOS 用 socket 探测，Windows 查询 `GetIpForwardTable2(AF_INET6)`），IPv6 路由失败时不会强行中止连接；Windows 上的实际返回值仍需 CI 确认。

仍需 CI/真机验证：Linux 的 netns 测试（需 root 与 `/dev/net/tun`，`cargo test -p turbo-vpn --lib linux_full_tunnel_blackhole_routes_in_private_netns -- --ignored`）目前只覆盖 IPv4-only 方向；macOS 需确认路由 socket 接受无该地址族地址的 utun 上的 on-link `/1` 路由、流量确实被捕获并丢弃、断开后路由被删除且主机连通性恢复；Windows 需确认 Wintun/`CreateIpForwardEntry2` 接受 unspecified next-hop 的 `/1` 对、metric 5 生效、断开时删除、跨地址族服务器排除，以及 IPv6 禁用时的查询结果；macOS/iOS CI 需确认 NetworkExtension 接受 Apple 的占位设置。

### 混淆与填充校验

`[obfuscation]` 在启动时校验：`padding_probability` 必须在 0.0–1.0 之间，`padding_min ≥ 1` 且 `padding_min ≤ padding_max`，`padding_max` 不超过 16000（或更小的帧上限），`jitter_min_ms ≤ jitter_max_ms` 且 `jitter_max_ms ≤ 1000`。`padding_distribution` 可选 `"uniform"` / `"triangular"`（默认 triangular）。

`tls_record_padding = true` 会把每次写入填充到 16KB TLS Record 的下一档（256/512/1024/1400/4096/16384 字节；恰好落在档位、距 16384 字节不足 4 字节或超过 16 KiB 的写入不填充），代价是带宽开销，收益是记录大小更均匀。

---

## 网络配置 (服务端)

使用 `post_up` / `post_down` 生命周期脚本配置网络，与 WireGuard 的 PostUp/PostDown 用法一致。
`%i` 会自动替换为 TUN 接口名（如 `turbo0` 或 `interface_name` 指定的名称）。

> [!NOTE]
> 生命周期钩子有安全限制：接口名必须在白名单内（≤ 15 字符，仅字母数字与 `_ . -`，不能以 `-` 开头），否则不执行任何钩子；每条命令 10 秒超时（超时终止整个进程组），stdout/stderr 各最多保留 64 KiB。

### iptables (Debian 12 及以前 / Ubuntu 20.04)

```toml
# 指定 TUN 接口名（可选）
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
> 不配置 `post_up` / `post_down` 则不进行任何自动网络配置。
> nftables 的 `post_down` 只需一条命令即可清理所有规则，比 iptables 更简洁。

---

## 用户管理

使用 `Argon2` 加密存储密码：

```bash
turbo users --add /path/to/users      # 添加用户（users 为用户文件路径，默认 ./users）
turbo users --delete /path/to/users   # 删除用户
```

用户名不能为空，也不能包含 `:` 或控制字符（用户文件每个用户占一行 `username:hash`）。

---

## 路线图

- [x] **Phase 1**: TCP/TLS 隧道
- [x] **Phase 2**: Turbo 伪装协议 (TCP 层 SNI 伪装 + 抗主动探测)
- [x] **Phase 3**: 流量混淆 (Padding, Jitter, Heartbeat)
- [x] **Phase 4**: QUIC 传输 (h3 伪装, Port Hopping)
- [x] **Phase 5**: 双栈聚合 + 连接轮换
- [x] **Phase 6**: **JLS 集成** — QUIC 层 Turbo 伪装 (无需证书, 无额外往返, 抗主动探测)
- [x] **Phase 7**: **Apple 原生 GUI** — SwiftUI (macOS + iOS/iPadOS) + Network Extension
- [x] **Phase 7.5**: **纵深加密** — 应用层 ChaCha20-Poly1305 AEAD + TLS 记录填充 + 双向填充对称
- [x] **Phase 8**: CDN 支持 (WebSocket, gRPC)

---

## 许可证

Turbo 使用 AGPL-3.0 许可证。
