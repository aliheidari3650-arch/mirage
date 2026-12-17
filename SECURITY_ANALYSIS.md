# Turbo VPN — 安全与隐匿性分析

> 本文档基于论文 *[Killing the Parrot: How to Fingerprint & Detect REALITY]* 的攻击模型，结合代码审计，对 Turbo 的安全性进行深度分析。

---

## 一、核心优势

### 1. BoringSSL 全链路 — CCS 阈值攻击免疫 ✅

Turbo 使用 `boring = "4"` (BoringSSL Rust 绑定)，服务端全链路均为 BoringSSL。

| 探测方式 | Turbo (BoringSSL) | Reality (Go) |
|---|---|---|
| Warning Alert 计数器 | **4** (原生) | 16 (暴露) |
| TLS 1.3 明文 CCS | **Bad Record MAC** | 计入计数器 (暴露) |
| Fatal UserCanceled | **按 Warning 计入** | 按 Warning 计入 |
| **CCS 阈值攻击** | **✅ 免疫** (阈值 32) | ❌ 致命 (阈值 16 vs 32) |

### 2. TLS 指纹原生真实 ✅

BoringSSL 是 Chrome 的底层 TLS 库。Turbo 不是"模拟" Chrome 指纹 (uTLS 的做法)，**就是 Chrome 的 TLS 栈本身**。
JA3/JA4 指纹特征与标准 TLS 行为（如注入式攻击 4.5）与 BoringSSL 一致；注意当前客户端尚未启用 ECH GREASE 或后量子密钥交换（`X25519Kyber768` / `MLKEM768`，见下文 P2 说明），且密码套件已收紧为仅允许 TLS 1.3 与 ECDHE AEAD（禁止静态 RSA 与 CBC/SHA-1）。

### 3. ClientHello 认证 — 常量时间比较 ✅

认证令牌以 HMAC 形式放在 ClientHello 的 `legacy_session_id` 中（`turbo/src/protocol/camouflage/auth.rs`），不占用 ALPN。服务端在 `turbo/src/server/dispatcher.rs` 中调用该验证逻辑，验证时对完整 tag 使用 `subtle::ConstantTimeEq` 做常量时间比较（无提前返回），并配合重放缓存（`ReplayCache`），防止时序侧信道与重放。

### 4. 应用层加密 (Inner Encryption) ✅

`turbo/src/transport/crypto.rs` 使用 ChaCha20-Poly1305 AEAD + HKDF-SHA256 密钥派生 + 方向性密钥分离。
开启 `inner_encryption` 时：
- 认证阶段（`turbo/src/auth/stream.rs`）通过 `TAE1` 认证加密信封保护用户凭证与服务器响应，并结合重放缓存防止明文凭证暴露或重放；
- 隧道阶段（`turbo/src/transport/framed.rs`）对 `DATA`、`PADDING`、`HEARTBEAT` 全量帧执行 AEAD 认证加密，且心跳与填充均经由多级记录填充管线发送。即使外层 TLS 被 CDN 终止，内层认证流量与隧道帧仍受端到端 AEAD 保护。

### 5. 双向填充对称 ✅

`turbo/src/transport/jitter.rs` 通过 `receive_activity` 标志检测单向传输，自动增强反方向的填充频率和大小。

### 6. 连接轮换 + minRTT 调度 ✅

XMUX 多连接池 + 随机化 lifetime + EWMA 延迟追踪，对抗长连接指纹。

---

## 二、已知问题与改进计划

### ✅ P0 — ALPN ShortID 被动指纹 (已修复)

**原问题**: 早期版本将 ShortID 作为额外的 ALPN 协议名追加到 ALPN 列表。

```
正常 Chrome ALPN: ["h2", "http/1.1"]
旧版 Turbo 客户端: ["h2", "http/1.1", "abcd1234"]
                                      ^^^^^^^^^^^
                                      非标准 ALPN — 被动可检测
```

任何 DPI 设备都可以被动检测 ClientHello 中包含非标准 ALPN 协议名。Chrome 从不发送 `h2`, `http/1.1` 以外的 ALPN（除了 `h3` 用于 QUIC）。

**现状**: ShortID 已不再通过 ALPN 发送。TCP 伪装路径的 ALPN 列表固定为 `h2`, `http/1.1`（`turbo/src/constants.rs`，客户端与服务端共用）。认证令牌改为 ClientHello `legacy_session_id` 中的 HMAC（`turbo/src/protocol/camouflage/auth.rs`），服务端以常量时间比较验证。原改进方案中的 ClientHello Random 方案未采用。

- [x] 迁移到 ClientHello `legacy_session_id` HMAC 认证（`turbo/src/protocol/camouflage/auth.rs`）
- [x] 从 ALPN 列表移除 ShortID（ALPN 固定为 `h2`, `http/1.1`）
- [x] 更新服务端解析逻辑（`turbo/src/server/dispatcher.rs` 按 `legacy_session_id` 验证）

---

### ✅ P1 — FrameCipher 密钥清零 (已修复，附注)

**原问题**: `turbo/src/transport/crypto.rs` 中 `FrameCipher` 的 Drop 实现只清零了 `counter`，未清零密钥材料。

**现状**:
- 派生出的 c2s / s2c 密钥以 `Zeroizing<[u8; 32]>` 持有（`KeyPair` 类型与 `derive_connection_keys`），离开作用域时自动清零。
- `FrameCipher` 的 Drop 中 `counter` 通过 `zeroize` 清零。
- **附注**: `ChaCha20Poly1305` 内部的密钥副本由该 crate 自身的 Drop 实现负责清零，本项目无法直接控制其内存布局，这一点依赖第三方实现。

- [x] 确认 `chacha20poly1305` 在 Drop 时清零密钥（依赖其 Drop 实现，见附注）
- [x] 在 `KeyPair` 中以 `Zeroizing` 保存派生密钥
- [x] 确保 `counter` 通过 `zeroize` 清零

---

### 🟡 P1 — 重放攻击时序差异 (部分缓解，仍开放)

**问题**: 论文 4.4 的重放式探测 — 审查者将 ClientHello 重放到真实目标服务器对比 ServerHello 响应。

Turbo 在认证失败时回落到真实服务器（转发到 `target_sni:443`），探测者拿到的是真实服务器的 ServerHello。**但代理仍增加了一跳**。

**已缓解**: 代理路径使用预热连接池（`turbo/src/server/proxy_pool.rs`），维护若干到 `target_sni:443` 的预连接 TCP 流，消除了每次探测的 TCP 握手延迟；探测路径不做 DNS 解析。

| 子问题 | 状态 |
|---|---|
| TCP TTL 差异 | 🔴 开放 — 代理仍增加一跳，未实现 IP TTL 匹配 |
| TLS 握手时序 | 🟡 部分缓解 — 预热池命中时延迟接近直连；池耗尽时回退为新建连接，仍有差异 |
| 服务端 TLS 配置差异 | 🔴 开放 — 服务端仍使用 `SslAcceptor::mozilla_intermediate_v5` 预设（`turbo/src/server/mod.rs`），密码套件/扩展可能与目标服务器不同 |

- [x] 预建连接池到 `target_sni:443`（预热池，`turbo/src/server/proxy_pool.rs`）
- [ ] 考虑 `setsockopt(IP_TTL)` 匹配目标服务器响应的 TTL
- [ ] 评估是否需要替换 `mozilla_intermediate_v5` 为手动配置的 TLS 参数

---

### ✅ P2 — Proxy 回落 DNS 解析泄露 (已修复)

**原问题**: 每次探测触发时都会对 `target_sni` 做 DNS 解析，存在可观测的时序差异。

**现状**: `ProxyTargetCache`（`turbo/src/server/proxy_pool.rs`）在启动时解析一次，之后由后台任务刷新：
- 刷新间隔带 ±20% 抖动；连续失败时指数退避，上限 300 秒；刷新失败时保留上一次的地址集。
- 探测路径只读取缓存地址，从不触发 DNS；若没有可用缓存地址，直接关闭连接。
- 代理并发连接数有全局上限（256），超过时直接关闭新探测，不排队。
- 认证前（pre-auth）阶段的超时与并发上限由 F-01 修复一并加强（见第六节）。

- [x] 启动时解析并缓存 `target_sni` 的地址
- [x] 后台定期刷新（带抖动与退避）
- [x] 探测路径不做 DNS

---

### ✅ P2 — TLS 记录填充仅作用于 4KB 以上 (已修复)

**原问题**: 早期填充仅在 buffer 大于 4KB 时生效，小包（控制流量、DNS 查询等）可被统计分析区分于真实 HTTPS。

**现状**: `turbo/src/transport/framed.rs` 使用多级填充档位 `PAD_TIERS = [256, 512, 1024, 1400, 4096, 16384]`，每次 flush 填充到不小于其长度的最小档位：
- 长度恰好等于某档位、或超过最高档位时不填充；
- 与下一档位的差距为 1..=3 字节且不存在更大档位时不填充（无法容纳填充帧头）。

原方案"全部填充到 16KB"已由多级档位取代，避免了所有小包都呈现统一的 16KB 异常指纹。

- [x] 实现多级填充策略（256 / 512 / 1024 / 1400 / 4096 / 16384 字节档位）
- [x] 根据原始大小填充到不小于它的最小标准化档位
- [x] 使填充后的包大小分布更接近真实 HTTPS

---

### 🟢 P2 — impersonate 缺少 Kyber 后量子支持 (低-中风险，仍开放)

**问题**: `turbo/src/crypto/impersonate.rs` 的 `set_curves_list` 仅设置了 `X25519:P-256:P-384`。

真实 Chrome 130+ 的 `supported_groups` 包含 `X25519Kyber768Draft00`。缺少此扩展是一个被动指纹 — 审查者可能注意到 ClientHello 的 groups 中没有 Kyber。

注释中已提到此问题但未实现（同文件中的注释）。

- [ ] 调查 `boring = "4"` 是否支持 `X25519Kyber768Draft00` 曲线
- [ ] 如支持，添加到 `set_curves_list`
- [ ] 如不支持，调查 BoringSSL 编译选项或上游 PR

---

### 🟢 P3 — Padding 分布硬编码 (低风险，仍开放)

**问题**: `turbo/src/transport/jitter.rs` 的三态分布是硬编码的（60% 小包 / 30% 中包 / 10% 大包）。真实 HTTPS 的包大小分布是动态的，固定分布理论上可被 ML 模型学习。

**缓解因素**: 当前风险较低，原因：
1. padding 叠加在真实数据包之上，真实流量会混淆 padding 分布
2. 独立 padding 机制进一步打乱了分布
3. 审查者需要大量流量样本

- [ ] 可选：实现 per-connection 随机化 profile（Browsing / Streaming / API 等）
- [ ] 可选：允许通过配置文件自定义分布参数

---

### 🟢 P3 — QUIC 层使用 rustls-jls 而非 BoringSSL (已接受的架构风险)

**问题**: TCP 层用 BoringSSL，QUIC 层用 `rustls-jls`（rustls 的 JLS 分支，与 `quinn-jls` 配套）。

```toml
rustls = { package = "rustls-jls", version = "=0.23.36-1.3.1", default-features = false, features = ["ring", "std"] }
```

QUIC 连接的 TLS 行为是 rustls 的，不是 BoringSSL 的。如果审查者对 QUIC Initial 进行深度行为探测，rustls 的行为指纹可能与真实 Chrome（BoringSSL → QUIC）不同。

**缓解因素**: QUIC 全加密特性让中间盒注入探测包更困难，风险比 TCP 低。

这是一个已接受的架构风险 — 目前没有 BoringSSL 的 QUIC 实现可直接用于 Rust 生态。

- [ ] 长期：评估 `s2n-quic`（AWS 基于 BoringSSL 的 QUIC）的适配可行性
- [ ] 长期：关注 BoringSSL 原生 QUIC API 的 Rust 绑定成熟度

---

### 🟢 P3 — inner_key 无密码拉伸 (低风险，仍开放)

**问题**: `turbo/src/transport/crypto.rs` 的 `derive_connection_keys` 将用户提供的 `inner_key` 字符串直接传给 HKDF。HKDF 不提供密码拉伸（与 Argon2/scrypt 不同），弱密码的熵不会被放大。

**缓解因素**: `inner_key` 应为高熵随机密钥（`openssl rand -hex 32`），用户口令认证则由 Argon2 独立负责。

- [x] 文档示例统一推荐高熵随机密钥（`openssl rand -hex 32`，见 `MIGRATION.md`）
- [ ] 可选：提供自动生成 `inner_key` 的 CLI 命令（当前尚未实现）

---

## 三、论文攻击方式对照

| 论文攻击方式 | Reality (Go/uTLS) | **Turbo** |
|---|---|---|
| JA3/JA4 指纹 | ⚠️ uTLS 模拟 | ✅ BoringSSL 原生 |
| CCS 计数器阈值 | ❌ 16 vs 32 | ✅ 32 (原生) |
| Warning Alert 计数器 | ❌ 16 vs 4-32 | ✅ 4 (原生) |
| 握手后 CCS 注入 | ❌ 行为不一致 | ✅ 行为匹配 |
| ECH GREASE | ❌ uTLS 漏洞 | ⚠️ 尚未启用 ECH GREASE（未实现） |
| 注入式攻击 (4.5) | ❌ Go 行为不同 | ✅ BoringSSL 行为正确 |
| 重放攻击 (4.4) | ❌ Go TLS ≠ 真实服务器 | ⚠️ 预热池 + 回落缓解，TTL 与 TLS 配置仍有差异 |
| **ALPN 被动指纹** | ✅ 正常 ALPN | ✅ 仅 `h2`, `http/1.1` (已修复) |

---

## 四、检测手段与对策矩阵

| 检测手段 | 对策 | 状态 |
|---------|------|------|
| **SNI 阻断** | Turbo 伪装 (TCP) / JLS (QUIC) | ✅ |
| **TLS 指纹识别** | BoringSSL (Chrome 同源指纹) | ✅ |
| **CCS 阈值攻击** | BoringSSL (阈值 32，全链路一致) | ✅ |
| **注入式探测** | BoringSSL 原生行为 | ✅ |
| **主动探测 (Active Probing)** | ClientHello HMAC 验证 + 回落到真实服务器 | ✅ |
| **包长度分析** | 加权拟态轮廓 + 多级 TLS 记录填充 | ✅ |
| **时序关联分析** | 智能时序抖动 + 自适应 Jitter | ✅ |
| **静默连接检测** | 应用层心跳 | ✅ |
| **长连接指纹** | 连接轮换 (max_lifetime + jitter) | ✅ |
| **UDP 长连接阻断** | QUIC Port Hopping | ✅ |
| **单栈封锁** | IPv4/IPv6 双栈聚合 | ✅ |
| **ALPN 被动检测** | 已移除 ShortID，ALPN 固定为标准值 | ✅ |
| **重放式探测 (时序)** | 预热连接池 + 无 DNS 探测路径；TTL 与 TLS 配置差异待处理 | ⚠️ 部分缓解 |
| **CDN 封锁** | WebSocket / gRPC 传输（支持 CDN SNI） | ✅ |

---

## 五、协议技术细节

- **帧格式**: `[Type: 1B][Length: 2B BE][Payload]` — 紧凑 3 字节开销
- **应用层加密**: ChaCha20-Poly1305 AEAD, HKDF-SHA256 密钥派生, 方向性密钥分离 (c2s / s2c)
- **Nonce**: 96-bit 计数器 nonce, 方向性密钥保证 (key, nonce) 唯一性
- **Padding (数据)**: 三态加权分布 (60% 控制帧 40-100B / 30% 头部 250-600B / 10% 数据块 800-1200B)
- **TLS 记录填充**: 多级档位 256 / 512 / 1024 / 1400 / 4096 / 16384 字节
- **Jitter**: 自适应抖动（空闲放大 3x / 高流量最小化 / 正常使用配置范围）
- **双向填充**: 检测反方向活跃 + 本方向空闲，自动增强填充（间隔 0.5-2s，更大 padding）
- **Port Hopping**: QUIC 每 N 秒轮换 UDP 端口 (默认 0 = 禁用)
- **连接轮换**: max_lifetime_s (默认 300s) + lifetime_jitter_s (±60s)

---

## 六、本分支已修复项

以下修复位于当前开发分支（提交哈希见括号）：

- **F-01 — 认证前阶段有界化** (d85578a): TLS 握手受 ClientHello 截止时间约束；回落写入、认证失败回复与 gRPC 回落的 flush 均有超时；认证前连接并发上限为 256，许可在认证前工作真正结束后才释放。
- **N1 — 全隧道路由安全化** (8ea9c5b): 全隧道默认路由以 `/1` 路由对的形式安装（IPv4 与 IPv6），不再用 `/0` 替换宿主机默认路由；仅移除程序自己添加过的路由，并在关闭及路由出错时按逆序清理。
- **Wintun SHA-256 固定** (2223f73): Windows 打包脚本固定官方 Wintun 0.14.1 压缩包的 SHA-256，校验失败即终止打包。
