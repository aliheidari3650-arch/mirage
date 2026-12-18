<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="resources/common/icon@2x.png">
    <source media="(prefers-color-scheme: light)" srcset="resources/common/icon-light.png">
    <img src="resources/common/icon@2x.png" alt="Turbo VPN Logo" width="168">
  </picture>
</p>

<div dir="rtl">

# Turbo VPN (در حال توسعه و آزمایش)

[![Crates.io](https://img.shields.io/crates/v/turbo-vpn.svg)](https://crates.io/crates/turbo-vpn)
[![Documentation](https://docs.rs/turbo-vpn/badge.svg)](https://docs.rs/turbo-vpn/)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPLv3-blue.svg)](LICENCE)

> **یک VPN مخفی‌کار لایه ۳ نوشته‌شده با Rust که تلاش می‌کند شبیه ترافیک HTTPS معمولی باشد.** 🕶️

[English](README.md) | **فارسی** | [简体中文](README.zh-CN.md)

<img src="resources/docs/gui.png" alt="Turbo desktop GUI" width="800">

---

<a id="contents"></a>

## فهرست

1. [Turbo چیست؟](#what-is-turbo)
2. [چطور کار می‌کند](#how-it-works)
3. [پلتفرم‌های پشتیبانی‌شده و نصب](#supported-platforms-and-installation)
4. [شروع سریع](#quick-start)
5. [راهنمای پیکربندی](#configuration-guide)
6. [راه‌اندازی شبکهٔ سرور](#server-network-setup)
7. [مهاجرت از Mirage](#migrating-from-mirage)
8. [پرسش‌های متداول](#faq)
9. [نکات امنیتی](#security-notes)
10. [نقشهٔ راه](#roadmap)
11. [مجوز و قدردانی](#license-and-credits)

---

<a id="what-is-turbo"></a>

## Turbo چیست؟

Turbo یک **VPN لایه ۳** (layer-3) نسل جدید و مخفی‌کار است (ترافیک واقعی ICMP/TCP/UDP از طریق یک دستگاه TUN، نه فقط یک پروکسی SOCKS) که برای شبکه‌هایی ساخته شده که فعالانه دنبال ترافیک VPN می‌گردند.

</div>

> [!NOTE]
> Turbo **در حال توسعه و آزمایش** است. نام قبلی آن **Mirage** بود؛ نشانی مخزن GitHub (`aliheidari3650-arch/mirage`) تغییری نکرده است. انتظار ناهمواری‌ها و ایرادهای کوچک داشته باشید و پیش از اعتماد به آن برای کارهای مهم، [نکات امنیتی](#security-notes) را بخوانید.

<div dir="rtl">

نکات برجسته:

- 🛡️ **BoringSSL، پشتهٔ TLS خودِ Chrome.** اثر انگشت TLS تقلید نمی‌شود (روش uTLS)؛ خودِ همان کتابخانهٔ Chrome است، با GREASE و درهم‌ریختن افزونه‌ها.
- 🎭 **احراز هویت استتاری.** کلاینت‌ها هویتشان را با یک HMAC پنهان در ClientHello مربوط به TLS ثابت می‌کنند. بقیه (اسکنرها، سانسورچی‌ها، آدم‌های کنجکاو) بی‌سروصدا به یک وب‌سایت واقعی هدایت می‌شوند.
- 🚀 **دو ترنسپورت، به‌علاوهٔ حالت‌های CDN.** TCP+TLS و QUIC، با جایگزینی به‌ترتیب (`protocols = ["udp", "tcp"]`). WebSocket و gRPC می‌توانند تونل را از میان یک CDN یا reverse proxy عبور دهند (فقط با فعال‌سازی صریح).
- 🌊 **شکل‌دهی ترافیک.** padding، padding رکوردهای TLS، jitter و heartbeat الگوهای اندازه و زمان‌بندی را که VPN را لو می‌دهند محو می‌کنند.
- 🔐 **رمزنگاری داخلی.** یک لایهٔ اختیاری ChaCha20-Poly1305 درون تونل، تا حتی اگر یک CDN لایهٔ TLS بیرونی را باز کند، داده‌ها رمزنگاری‌شده بمانند.
- 🌐 **دوپشته (dual stack).** تونل‌های IPv4 و IPv6، شبکه‌هایی که IPv6 در آن‌ها اصلی است، و بدون نشت خانوادهٔ آدرسی که تونل حمل نمی‌کند (با محدودیت‌های مستندشده).

### چرا ساخته شد؟

پروتکل‌های VPN ساده دست‌دادن (handshake) قابل‌تشخیصی دارند. بسیاری از پروکسی‌های مبتنی بر TLS اثر انگشت یک مرورگر را کپی می‌کنند، اما کپی می‌تواند از اصل فاصله بگیرد و پژوهش منتشرشده (*Killing the Parrot*) چند راه برای تشخیص آن‌ها نشان می‌دهد. Turbo دستور دیگری را امتحان می‌کند: از خودِ اصل (BoringSSL) استفاده کن، در فیلدی احراز هویت کن که هر کلاینت TLS 1.3 از قبل با بایت‌های تصادفی پر می‌کند، و به هر کسی که نتواند احراز هویت شود همان سایت واقعی‌ای را نشان بده که انتظارش را داشت.

### مقایسه با بقیه

| ویژگی | Turbo | Xray (Reality) | NaiveProxy | AnyTLS | OpenVPN |
|---|---|---|---|---|---|
| **Transport** | TCP/TLS + QUIC + WS/gRPC + جایگزینی به‌ترتیب | TCP/TLS, QUIC, WS, gRPC | Chromium HTTP/2 | Custom TLS | TCP/UDP (custom) |
| **کتابخانهٔ TLS** | **BoringSSL** (از Chrome) | uTLS (تقلید Go) | Chromium (بومی) | OpenSSL | OpenSSL |
| **استتار TCP** | SNI + مقاومت در برابر active-probe | Reality | Chromium بومی | handshake سفارشی | ندارد (آشکار) |
| **استتار QUIC** | **JLS** (بدون گواهی برای سایتی که تقلید می‌شود، بدون رفت‌وبرگشت اضافه) | ندارد | ندارد | ندارد | ندارد |
| **لایهٔ VPN** | **VPN لایه ۳** (ICMP/TCP/UDP بومی) | پروکسی L4 (SOCKS/HTTP) | پروکسی L4 | پروکسی L4 | VPN لایه ۳ |
| **مبهم‌سازی** | Padding + Jitter + Heartbeat + **Inner Encryption** | Vision flow control | ندارد | ندارد | ندارد (نیازمند پلاگین) |
| **پشتیبانی CDN** | بله (WS/gRPC، فقط با فعال‌سازی صریح) | بله (WS/gRPC) | بله (به گواهی نیاز دارد) | بله | خیر |

این جدول مقایسهٔ خودِ پروژه است و اهداف طراحی را نشان می‌دهد؛ بنچمارک نیست.

---

<a id="how-it-works"></a>

## چطور کار می‌کند

سرور را مثل یک نگهبانِ خیلی مؤدب تصور کنید که جلوی یک وب‌سایت کاملاً معمولی ایستاده است. 🚪

</div>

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

<div dir="rtl">

<a id="camouflage-authentication"></a>

### احراز هویت استتاری

- کلاینت با `camouflage.target_sni` (مثلاً `www.microsoft.com`) به‌عنوان SNI و با اثر انگشت BoringSSL مربوط به Chrome وصل می‌شود.
- احراز هویت یک **توکن ۳۲ بایتی** است (nonce تصادفی، برچسب زمانی ماسک‌شده، و برچسب ۱۲ بایتی HMAC-SHA256 با کلید HKDF(`camouflage.secret`)) که در `legacy_session_id` پیام ClientHello حمل می‌شود (فیلدی که کلاینت‌های معمولی TLS 1.3 با ۳۲ بایت تصادفی پر می‌کنند). سرور آن را در زمان ثابت (constant-time) بررسی می‌کند، با یک replay cache و بازهٔ زمانی ±120 ثانیه. هیچ توکن ALPN غیراستانداردی ارسال نمی‌شود.
- اگر توکن نباشد یا اشتباه باشد، اتصال **به `target_sni:443` واقعی هدایت می‌شود** و یک prober فعال سایت اصلی را می‌بیند. این بازگشت (fallback) از یک استخر اتصال مشترک و محدود استفاده می‌کند: DNS هنگام راه‌اندازی resolve و در پس‌زمینه تازه می‌شود (روی مسیر probe هیچ DNS lookup‌ای انجام نمی‌شود)، اتصال‌ها از قبل گرم می‌شوند، با سقف سراسری ۲۵۶ اتصال هم‌زمان، timeout بیکاری ۶۰ ثانیه و مطلق ۳۰۰ ثانیه، و سقف ۶۴ MiB برای هر اتصال. این‌ها ثابت‌های داخل کد هستند و قابل پیکربندی نیستند.
- `camouflage.short_ids` **منسوخ است و نادیده گرفته می‌شود** (فقط یک هشدار چاپ می‌کند). طراحی قدیمی یک ShortID را در ALPN می‌گذاشت که از روی ترافیک عادی به‌راحتی شناسایی می‌شد.
- کد مربوطه: `turbo/src/protocol/camouflage/` و `turbo/src/server/dispatcher.rs`.

<a id="certificate-pinning"></a>

### Certificate pinning (سنجاق‌کردن گواهی)

SNI می‌گوید «microsoft.com» ولی سرور **گواهی خودش** را ارائه می‌دهد، پس بررسی‌های معمولی زنجیره و نام میزبان نمی‌توانند موفق شوند. به‌جای آن، کلاینت کلید عمومی سرور را pin می‌کند:

- `camouflage.server_pins = ["sha256/<base64 SPKI>"]` (به سبک HPKP: SHA-256 از DER مربوط به SubjectPublicKeyInfo گواهی leaf).
- می‌توانید چند pin فهرست کنید تا کلیدها را بدون دردسر بچرخانید.
- pin را با `turbo pin --cert server_cert.pem` روی سرور بگیرید، یا با `turbo pin --fetch host:port` از یک سرور در حال اجرا بگیرید (اعتماد در اولین استفاده یا trust-on-first-use؛ پس همیشه با مقداری که اپراتور می‌دهد مقایسه‌اش کنید).
- یک گواهی خودامضا (self-signed) کاملاً کار می‌کند. به گواهی سایتِ تقلیدشده نیازی نیست.

<a id="transports"></a>

### ترنسپورت‌ها

- **حالت TCP:** فریم‌های با پیشوند طول، کنترل ازدحام BBR، `TCP_QUICKACK` و batching هوشمند.
- **حالت QUIC:** استتار JLS (rustls-jls) که درون handshake عادی QUIC احراز هویت می‌شود (سرور گواهی خودش را ارائه می‌دهد که کلاینت در صورت تنظیم pinها آن را بررسی می‌کند؛ بدون رفت‌وبرگشت اضافه) با پرش پورت (port hopping) اختیاری (`transport.port_hopping_interval_s`).
- **WebSocket / gRPC:** تونل می‌تواند از میان یک CDN یا reverse proxy عبور کند، پشت یک فعال‌سازی صریح `cdn`.
- **جایگزینی به‌ترتیب:** `protocols = ["udp", "tcp"]` اول QUIC را امتحان می‌کند و در صورت شکست به TCP برمی‌گردد.

<a id="traffic-obfuscation-and-padding"></a>

### مبهم‌سازی ترافیک و padding

- **TLS record padding** نوشتن‌ها را به سطل‌های اندازه (256 / 512 / 1024 / 1400 / 4096 / 16384 بایت) گرد می‌کند تا اثر انگشت اندازهٔ رکورد محو شود.
- **padding وزن‌دار:** طول padding از یک توزیع وزن‌دار (به‌طور پیش‌فرض `triangular`، یا `uniform`) در بازهٔ `padding_min`..`padding_max` می‌آید، نه نویز یکنواخت ساده.
- **Padding متقارن:** انتقال‌های نامتقارن تشخیص داده می‌شوند و padding افزایش می‌یابد.
- **Jitter تطبیقی** زمان‌بندی ارسال را تصادفی می‌کند (در حالت بیکار گسترده‌تر، هنگام بار زیاد تنگ‌تر).
- **Heartbeat در لایهٔ برنامه** اتصال‌های بیکار را زنده نگه می‌دارد و از امضای «اتصال طولانی با صفر ترافیک» جلوگیری می‌کند.
- **چرخش اتصال** (`connection.max_lifetime_s`) اتصال‌های بلندمدت را بی‌صدا عوض می‌کند؛ آدرس TUN تغییر نمی‌کند، پس نشست شما می‌ماند.

<a id="inner-encryption-overview"></a>

### رمزنگاری داخلی (Inner encryption)

با `obfuscation.inner_encryption = true` و یک `camouflage.inner_key` مشترک (دست‌کم ۳۲ بایت)، هر فریم DATA با ChaCha20-Poly1305 *درون* تونل مهروموم می‌شود. کلیدها برای هر اتصال مشتق می‌شوند (تبادل nonce از هر دو طرف به‌علاوهٔ HKDF)، پس اتصال‌های موازی و چرخانده‌شده هرگز کلیدی را دوباره استفاده نمی‌کنند. همتاهای بدون کلید رد می‌شوند، MUX هم همین‌طور. هرگز بازگشتی به متن ساده (plaintext) وجود ندارد. این کمک می‌کند داده‌های شما حتی وقتی CDN لایهٔ TLS بیرونی را باز می‌کند خصوصی بمانند.

<a id="websocket-and-grpc-over-a-cdn"></a>

### WebSocket و gRPC روی CDN

- `"websocket"` و/یا `"grpc"` را به `protocols` کلاینت اضافه کنید؛ ترتیب همان اولویت است.
- با `cdn = false` (پیش‌فرض) قوانین اعتماد دقیقاً مثل TCP است: حالت turbo یعنی pin + session id استتاری.
- با `cdn = true` (فعال‌سازی صریح) باید `host` (برای WebSocket) یا `authority` (برای gRPC) را هم تنظیم کنید. TLS با WebPKI استاندارد در برابر همان میزبان CDN راستی‌آزمایی می‌شود؛ نه pin استفاده می‌شود و نه session id استتاری.
- مسیر پیش‌فرض gRPC برابر `/mirage.MirageTunnel/Stream` است. عمداً هنوز نام قدیمی را دارد تا با استقرارهای موجود سازگار بماند.

</div>

> [!WARNING]
> CDN‌ای که TLS را باز می‌کند می‌تواند متن ساده را ببیند، از جمله نام کاربری و گذرواژه در تبادل احراز هویت. `cdn = true` را فقط با CDN‌ای که به آن اعتماد دارید استفاده کنید.

<div dir="rtl">

<a id="ipv6-and-dual-stack"></a>

### IPv6 و دوپشته

- `tunnel_network` می‌تواند IPv4 یا IPv6 باشد (شبکهٔ اصلی). برای تونل با IPv6 اصلی، `tunnel_network_v4` یک شبکهٔ ثانویهٔ IPv4 اختیاری اضافه می‌کند.
- `transport.dual_stack = true` اتصال‌های IPv4 و IPv6 را تجمیع می‌کند؛ `transport.parallel_connections` (۱ یا بیشتر؛ در عمل ۲ تا ۴ کافی است) اتصال‌های بیشتری اضافه می‌کند.
- یک تونل کامل که فقط یک خانوادهٔ آدرس را حمل می‌کند، مسیر پیش‌فرض خانوادهٔ دیگر را می‌گیرد (دو مسیر `/1` به سمت TUN، و سپس دور ریخته می‌شود) تا نشت نکند. برای محدودیت‌ها [شبکهٔ اصلی IPv6](#ipv6-primary-network) را ببینید.

---

<a id="supported-platforms-and-installation"></a>

## پلتفرم‌های پشتیبانی‌شده و نصب

| پلتفرم | معماری | بسته‌های انتشار و اپ‌ها |
|---|---|---|
| Linux (Debian / Ubuntu / Fedora / RHEL) | x86_64 (بسته‌های release)؛ aarch64 از سورس | `.deb`، `.rpm`، `.AppImage`، `.tar.gz` — CLI (`turbo`)، `turbo-ctl`، پنل وب و رابط گرافیکی دسکتاپ |
| macOS | arm64 (Apple Silicon) + اپ SwiftUI | `turbo-<tag>-macos-arm64.dmg` (دسکتاپ Iced)، `Mirage-<tag>-macos-swiftui.dmg` (اپ بومی SwiftUI، بدون امضا در نبود کلید اپل)، `.tar.gz` |
| Windows | x86_64 | `turbo-<tag>-windows-x86_64-setup.exe` و `.zip` (اپ دسکتاپ + CLI + Wintun) |
| iPhone / iPad | arm64 | `Mirage-<tag>-ios-arm64.ipa` (اپ بومی SwiftUI + Network Extension؛ در CI بدون امضا — نیازمند امضای شخصی با Xcode / AltStore / SideStore) |
| Android | arm64-v8a, armeabi-v7a | فایل `.apk` یونیورسال (`*-android-debug-preview.apk` در نبود keystore انتشار؛ نسخهٔ امضاشده در صورت تنظیم secrets) |
| FreeBSD | x86_64, aarch64 | **آزمایشی.** بدون بک‌اند بومی مسیر (fail-closed) و بدون CI/بیلد انتشار |

<a id="linux"></a>

### Linux

**نصب تک‌خطی سرور + پنل مدیریت وب:**

</div>

```bash
curl -fsSL https://raw.githubusercontent.com/aliheidari3650-arch/mirage/main/resources/scripts/install-server.sh | sudo bash
```

<div dir="rtl">

**بسته‌های release:** بیلدهای انتشار شامل `.deb` (دبیان/اوبونتو)، `.rpm` (فدورا/RHEL)، `.AppImage` و `.tar.gz` به‌همراه `SHA256SUMS.txt` و گواهی SLSA هستند.

**از سورس:**

</div>

```bash
git clone https://github.com/aliheidari3650-arch/mirage
cd mirage
cargo build --release
cargo install --path turbo
```

<div dir="rtl">

<a id="macos"></a>

### macOS

بیلدهای انتشار شامل `turbo-<tag>-macos-arm64.dmg` (اپ دسکتاپ)، `Mirage-<tag>-macos-swiftui.dmg` (اپ بومی SwiftUI) و `.tar.gz` برای Apple Silicon هستند.

<a id="windows"></a>

### Windows

بیلدهای انتشار شامل `turbo-<tag>-windows-x86_64-setup.exe` و `.zip` هستند. تونل از [Wintun](https://www.wintun.net/) استفاده می‌کند.

<a id="iphone-ipad-and-the-native-macos-app"></a>

### iPhone، iPad و اپ بومی macOS

بیلدهای انتشار فایل‌های بدون امضای `Mirage-<tag>-ios-arm64.ipa` و `Mirage-<tag>-macos-swiftui.dmg` را پیوست می‌کنند. چون **نسخهٔ App Store وجود ندارد** و اپل برای Network Extension نیاز به امضای کد دارد، باید آن را با حساب توسعه‌دهندهٔ اپل خودتان امضا کنید یا از سورس در Xcode بسازید:

</div>

```bash
# 1. Build the Rust static libraries for all Apple platforms
zsh resources/scripts/build-apple.sh          # release; add --debug for a debug build

# 2. Open the project, pick your Signing Team, then Clean Build Folder and Run
open apple/Turbo/Turbo.xcodeproj
# Cmd+Shift+K (Clean Build Folder), then Cmd+R (Run)
```

<div dir="rtl">

این اپ دو target دارد: **Turbo** (اپ SwiftUI) و **TurboTunnel** (Network Extension با هستهٔ Rust). جزئیات بیشتر در [apple/README.md](apple/README.md) است.

### Android

بیلدهای انتشار فایل APK یونیورسال (`arm64-v8a` و `armeabi-v7a`) با Jetpack Compose و `libturbo_ffi.so` را پیوست می‌کنند (در نبود کلید keystore در secrets مخزن، نسخهٔ پیش‌نمایش با برچسب `*-android-debug-preview.apk` منتشر می‌شود). جزئیات بیشتر در [android/README.md](android/README.md) است.

<a id="docker"></a>

### Docker

ایمیج با کاربر غیر root به نام `turbo` اجرا می‌شود. باینری فقط file capability‌های `cap_net_admin` و `cap_net_bind_service` را دارد. `ENTRYPOINT` برابر `/usr/local/bin/turbo` و `CMD` پیش‌فرض برابر `server --config /etc/turbo/server.toml` است.

</div>

```bash
docker run --rm \
  --cap-add=NET_ADMIN --device=/dev/net/tun \
  -p 443:443/tcp -p 443:443/udp \
  -v $(pwd)/config:/etc/turbo \
  ghcr.io/aliheidari3650-arch/turbo-vpn:latest
```

<div dir="rtl">

- `--cap-add=NET_ADMIN` و `--device=/dev/net/tun` اجازهٔ ساخت رابط TUN را می‌دهند؛ `cap_net_bind_service` به پردازش غیر root اجازه می‌دهد پورت 443 را bind کند.
- `server.toml` (به‌علاوهٔ گواهی، کلید خصوصی و فایل کاربران) را در پوشهٔ mount‌شدهٔ `config/` بگذارید؛ داخل کانتینر در `/etc/turbo/` ظاهر می‌شود.
- برای اجرای کلاینت به‌جای سرور، فرمان را عوض کنید: `ghcr.io/aliheidari3650-arch/turbo-vpn:latest client --config /etc/turbo/client.toml`.
- داخل ایمیج، `/etc/turbo` مالکیت `root:turbo` با دسترسی `0750` دارد و سرویس فایل‌های پیکربندی را فقط برای خواندن باز می‌کند. فایل‌های mount‌شده باید برای کاربر `turbo` داخل کانتینر خواندنی باشند (uid/gid آن را با `docker run --rm --entrypoint id ghcr.io/aliheidari3650-arch/turbo-vpn:latest turbo` ببینید).
- فرمان‌های مدیریتی که باید پیکربندی بنویسند، مثل `turbo users`، باید با root اجرا شوند: `docker exec -u root <container> turbo users ...`.

---

<a id="quick-start"></a>

## شروع سریع

پنج دقیقه، یک سرور، یک کلاینت. ⚡

<a id="quick-start-1"></a>

### ۱. ساخت رمزها و گواهی (روی سرور)

</div>

```bash
# Shared camouflage secret (>= 32 bytes). Both sides must use the same value.
openssl rand -hex 32

# Optional: a separate key for inner encryption
openssl rand -hex 32
```

<div dir="rtl">

برای سرور به یک گواهی TLS و کلید هم نیاز دارید. یک گواهی خودامضا مشکلی ندارد، چون کلاینت‌ها آن را pin می‌کنند. مخزن یک جفت **فقط برای آزمایش** در `examples/cert/` دارد؛ هرگز برای کار واقعی از آن استفاده نکنید. سپس pin را چاپ کنید:

</div>

```bash
turbo pin --cert /etc/turbo/server_cert.pem
# prints something like: sha256/<44 base64 characters>=
```

> [!WARNING]
> `examples/cert/` شامل یک جفت کلید آزمایشی عمومی است که مجموعهٔ آزمون از آن استفاده می‌کند. هرگز آن را برای یک سرور واقعی به کار نبرید؛ گواهی و کلید خودتان را بسازید.

<div dir="rtl">

<a id="quick-start-2"></a>

### ۲. ساخت کاربر (روی سرور)

گذرواژه‌ها با Argon2 هش‌شده ذخیره می‌شوند.

</div>

```bash
turbo users --add /etc/turbo/users      # add a user (prompts for details)
turbo users --delete /etc/turbo/users   # remove a user
```

<div dir="rtl">

مسیر فایل کاربران یک آرگومان موقعیتی (positional) است و پیش‌فرضش `./users` است.

نام کاربری نباید خالی باشد و نمی‌تواند شامل `:` یا نویسه‌های کنترلی (control characters) باشد. فایل کاربران برای هر کاربر یک خط `username:hash` دارد، پس این نویسه‌ها آن را خراب می‌کنند و `turbo users --add` آن‌ها را نمی‌پذیرد.

<a id="quick-start-3"></a>

### ۳. پیکربندی سرور را بنویسید و اجرا کنید

از نمونهٔ سرور در [راهنمای پیکربندی](#minimal-server-and-client) (یا `examples/server.toml`) استفاده کنید، سپس:

</div>

```bash
turbo server --config /etc/turbo/server.toml
```

<div dir="rtl">

[راه‌اندازی شبکه](#server-network-setup) (forwarding + NAT) را فراموش نکنید تا کلاینت‌ها بتوانند از طریق سرور به اینترنت برسند.

<a id="quick-start-4"></a>

### ۴. پیکربندی کلاینت را بنویسید و وصل شوید

کاربر، همان `camouflage.secret` و pin را در `client.toml` بگذارید، سپس:

</div>

```bash
turbo client --config client.toml
```

<div dir="rtl">

هر دوی `client` و `server` به‌طور پیش‌فرض `--config client.toml` / `--config server.toml` را در پوشهٔ جاری می‌خوانند و `--env-prefix` را می‌پذیرند (پیش‌فرض `TURBO_`).

<a id="quick-start-5"></a>

### ۵. یا از رابط گرافیکی استفاده کنید

- **دسکتاپ (Linux / macOS / Windows):** `turbo-client-gui` را اجرا کنید (daemon: `turbo-client-daemon`). دکمه‌های «Fetch server pin» و «Paste pin» را دارد.
- **macOS / iPhone / iPad:** اپ بومی SwiftUI از [apple/Turbo](#iphone-ipad-and-the-native-macos-app).

<a id="command-reference"></a>

### مرجع فرمان‌ها

</div>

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

<div dir="rtl">

---

<a id="configuration-guide"></a>

## راهنمای پیکربندی

نمونه‌های کامل و کامنت‌دار در [`examples/`](examples/) هستند (`server.toml`، `client.toml`، `users` و گواهی‌های فقط برای آزمایش). هنگام ارتقا از نسخهٔ قدیمی‌تر (تغییرات ناسازگار در پیکربندی!) حتماً **[MIGRATION.md](MIGRATION.md)** را بخوانید (نسخهٔ فارسی: [MIGRATION.fa.md](MIGRATION.fa.md)؛ مرجع معتبر نسخهٔ انگلیسی است).

</div>

> [!TIP]
> **مسیریابی سراسری:** مسیر پیش‌فرض را به `0.0.0.0/1` + `128.0.0.0/1` تقسیم کنید. تطبیق طولانی‌ترین پیشوند (longest-prefix) آن‌وقت همهٔ ترافیک را بدون دست‌زدن به مسیر پیش‌فرض واقعی مطمئناً می‌گیرد.

<div dir="rtl">

اگر پیکربندی شما بارگذاری یا اعتبارسنجی نشود، پیام خطا فقط مکان، نوع خطا و مسیر فیلد را نشان می‌دهد. هرگز رمزها یا مقادیر (گذرواژه‌ها، `camouflage.secret`، pinها) را تکرار نمی‌کند. بعضی خطاهای اعتبارسنجی ممکن است به‌درستی به مسیر فایلی که شما تنظیم کرده‌اید اشاره کنند. CLI، رابط گرافیکی/daemon دسکتاپ و اپ‌های اپل همه از یک sanitizer مشترک استفاده می‌کنند (`user_safe_config_error`).

<a id="minimal-server-and-client"></a>

### سرور و کلاینت حداقلی

سرور:

</div>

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

<div dir="rtl">

کلاینت (pinها مفهومی سمت کلاینت هستند؛ سرور به هیچ‌کدام نیاز ندارد):

</div>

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

<div dir="rtl">

</div>

> [!WARNING]
> `<output of: openssl rand -hex 32>` یک جانگهدار است. این متن در مستندات عمومی آمده است، پس آن را با یک مقدار تازه‌ساخته جایگزین کنید.

<div dir="rtl">

<a id="camouflage-secret-and-pins"></a>

### رمز استتار و pinها

- `camouflage.secret` کلید مشترک استتار است (دست‌کم ۳۲ بایت، در دو طرف یکسان؛ `openssl rand -hex 32` شصت‌وچهار نویسه می‌دهد). سرور در حالت turbo همیشه به آن نیاز دارد. کلاینت هر وقت از `tcp` استفاده کند، یا از `websocket`/`grpc` بدون `cdn = true` صریح، به آن نیاز دارد.
- `camouflage.server_pins` راهی است که کلاینت به سرور اعتماد می‌کند. در حالت turbo کلاینت **دست‌کم یک pin** لازم دارد اگر فهرست پروتکل‌هایش `tcp` یا `websocket`/`grpc` بدون `cdn = true` صریح داشته باشد و `transport.insecure = false` باشد. در غیر این صورت راه‌اندازی شکست می‌خورد (fail closed). pinها هنگام بارگذاری اعتبارسنجی می‌شوند و پیام‌های خطا هرگز آن‌ها را تکرار نمی‌کنند.
- کلاینتی که هر پروتکل stream آن `cdn = true` صریح است به pin نیاز ندارد. کلاینت‌های فقط UDP هنگام بارگذاری بدون pin پذیرفته می‌شوند، اما QUIC برای سرور خودامضا به pin (یا `transport.insecure = true`، فقط برای آزمایش) نیاز دارد.
- چرخش pin: هنگام عوض‌کردن کلیدهای سرور، هم pin قدیمی و هم جدید را در فهرست نگه دارید.

گرفتن pin از یک سرور در حال اجرا:

- `turbo pin --fetch host:port [--sni <name>]` وصل می‌شود و pin را چاپ می‌کند (هدف‌های IPv6 به شکل `[addr]:port` نوشته می‌شوند). بدون `--config` هیچ تنظیم استتاری ندارد، پس در حالت turbo ممکن است pin سایتِ تقلیدشده را بگیرید. همیشه دوباره بررسی کنید.
- `turbo pin --fetch --config client.toml` مقدارهای `server.host`/`server.port`، SNI و تنظیمات `[camouflage]` را از پیکربندی کلاینت می‌خواند (یک `host:port` صریح برتری دارد؛ `--config` و `--sni` به `--fetch` نیاز دارند).
- در حالت turbo، fetch مثل یک کلاینت واقعی با `camouflage.secret` احراز هویت می‌کند، پس گواهی Turbo را می‌گیرید. بدون secret پیش از اتصال امتناع می‌کند.
- pin دریافتی **اعتماد در اولین استفاده (trust on first use)** است. پیش از استفاده آن را با خروجی `turbo pin --cert <server_cert.pem>` که اپراتور می‌دهد مقایسه کنید.

</div>

> [!WARNING]
> `transport.insecure = true` راستی‌آزمایی گواهی را خاموش می‌کند (با یک هشدار در هر اتصال). فقط برای آزمایش است: یک مهاجم میانی می‌تواند خود را جای سرور جا بزند و گذرواژه‌ها را در تبادل احراز هویت بخواند.

<div dir="rtl">

<a id="inner-encryption"></a>

### رمزنگاری داخلی

زیر `[obfuscation]` مقدار `inner_encryption = true` را بگذارید و در هر دو طرف همان `camouflage.inner_key` (دست‌کم ۳۲ بایت) را به کار ببرید. وقتی روشن باشد همتاهای قدیمی‌تر رد می‌شوند و MUX هرگز اتصال بدون کلید را نمی‌پذیرد.

کلاینت:

</div>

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

<div dir="rtl">

سرور:

</div>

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

<div dir="rtl">

<a id="quic-udp-and-jls"></a>

### QUIC (UDP) و JLS

QUIC از استتار JLS استفاده می‌کند. روی سرور، `quic_enabled = true` و `quic_bind_port = 443` شنونده را فعال می‌کنند. برای فعال‌سازی JLS روی UDP (فقط در حالت turbo) مقدارهای `camouflage.jls_password` و `camouflage.jls_iv` را در کلاینت و سرور یکسان تنظیم کنید (خطوط کامنت‌شده در `examples/*.toml` را ببینید). اگر `camouflage.server_pins` تنظیم شده باشد، QUIC گواهی سرور را با SPKI pinها بررسی می‌کند (مثل TCP). بدون pin، QUIC گواهی را با ریشهٔ WebPKI بررسی می‌کند و سرور خودامضا رد می‌شود، مگر `transport.insecure = true`. سرور تعداد اتصال‌های QUIC احرازنشده را محدود می‌کند: handshake و اولین stream باید ظرف `connection.timeout_s` (محدود به بازهٔ 1 تا 10 ثانیه) برسند؛ کل تبادل ورود (TCP و QUIC) باید ظرف دو برابر آن به‌علاوهٔ 2 ثانیه تمام شود (با پیش‌فرض `timeout_s = 30`، حداکثر 22 ثانیه)؛ هر اتصال QUIC احرازنشده در هر لحظه فقط یک stream پیش از احراز دارد؛ و اتصال‌هایی که احراز هویت نشوند بسته می‌شوند. روی کلاینت، `protocols = ["udp", "tcp"]` اول QUIC را امتحان می‌کند. `transport.port_hopping_interval_s` (ثانیه، `0` یعنی خاموش، پیش‌فرض `0`) پورت UDP را به‌طور دوره‌ای می‌چرخاند.

<a id="websocket-and-grpc-transport"></a>

### ترنسپورت WebSocket و gRPC

روی کلاینت، `"websocket"` / `"grpc"` را به `protocols` اضافه کنید (ترتیب همان اولویت است؛ اگر خواستید `"tcp"` را به‌عنوان پشتیبان نگه دارید) و `[transport.websocket]` / `[transport.grpc]` را پیکربندی کنید. کلاینت `enabled` را نادیده می‌گیرد؛ `transport.protocols` تعیین می‌کند کدام ترنسپورت‌ها به کار روند. روی سرور، شنونده‌ها را با `[websocket] enabled` / `[grpc] enabled` روشن کنید. `[fallback]` صفحه‌ای را که برای درخواست‌های نامنطبق برمی‌گردد کنترل می‌کند. `cdn_server_names` فهرست SNIهایی است که CDN شما برای رسیدن به origin استفاده می‌کند (به فعال‌بودن websocket یا grpc نیاز دارد، نمی‌تواند با `camouflage.target_sni` برابر باشد، و ورودی‌های خالی یا منتهی به نقطه با یک هشدار نادیده گرفته می‌شوند).

اتصال‌هایی که با `cdn_server_names` منطبق باشند **فقط** WebSocket/gRPC را سرو می‌کنند: هر چیز دیگری، حتی یک فریم احراز هویت ساده TCP مربوط به Turbo، صفحهٔ `[fallback]` را می‌گیرد و هرگز به احراز هویت Turbo نمی‌رسد. صفحهٔ fallback هدر `Server`/`Date`/نسخه ندارد. یک مسیر gRPC نامنطبق فعلاً یک پاسخ ثابت `text/plain` برمی‌گرداند و فقط از `fallback.status` استفاده می‌کند (نه `content_type`/`body`). کلاینت‌های TCP ساده روی نام‌های غیر CDN تحت‌تأثیر قرار نمی‌گیرند و همراه با WS/gRPC همزیستی دارند.

کلاینت (غیر CDN، مثل TCP با pin):

</div>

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

<div dir="rtl">

سرور:

</div>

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

<div dir="rtl">

کلاینت CDN صریح (وقتی هر استریم turbo توسط CDN پایان داده می‌شود، به pin یا secret نیازی نیست):

</div>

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

<div dir="rtl">

</div>

> [!WARNING]
> فهرست پروتکل‌ها هم‌زمان فهرست اعتماد است، چون شکست‌ها به پروتکل بعدی به‌ترتیب برمی‌گردند. پروتکل‌های CDN صریح (`cdn = true`) و پروتکل‌های pin‌دار را در یک فهرست با هم ترکیب نکنید.

<div dir="rtl">

<a id="ipv6-primary-network"></a>

### شبکهٔ اصلی IPv6

`tunnel_network` می‌تواند IPv4 یا IPv6 باشد (شبکهٔ اصلی). وقتی IPv6 اصلی است، `tunnel_network_v4` یک شبکهٔ ثانویهٔ IPv4 اختیاری را پیکربندی می‌کند. `tunnel_network_v6` نام قدیمی است: با اصلیِ V4، همان ثانویهٔ IPv6 است؛ با اصلیِ V6، یک مقدار IPv4 در آن به همان ثانویهٔ IPv4 اشاره می‌کند (و نمی‌شود آن را با `tunnel_network_v4` ترکیب کرد). شبکهٔ ثانویه‌ای هم‌خانواده با اصلی رد می‌شود.

کلاینت‌های قدیمی که قابلیت IPv6 اصلی را اعلام نمی‌کنند، ثانویهٔ IPv4 را به‌عنوان تنها آدرسشان می‌گیرند. اگر هیچ ثانویهٔ IPv4 پیکربندی نشده باشد، احراز هویتشان رد می‌شود.

در `[server] host` کلاینت، آدرس IPv6 را می‌توان لخت یا داخل کروشه نوشت (`fd00::1` / `[fd00::1]`). رشتهٔ اتصال همیشه `[addr]:port` را چاپ می‌کند، هیچ IP literal‌ای به‌عنوان SNI استفاده نمی‌شود (گواهی آن‌وقت در برابر IP SAN بررسی می‌شود) و هدف‌های `turbo pin --fetch` به شکل `[addr]:port` نوشته می‌شوند.

</div>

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

<div dir="rtl">

<a id="single-stack-tunnels-capturing-the-other-family-with-limits"></a>

#### تونل‌های تک‌پشته که خانوادهٔ دیگر را می‌گیرند (با محدودیت‌ها)

تصور کنید تونلی فقط IPv4 را حمل می‌کند؛ بدون این اصلاح، ترافیک IPv6 بی‌صدا از راه قدیمی بیرون از تونل می‌رفت. ببینید Turbo این شکاف را چطور می‌بندد.

اگر یک تونل کامل فقط یک خانوادهٔ آدرس را حمل کند، ترافیک خانوادهٔ دیگر در غیر این صورت با وجود «متصل» نشان‌دادنِ رابط، از مسیر پیش‌فرض فیزیکی بیرون می‌رود. Turbo حالا آن مسیر پیش‌فرض را می‌گیرد:

- **دسکتاپ (Linux، CLI/daemon مک، Windows):** برای پیکربندی تونل کامل (یک `/0`، یا یک جفت کامل مسیر `/1`، در هر خانواده)، `ClientRoutePlan` دو مسیر override برای خانوادهٔ غایب اضافه می‌کند که به TUN اشاره می‌کنند (`::/1` + `8000::/1` برای تونل فقط IPv4؛ `0.0.0.0/1` + `128.0.0.0/1` برای تونل فقط IPv6).
- **جایگزینی /0:** یک `/0` پیکربندی‌شده از آن خانواده با جفت `/1` جایگزین می‌شود (مستقل از metric، و بدون حذف مسیر پیش‌فرض سیستم). مسیر خواندن TUN بسته‌های آن خانواده را پیش از forward حذف می‌کند و مسیرهایی که خودش اضافه کرده هنگام قطع اتصال برداشته می‌شوند.
- **تعارض مسیرها:** اگر هر پیشوند مسیر تونل یا مسیر fail-closed `/1` از قبل در جدول مسیریابی وجود داشته باشد، کلاینت با خطایی که آن پیشوند را نام می‌برد از راه‌اندازی خودداری می‌کند، مسیرهایی را که خودش تازه اضافه کرده برمی‌گرداند و مسیر از قبل موجود را دست‌نخورده می‌گذارد.
- **مسیرهای استثنا:** برای مسیرهای استثنا (`excluded_routes` و استثناهای میزبان سرور در Windows)، اگر مسیر از قبل موجود با مقصد فیزیکی منطبق نباشد راه‌اندازی شکست می‌خورد، در حالی که یک مسیر استثنای از قبل موجودِ منطبق دست‌نخورده می‌ماند و هرگز توسط Turbo حذف نمی‌شود. با مسیرهای split تنها (بدون `/0` یا جفت کامل `/1`) چیزی تغییر نمی‌کند: نه مسیر مصنوعی، نه فیلتر. تونل‌های دوپشته تغییری نمی‌کنند.
- **محدودیت‌ها:** دو مسیر `/1` مسیرهای اختصاصی‌تر را override نمی‌کنند. زیرشبکه‌های LAN متصل روی رابط فیزیکی، link-local (`fe80::/10`، `169.254/16`) و multicast (مثل `ff02::fb` برای mDNS) پیشوندهای بلندتری دارند، پس ترافیک آن خانواده به آن مقصدها هنوز از رابط فیزیکی بیرون می‌رود. پیشوندهای فهرست‌شده در `excluded_routes` دسکتاپ (هر دو خانواده) هم از طریق gateway فیزیکی برگردانده می‌شوند و تونل را دور می‌زنند.
- **آدرس‌های سرور و استخر:** Turbo تلاش می‌کند اتصال به سرور بیرون از تونل بماند. در دسکتاپ، سوکت‌های خروجی به سمت سرور (از جمله اتصال‌های چرخشی MUX و اتصال‌های خودترمیم) سعی می‌کنند به رابط فیزیکی bind شوند. برای هر خانوادهٔ آدرسی که این bind ممکن نباشد، Turbo برای آدرس‌های سرور و استخرِ همان خانواده که مسیرهای تونل آن‌ها را می‌گیرند، مسیرهای استثنای میزبان (host exclusion) نصب می‌کند. در Windows امکان bind سوکت وجود ندارد و همیشه همین کار انجام می‌شود. اگر مسیر فیزیکیِ خانوادهٔ آدرسی که اتصال واقعاً از آن استفاده می‌کند برقرار نشود (gateway فیزیکی پیدا نشود، افزودن مسیر شکست بخورد، یا مسیر متعارضی وجود داشته باشد)، اتصال به‌صورت fail closed متوقف می‌شود.
- **اپل (macOS/iOS):** Network Extension تنظیمات جانگهدار برای خانوادهٔ غایب نصب می‌کند (`fd00::/128` + `::/0`، یا `192.0.2.1/32` + `0.0.0.0/0`) و آن خانواده را داخل extension حذف می‌کند. اگر هیچ‌کدام از دو آدرس resolve نشود، راه‌اندازی شکست می‌خورد. در iOS، Android و Network Extension مک، مسیرها به‌صورت اعلامی از طریق API شبکهٔ VPN سیستم‌عامل اعمال می‌شوند و Turbo جدول مسیریابی را در آن‌ها ویرایش نمی‌کند. جزئیات را در [apple/README.md](apple/README.md) ببینید.
- **DNS:** همهٔ پلتفرم‌ها فقط resolverهای خانوادهٔ حمل‌شده توسط تونل را نصب می‌کنند، و وقتی همهٔ resolverهای پیکربندی‌شده به خانوادهٔ حمل‌نشده تعلق دارند، به resolverهای عمومی همان خانواده برمی‌گردند. دسکتاپ وقتی هیچ سروری پیکربندی نشده DNS سیستم را بدون تغییر نگه می‌دارد؛ اپ‌های اپل وقتی فهرست فیلترشده خالی است از resolverهای عمومی خانوادهٔ حمل‌شده استفاده می‌کنند.

میزبان‌هایی که IPv6 در آن‌ها غیرفعال است شناسایی می‌شوند (Linux مقدار `disable_ipv6` را می‌خواند، macOS یک سوکت را آزمایش می‌کند، Windows از `GetIpForwardTable2(AF_INET6)` می‌پرسد) و شکست مسیرهای IPv6 در آن‌ها اتصال را قطع نمی‌کند. مقدارهای بازگشتی Windows هنوز به تأیید CI نیاز دارند.

هنوز به راستی‌آزمایی روی CI یا دستگاه واقعی نیاز دارد: آزمون netns در Linux (به root و `/dev/net/tun` نیاز دارد؛ `cargo test -p turbo-vpn --lib linux_full_tunnel_blackhole_routes_in_private_netns -- --ignored`) امروز فقط جهت فقط-IPv4 را پوشش می‌دهد. در macOS باید تأیید شود که routing socket مسیرهای on-link `/1` را روی یک utun بدون آدرس آن خانواده می‌پذیرد، که ترافیک واقعاً گرفته و حذف می‌شود، و که مسیرها پس از قطع اتصال برداشته شده و اتصال برمی‌گردد. در Windows باید تأیید شود که Wintun / `CreateIpForwardEntry2` جفت‌های `/1` را با next hop نامشخص می‌پذیرد، metric 5 اعمال می‌شود، مسیرها هنگام قطع اتصال برداشته می‌شوند، استثنای سرور بین‌خانواده‌ای کار می‌کند، و پرس‌وجو با IPv6 غیرفعال چه برمی‌گرداند. CI مربوط به macOS/iOS باید تأیید کند که NetworkExtension تنظیمات جانگهدار اپل را می‌پذیرد.

<a id="routing-excluded-routes-and-fail-closed"></a>

### مسیریابی، `excluded_routes` و رفتار fail-closed

مسیرها مثل تابلوهای راهنمایی‌اند: تابلوی اشتباه ترافیک را از میانبری می‌برد که نمی‌خواستید، پس Turbo ترجیح می‌دهد بایستد تا حدس بزند.

در دسکتاپ، Turbo جدول مسیریابی شما را تغییر می‌دهد، پس عمداً در این کار سخت‌گیر است. خلاصهٔ ماجرا این است: اگر Turbo نتواند ترافیک شما و ترافیک سرور را سر جای خودشان نگه دارد، متوقف می‌شود و بی‌سروصدا بدون مسیر ادامه نمی‌دهد.

</div>

```toml
[network]
routes = ["0.0.0.0/1", "128.0.0.0/1"]                 # send everything through the tunnel
excluded_routes = ["192.168.0.0/16", "10.0.0.0/8"]    # keep these on the physical network
```

<div dir="rtl">

- **مسیرهای استثنا بیرون از تونل می‌مانند.** برای هر پیشوند در `excluded_routes` یک مسیر از طریق gateway فیزیکی شما اضافه می‌شود. موارد تکراری ادغام می‌شوند. `0.0.0.0/0` و `::/0` رد می‌شوند و در نتیجه اتصال با خطا متوقف می‌شود.
- **نبودن CAP_NET_RAW در Linux.** اگر کلاینت نتواند سوکت‌ها را به رابط فیزیکی bind کند (SO_BINDTODEVICE به CAP_NET_RAW نیاز دارد)، Turbo یک هشدار ثبت می‌کند و به‌جای آن برای آن خانوادهٔ آدرس از مسیرهای استثنای میزبان استفاده می‌کند. اگر bind سوکت را می‌خواهید، CAP_NET_RAW را بدهید.
- **برخی مسیرهای استثنا عمداً نادیده گرفته می‌شوند.** ورودی‌ای که به خانوادهٔ آدرسی مربوط است که تونل حمل نمی‌کند (یعنی خانوادهٔ سیاه‌چاله‌شده در یک تونل کامل تک‌پشته)، با یک هشدار نادیده گرفته می‌شود، چون فرستادنش از رابط فیزیکی باعث نشت ترافیک می‌شود. ورودی‌های IPv6 هم روی میزبان‌هایی که IPv6 ندارند نادیده گرفته می‌شوند.
- **`excluded_routes` هرگز در `routes` حفره ایجاد نمی‌کند.** این فهرست فقط استثناهای فیزیکی اضافه می‌کند. اگر مسیری که تونل به آن نیاز دارد از قبل وجود داشته باشد، یا توسط مسیری با metric پایین‌تر پوشانده شده باشد، اتصال به‌صورت fail closed متوقف می‌شود. باید مسیر متعارض را حذف کنید یا `routes` را تغییر دهید؛ `excluded_routes` نمی‌تواند این مشکل را برطرف کند.
- **metric و پاک‌سازی.** در Linux، مسیرهای تونل و سیاه‌چالهٔ IPv6 با metric 1 و مسیرهای IPv4 با metric 0 ساخته می‌شوند. Turbo فقط مسیرهایی را حذف می‌کند که خودش ساخته است. مسیر استثنای مطابقی که از قبل وجود داشته، دست‌نخورده می‌ماند.
- **موبایل و Network Extension اپل.** iOS، Android و Network Extension مک مسیرها را به‌صورت اعلامی (declarative) و از طریق API شبکهٔ VPN سیستم‌عامل اعمال می‌کنند. Turbo جدول مسیریابی را در آن‌ها ویرایش نمی‌کند.

<a id="obfuscation-and-padding-validation"></a>

### اعتبارسنجی مبهم‌سازی و padding

`[obfuscation]` هنگام راه‌اندازی اعتبارسنجی می‌شود:

- `padding_probability` باید بین ۰.۰ و ۱.۰ باشد.
- `padding_min >= 1` و `padding_min <= padding_max`.
- `padding_max` نباید از ۱۶۰۰۰ (یا یک سقف فریم کوچک‌تر) بیشتر شود.
- `jitter_min_ms <= jitter_max_ms` و `jitter_max_ms <= 1000`.
- `padding_distribution` برابر `"uniform"` یا `"triangular"` است (پیش‌فرض: triangular).

پیش‌فرض‌های داخلی: `enabled = true`، `padding_probability = 0.15`، `padding_min = 40`، `padding_max = 1200`، `padding_distribution = "triangular"`، `jitter_min_ms = 0`، `jitter_max_ms = 20`. مقادیر `examples/*.toml` فقط نمونه‌اند و لزوماً پیش‌فرض نیستند (نمونه‌ها `jitter_max_ms = 0` می‌گذارند).

`tls_record_padding = true` هر نوشتن را تا سطل بعدیِ رکورد ۱۶ کیلوبایتی (۲۵۶ / ۵۱۲ / ۱۰۲۴ / ۱۴۰۰ / ۴۰۹۶ / ۱۶۳۸۴ بایت) padding می‌کند. نوشتن‌هایی که دقیقاً روی یک سطل هستند، در فاصلهٔ ۳ بایتی زیر ۱۶۳۸۴ باشند، یا از ۱۶ KiB بزرگ‌ترند padding نمی‌شوند. نوشتنی که تا ۳ بایت زیر هر سطل دیگر باشد به‌جای آن تا سطل بعدی padding می‌شود (فریم padding دست‌کم ۴ بایت لازم دارد). شما برای اندازهٔ یکنواخت‌تر رکوردها پهنای باند می‌پردازید.

<a id="connection-and-transport-options"></a>

### گزینه‌های اتصال و ترنسپورت

از `examples/client.toml` (توجه: `examples/client.toml` مقدار `protocols = ["udp", "tcp"]` را می‌گذارد، در حالی که پیش‌فرض داخلی هنگام حذف‌شدن `protocols` مقدار `["tcp"]` است):

</div>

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

<div dir="rtl">

سرور مقدار `connection.timeout_s` را به بازهٔ ۱ تا ۳۰۰ ثانیه محدود می‌کند و اگر مقدار را اصلاح کند، هشدار می‌دهد. مهلت‌های پیش از احراز هویت حداکثر ۱۰ ثانیه‌اند؛ [QUIC (UDP) و JLS](#quic-udp-and-jls) را ببینید.

موارد اضافهٔ سمت سرور در `examples/server.toml`: `isolate_clients = true` (کلاینت‌ها نمی‌توانند به هم برسند)، `[connection] tcp_nodelay` و `interface_name` (پایین‌تر). کلاینت می‌تواند با `static_client_ip` / `static_client_ip_v6` به‌صورت کلیدهای **سطح بالای** کلاینت (پیش از هر `[section]`، نه زیر `[server]`) یک آدرس ثابت درخواست کند؛ اگر آدرس گرفته شده باشد، اتصال رد می‌شود.

<a id="environment-variable-overrides"></a>

### بازنویسی با متغیرهای محیطی

هر کلید پیکربندی را می‌توان با یک متغیر محیطی با پیشوند `TURBO_` بازنویسی کرد، با `__` بین سطح‌های تودرتو:

</div>

```bash
TURBO_LOG__LEVEL=debug turbo server --config server.toml
```

<div dir="rtl">

پیشوند با `--env-prefix` قابل تنظیم است (پیش‌فرض `TURBO_`). متغیرهای قدیمی `MIRAGE_*` هنوز با هشدار «منسوخ» خوانده می‌شوند و در Turbo 1.0.0 حذف خواهند شد.

<a id="lifecycle-hooks-and-interface-name"></a>

### قلاب‌های چرخهٔ عمر و `interface_name`

`post_up` و `post_down` فرمان‌ها را پس از ساخته‌شدن رابط تونل و پیش از نابود‌شدنش اجرا می‌کنند، درست مثل PostUp/PostDown در WireGuard. `%i` با نام رابط TUN جایگزین می‌شود (همان `interface_name` که تنظیم کرده‌اید؛ بدون آن سیستم‌عامل نامی می‌دهد، پس هنگام استفاده از `%i` حتماً `interface_name` را بگذارید). نام‌های خالی، بلندتر از ۱۵ نویسه، شروع‌شونده با `-`، برابر `.` یا `..`، یا شامل چیزی جز حروف، ارقام، `_`، `.` و `-` رد می‌شوند و هیچ قلابی اجرا نمی‌شود. بدون آن‌ها Turbo هیچ راه‌اندازی خودکار شبکه‌ای انجام نمی‌دهد. هر دو باید در **سطح بالای** TOML و پیش از هر `[section]` باشند.

قلاب‌ها برای امنیت محدود شده‌اند:

- نام رابط باید در یک فهرست مجاز باشد (حداکثر ۱۵ نویسه، فقط حروف، ارقام، `_`، `.`، `-`، و با `-` شروع نشود). در غیر این صورت **هیچ قلابی اجرا نمی‌شود**.
- هر فرمان timeout ده‌ثانیه‌ای دارد (در صورت timeout کل گروه پردازش کشته می‌شود).
- stdout و stderr هرکدام به 64 KiB بریده می‌شوند.

---

<a id="server-network-setup"></a>

## راه‌اندازی شبکهٔ سرور

برای اینکه سرور ترافیک کلاینت‌ها را مسیریابی کند، به IP forwarding و NAT نیاز دارد. آن را با `post_up` / `post_down` پیکربندی کنید تا همراه تونل بیاید و برود.

<a id="iptables"></a>

### iptables (Debian 12 و قدیمی‌تر / Ubuntu 20.04)

</div>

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

<div dir="rtl">

<a id="nftables"></a>

### nftables (Debian 13+ / Ubuntu 22.04+ / RHEL 9+)

</div>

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

<div dir="rtl">

</div>

> [!TIP]
> `-s 10.11.12.0/24` / `ip saddr 10.11.12.0/24`، `fd00::/64` و `eth0` را با `tunnel_network` و رابط خروجی واقعی خودتان هماهنگ کنید. پاک‌سازی nftables یک فرمان واحد است که از iptables مرتب‌تر است.

<div dir="rtl">

---

<a id="migrating-from-mirage"></a>

## مهاجرت از Mirage

Turbo نام جدید Mirage است. خلاصه:

- crate با نام `mirage` حالا `turbo-vpn` است (`cargo install turbo-vpn`)؛ باینری `turbo` است. باینری‌های رابط گرافیکی `turbo-client-gui` و `turbo-client-daemon` هستند.
- پوشهٔ پیکربندی سرور از `/etc/mirage/` به `/etc/turbo/` رفته؛ پیکربندی رابط گرافیکی دسکتاپ از `~/.config/mirage` به `~/.config/turbo` منتقل شده (مسیرهای قدیمی تا `1.0.0` به‌عنوان جایگزین کار می‌کنند).
- متغیرهای محیطی از `MIRAGE_*` به `TURBO_*` رفته‌اند (متغیرهای قدیمی تا `1.0.0` با یک هشدار هنوز کار می‌کنند).
- شناسه‌های bundle اپل تغییر کرده‌اند (`com.mciart.turbo`، `com.mciart.turbo.tunnel`، و App Group با نام `group.com.mciart.turbo`)، پس باید تونل‌هایتان را دوباره اضافه یا درون‌ریزی کنید.
- نسخهٔ `0.1.0` تغییرات ناسازگار امنیتی و ترنسپورتی هم دارد: احراز هویت استتاری با session id، pinهای اجباری سرور در حالت turbo، کلیدهای داخلی به‌ازای هر اتصال، ترنسپورت‌های WebSocket/gRPC/CDN، تونل‌های با IPv6 اصلی و مسیریابی بدون نشت برای تک‌پشته.

راهنمای کامل، با جدول کامل تناظرها و دستورالعمل گام‌به‌گام، در **[MIGRATION.md](MIGRATION.md)** است (فارسی: [MIGRATION.fa.md](MIGRATION.fa.md)؛ مرجع معتبر نسخهٔ انگلیسی است).

---

<a id="faq"></a>

## پرسش‌های متداول

**چرا وقتی سرورم را probe می‌کنم یک وب‌سایت واقعی (مثلاً مایکروسافت) نشان می‌دهد؟**
همین هدف است. 🎭 اتصالی که HMAC معتبری در `legacy_session_id` پیام ClientHello نداشته باشد به `camouflage.target_sni:443` هدایت می‌شود. یک اسکنر، یک سانسورچی یا یک مرورگر کنجکاو سایت اصلی را می‌بیند. اگر هنگام آزمایش کلاینت خودتان این را می‌بینید، بررسی کنید که `camouflage.secret` در دو طرف یکی باشد و ساعت سیستم‌ها نزدیک به هم باشد (توکن بازهٔ ±120 ثانیه دارد).

**خطای ناسازگاری گواهی یا pin می‌گیرم. حالا چه کنم؟**
کلاینت کلید عمومی سرور را pin می‌کند. `turbo pin --cert <server_cert.pem>` را روی سرور اجرا کنید و خروجی را در `camouflage.server_pins` کلاینت بگذارید. اگر کلید گواهی را دوباره ساخته‌اید، pin عوض شده است. هنگام چرخش کلید، هم pin قدیمی و هم جدید را در فهرست نگه دارید. با `turbo pin --fetch` مراقب باشید: trust-on-first-use است، پس آن را با مقدار اپراتور مقایسه کنید.

**راه‌اندازی شکست می‌خورد و می‌گوید pin یا secret لازم است. چرا؟**
در حالت turbo، کلاینت‌هایی که از `tcp` (یا `websocket`/`grpc` بدون `cdn = true`) استفاده می‌کنند باید `camouflage.secret` و دست‌کم یک ورودی `server_pins` داشته باشند، مگر اینکه `transport.insecure = true` باشد (فقط برای آزمایش). این شکست عمدی است: Turbo حاضر نیست بدون محافظت در برابر حملهٔ مرد میانی اجرا شود.

**TCP یا QUIC؟**
TCP+TLS تقریباً همه‌جا کار می‌کند و در شبکه‌هایی که 443/TCP را اجازه می‌دهند بهترین استتار را دارد. QUIC (روی UDP، با JLS) تأخیر کمتری دارد (بدون پشتهٔ handshake مربوط به TCP+TLS)، اما بعضی شبکه‌ها جریان‌های طولانی UDP را کند یا مسدود می‌کنند (port hopping کمک می‌کند). پیش‌فرض خوب `protocols = ["udp", "tcp"]` است: اول QUIC، با TCP به‌عنوان پشتیبان.

**چطور Turbo را پشت یک CDN بگذارم؟**
`[websocket]` و/یا `[grpc]` را روی سرور فعال کنید، نام‌های origin مربوط به CDN را در `cdn_server_names` فهرست کنید، و روی کلاینت `protocols = ["websocket"]` را با `[transport.websocket] host = "<cdn domain>"` و `cdn = true` به کار ببرید (یا برای gRPC از `authority`). [ترنسپورت WebSocket و gRPC](#websocket-and-grpc-transport) را ببینید. یادتان باشد که CDN احراز هویت را به‌صورت متن ساده می‌بیند، مگر اینکه به آن اعتماد داشته باشید. رمزنگاری داخلی از جریان داده محافظت می‌کند، نه از تبادل ورود.

**چرا مسیر gRPC هنوز `/mirage.MirageTunnel/Stream` است؟**
برای سازگاری شبکه‌ای (wire compatibility) با استقرارهای موجود نگه داشته شده است. تغییر نام آن کلاینت‌ها و سرورهای قدیمی را می‌شکند، پس می‌ماند.

**روی iPhone و iPad کار می‌کند؟**
بله، از طریق اپ بومی SwiftUI در `apple/Turbo`، ولی باید خودتان آن را با Xcode و signing team شخصی خودتان بسازید. نسخهٔ App Store وجود ندارد. [iPhone، iPad و اپ بومی macOS](#iphone-ipad-and-the-native-macos-app) را ببینید.

**ایمیج Docker با root اجرا می‌شود؟**
خیر. با کاربر `turbo` و فقط با `cap_net_admin` و `cap_net_bind_service` اجرا می‌شود. `/etc/turbo` مالکیت `root:turbo` با دسترسی `0750` دارد، پس مطمئن شوید فایل‌های پیکربندی mount‌شده برای آن کاربر خواندنی هستند. برای فرمان‌های مدیریتی که فایل می‌نویسند از `docker exec -u root <container> turbo users ...` استفاده کنید.

**لاگ‌ها کجا هستند؟**
CLI (`turbo client` / `turbo server`) در ترمینال لاگ می‌نویسد؛ میزان جزئیات را با `[log] level` (`trace`، `debug`، `info`، `warn`، `error`) یا `TURBO_LOG__LEVEL` کنترل کنید. daemon دسکتاپ فایل `turbo-<instance>.log` را در `$XDG_STATE_HOME` می‌نویسد، وگرنه در `$XDG_RUNTIME_DIR`، وگرنه در `<tmp>/turbo-<uid>/` (پوشه با مجوز 0700 و لاگ با مجوز 0600؛ وقتی daemon با دسترسی بالا آن را بسازد مالکش root است، پس با `sudo` بخوانیدش). [MIGRATION.md](MIGRATION.md) را ببینید. در macOS، تونل Apple/FFI فایل `turbo_tunnel.log` را در پوشه‌ای که `TURBO_LOG_DIR` نام می‌برد می‌نویسد (پیش‌فرض `/tmp`). در iOS، ثبت لاگ متنی `tracing` در Rust برای ماندن در محدودیت حافظهٔ Network Extension غیرفعال است و تشخیص خطا از طریق لاگ‌گیری سیستمی Swift (`Logger` / `NSLog`) انجام می‌شود.

**سرور بالا می‌آید ولی کلاینت‌ها اینترنت ندارند.**
احتمالاً به forwarding و NAT نیاز دارید. [راه‌اندازی شبکهٔ سرور](#server-network-setup) را ببینید و بررسی کنید که `post_up` در سطح بالای TOML باشد و نام رابط از فهرست مجاز رد شود.

---

<a id="security-notes"></a>

## نکات امنیتی

</div>

> [!NOTE]
> تحلیل کامل، مشکلات شناخته‌شده، برنامهٔ بهبود و ماتریس اقدام‌های متقابل در برابر شناسایی در **[SECURITY_ANALYSIS.md](SECURITY_ANALYSIS.md)** است (به زبان چینی نوشته شده). برای گزارش یک آسیب‌پذیری، **[SECURITY.md](SECURITY.md)** را دنبال کنید: از یک [GitHub private security advisory](https://github.com/aliheidari3650-arch/mirage/security/advisories/new) استفاده کنید، نه یک issue عمومی.

<div dir="rtl">

**در برابر حمله‌های مقالهٔ *Killing the Parrot*:**

| حمله | واقعیت (Go/uTLS) | **Turbo** |
|---|---|---|
| اثر انگشت JA3/JA4 | تقلید uTLS | BoringSSL، بومی |
| آستانهٔ شمارندهٔ CCS | کشنده (16 در برابر 32) | مقاوم (32 سرتاسری) |
| شمارندهٔ warning alert | آشکار | رفتار بومی |
| حمله‌های injection (4.5) | Go رفتار متفاوتی دارد | BoringSSL این را متفاوت مدیریت می‌کند |
| نشت ECH GREASE | باگ uTLS | BoringSSL، بومی |
| حمله‌های replay (4.4) | TLS در Go با سرور واقعی فرق دارد | با proxy fallback کاهش می‌یابد |

**محافظت‌ها در این نسخه:**

- **احراز هویت استتاری:** HMAC-SHA256 در `legacy_session_id` پیام ClientHello، بررسی در زمان ثابت، replay cache، بازهٔ ±120 ثانیه.
- **Certificate pinning برای کلاینت‌های حالت turbo الزامی است** (مگر `transport.insecure = true` باشد، همهٔ پروتکل‌های stream به‌صراحت `cdn = true` باشند؛ کلاینت فقط UDP هنگام بارگذاری بدون pin پذیرفته می‌شود، اما handshake مربوط به QUIC آن برای سرور خودامضا به pin یا `transport.insecure = true` نیاز دارد). گواهی‌های خودامضا در اینجا مشکلی ندارند، به شرطی که pin را از یک کانال معتبر گرفته باشید (pin است که جلوی MITM را می‌گیرد).
- **کلیدهای داخلی به‌ازای هر اتصال:** تبادل nonce به‌علاوهٔ HKDF؛ همتاهایی که کلید یا nonce ندارند رد می‌شوند و هرگز بازگشتی به متن ساده وجود ندارد.
- **fallback محدود استتار:** استخر مشترک، DNS هنگام راه‌اندازی، اتصال‌های از پیش گرم‌شده، سقف سراسری هم‌زمانی ۲۵۶، timeout بیکاری ۶۰ ثانیه و مطلق ۳۰۰ ثانیه، سقف ۶۴ MiB برای هر اتصال.
- **قلاب‌های چرخهٔ عمر سخت‌شده:** فهرست مجاز نام رابط، timeout ده‌ثانیه‌ای با کشتن گروه پردازش، سقف خروجی 64 KiB.
- **تونل‌های تک‌پشته برای جلوگیری از نشت خانوادهٔ دیگر طراحی شده‌اند** (با محدودیت‌هایی که بالا توضیح داده شد).
- **مسیریابی fail-closed:** اگر آدرس سرور نتواند بیرون از تونل نگه داشته شود، یا مسیری که تونل لازم دارد از قبل گرفته شده باشد، اتصال به‌جای اجرای بی‌مسیر متوقف می‌شود. Turbo فقط مسیرهایی را حذف می‌کند که خودش ساخته است. جزئیات در [مسیریابی، `excluded_routes` و رفتار fail-closed](#routing-excluded-routes-and-fail-closed).
- **خطاهای پیکربندی پاک‌سازی‌شده:** هیچ رمزی تکرار نمی‌شود.

**توصیه‌های عملی:**

- `camouflage.secret` و `camouflage.inner_key` را **۳۲ بایت یا بیشتر** نگه دارید و خودتان بسازید (`openssl rand -hex 32` شصت‌وچهار نویسه می‌دهد). هرگز متن جانگهدار نمونه‌ها را به کار نبرید و گواهی آزمایشی `examples/cert/` را هرگز دوباره استفاده نکنید.
- سرور را **با کاربر غیر root** اجرا کنید (ایمیج Docker از قبل همین کار را می‌کند).
- هر pin دریافتی را با خروجی `turbo pin --cert` اپراتور بسنجید.
- `cdn = true` را فقط با CDN‌ای که به آن اعتماد دارید به کار ببرید: TLS را باز می‌کند و می‌تواند اطلاعات ورود را ببیند.
- `transport.insecure = true` را فقط یک گزینهٔ آزمایشی بدانید.

**موارد باز شناخته‌شده (فهرست صادقانه):**

- proxy fallback با یک مبدأ واقعی تفاوت زمانی دارد (ریسک متوسط، اولویت P1 در `SECURITY_ANALYSIS.md`).
- چند رفتار مسیریابی هنوز به راستی‌آزمایی روی CI یا دستگاه واقعی نیاز دارند (macOS، Windows، Apple Network Extension؛ [بالا](#single-stack-tunnels-capturing-the-other-family-with-limits) را ببینید).
- سمت Swift اپ اپل به راستی‌آزمایی روی CI مک نیاز دارد.
- پروژه در حال توسعه و آزمایش است؛ ممیزی امنیتی مستقلی ندارد که بتوانیم به آن اشاره کنیم.

---

<a id="roadmap"></a>

## نقشهٔ راه

- [x] **فاز ۱:** تونل TCP/TLS
- [x] **فاز ۲:** پروتکل استتاری Turbo (استتار SNI در لایهٔ TCP + مقاومت در برابر active-probe)
- [x] **فاز ۳:** مبهم‌سازی ترافیک (padding، jitter، heartbeat)
- [x] **فاز ۴:** ترنسپورت QUIC (استتار h3، port hopping)
- [x] **فاز ۵:** تجمیع دوپشته + چرخش اتصال
- [x] **فاز ۶:** **یکپارچه‌سازی JLS** (استتار Turbo در لایهٔ QUIC: بدون گواهی، بدون رفت‌وبرگشت اضافه، مقاومت در برابر active-probe)
- [x] **فاز ۷:** **رابط گرافیکی بومی اپل** (SwiftUI برای macOS و iOS/iPadOS، با Network Extension)
- [x] **فاز ۷.۵:** **دفاع در عمق** (ChaCha20-Poly1305 در لایهٔ برنامه، TLS record padding، padding متقارن)
- [x] **فاز ۸:** پشتیبانی CDN (WebSocket، gRPC)
- [ ] بستن موارد باز [SECURITY_ANALYSIS.md](SECURITY_ANALYSIS.md)، با شروع از تفاوت زمانی fallback
- [ ] راستی‌آزمایی روی CI/دستگاه واقعی برای رفتارهای مسیریابی و Apple Network Extension که بالا فهرست شد
- [ ] کلاینت Android (اسکلت `android/` منجمد است و منتشر نمی‌شود)

---

<a id="license-and-credits"></a>

## مجوز و قدردانی

Turbo تحت مجوز **AGPL-3.0-or-later** منتشر شده است؛ [LICENCE](LICENCE) را ببینید.

Turbo از پروژهٔ Mirage سرچشمه گرفته است (نویسندگان در `Cargo.toml` فهرست شده‌اند: `mciart`)، که خودش به‌عنوان فورک از [Quincy](https://github.com/quincy-rs/quincy) اثر Jakub Kubík شروع شد. بر پایهٔ BoringSSL، rustls-jls (JLS) و اکوسیستم گستردهٔ شبکه‌نویسی Rust ساخته شده است. از همهٔ کسانی که کارشان این را ممکن کرد سپاسگزاریم. 💙

زبان‌های دیگر: [English](README.md) | [简体中文](README.zh-CN.md)

</div>
