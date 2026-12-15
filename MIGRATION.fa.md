[English](MIGRATION.md) | **فارسی**

<div dir="rtl">

> **توجه:** این سند ترجمهٔ فارسیِ [MIGRATION.md](MIGRATION.md) است. اگر میان نسخهٔ فارسی و انگلیسی تفاوتی دیده شد، نسخهٔ انگلیسی `MIGRATION.md` مرجع و معتبر است.

# ارتقا به نسخهٔ 0.1.0 (Turbo)

این راهنما دو موضوع را در نسخهٔ `0.1.0` پوشش می‌دهد:

1. **تغییر نام پروژه: Mirage → Turbo** (نام‌های جدید crate (بستهٔ Rust)، باینری و پیکربندی، لایه‌های سازگاری با نسخهٔ قبل تا `1.0.0`، و مراحل مهاجرت).
2. **تغییرات ناسازگار امنیتی و انتقال در 0.1.0** (احراز هویت با استتار در session-id، پین‌کردن گواهی سرور، کلیدهای داخلیِ مخصوص هر اتصال، انتقال‌های WebSocket/gRPC/CDN، تونل‌های با اولویت IPv6، و مسیریابی تک‌پشته بدون نشتی).

---

## تغییر نام پروژه: Mirage → Turbo

نام پروژه از **Mirage** به **Turbo** تغییر کرده است (نشانی مخزن گیت‌هاب، یعنی `https://github.com/aliheidari3650-arch/mirage`، تغییری نکرده است).

### جدول تطبیق سریع

| بخش | قدیم (Mirage) | جدید (Turbo) | توضیح |
|---|---|---|---|
| **crate اصلی (crates.io / پوشه / lib)** | `mirage` (`mirage/`, `use mirage::...`) | `turbo-vpn` (`turbo/`, `use turbo::...`) | نام `turbo` در crates.io قبلاً گرفته شده است؛ `[lib] name = "turbo"` |
| **crate رابط گرافیکی دسکتاپ (crates.io / پوشه / lib)** | `mirage-gui` (`mirage-gui/`, `mirage_gui`) | `turbo-vpn-gui` (`turbo-gui/`, `turbo_gui`) | با `[lib] name = "turbo_gui"` به‌صورت صریح |
| **crate رابط FFI (منتشر نشده)** | `mirage-ffi` (`mirage-ffi/`, `mirage_ffi`) | `turbo-ffi` (`turbo-ffi/`, `turbo_ffi`) | خروجی: `libturbo_ffi.{a,so,dylib}` |
| **crate تست‌های یکپارچه‌سازی (منتشر نشده)** | `mirage-tests` (`mirage-tests/`) | `turbo-tests` (`turbo-tests/`) | `publish = false` |
| **باینری CLI / سرور** | `mirage` (`mirage.exe`) | `turbo` (`turbo.exe`) | `cargo install turbo-vpn` |
| **باینری‌های رابط گرافیکی دسکتاپ و daemon** | `mirage-client-gui`, `mirage-client-daemon` | `turbo-client-gui`, `turbo-client-daemon` | در ویندوز با پسوند `.exe` |
| **پوشهٔ پیکربندی سرور (Linux / Docker)** | `/etc/mirage/` | `/etc/turbo/` | مسیر قدیمی تا `1.0.0` به‌عنوان جایگزین کار می‌کند |
| **پوشه‌های داده/وضعیت در Docker** | `/var/lib/mirage`, `/usr/srv/mirage` | `/var/lib/turbo`, `/usr/srv/turbo` | پوشهٔ خالی `/etc/mirage` برای سازگاری با mount‌های قدیمی نگه داشته شده است |
| **پوشهٔ پیکربندی رابط گرافیکی دسکتاپ (Unix)** | `~/.config/mirage` | `~/.config/turbo` | مسیر قدیمی تا `1.0.0` به‌عنوان جایگزین کار می‌کند |
| **پوشهٔ پیکربندی رابط گرافیکی دسکتاپ (Windows)** | `%AppData%/mirage` | `%AppData%/turbo` | مسیر قدیمی تا `1.0.0` به‌عنوان جایگزین کار می‌کند |
| **سوکت IPC / named pipe و لاگ daemon** | `$XDG_RUNTIME_DIR/mirage-{instance}.sock`, `\\.\pipe\mirage-{instance}.sock`, `$XDG_STATE_HOME/mirage-{instance}.log` | `turbo-{instance}.sock`, `turbo-{instance}.log` | رابط گرافیکی و daemon باید با هم ارتقا یابند. اگر `$XDG_RUNTIME_DIR` تنظیم نشده باشد، سوکت اکنون در یک پوشهٔ خصوصیِ هر کاربر یعنی `<tmp>/turbo-<uid>/` (با مجوز `0700`) ساخته می‌شود و دیگر مستقیماً در پوشهٔ موقت (`$TMPDIR`، پیش‌فرض `/tmp`) قرار نمی‌گیرد؛ لاگ daemon در آن پوشه، متعلق به root و با مجوز `0600` است، پس برای خواندنش از `sudo` استفاده کنید |
| **پیشوند متغیرهای محیطی (CLI، رابط گرافیکی، daemon)** | `MIRAGE_*` (مثلاً `MIRAGE_LOG__LEVEL`) | `TURBO_*` (پیش‌فرض `--env-prefix TURBO_`) | `MIRAGE_*` تا `1.0.0` همراه با هشدار خوانده می‌شود |
| **متغیر محیطی و فایل لاگ FFI** | `MIRAGE_LOG_DIR`, `mirage_tunnel.log` | `TURBO_LOG_DIR`, `turbo_tunnel.log` | `MIRAGE_LOG_DIR` تا `1.0.0` به‌عنوان جایگزین کار می‌کند |
| **مقدار `camouflage.mode` در TOML** | `"mirage"` | `"turbo"` (پیش‌فرض) | `"mirage"` تا `1.0.0` همراه با هشدار پذیرفته می‌شود |
| **نمونهٔ نام اینترفیس TUN / نام سرور** | `mirage0` | `turbo0` | در مثال‌ها و مستندات |
| **ایمیج و کاربر Docker** | ایمیج `mirage`، کاربر `mirage`، `/usr/local/bin/mirage` | `ghcr.io/aliheidari3650-arch/turbo-vpn`، کاربر `turbo`، `/usr/local/bin/turbo` | wrapper مسیر `/usr/local/bin/mirage` تا `1.0.0` نگه داشته می‌شود |
| **پروژه و هدف‌های (target) Xcode اپل** | `apple/Mirage/Mirage.xcodeproj`, `Mirage` / `MirageTunnel` | `apple/Turbo/Turbo.xcodeproj`, `Turbo` / `TurboTunnel` | جداسازی کامل (D5) |
| **Bundle IDها و App Group اپل** | `com.mciart.mirage`, `com.mciart.mirage.tunnel`, `group.com.mciart.mirage` | `com.mciart.turbo`, `com.mciart.turbo.tunnel`, `group.com.mciart.turbo` | جداسازی کامل؛ کاربران باید تونل‌ها را دوباره اضافه/وارد کنند |
| **شناسه / ناشرِ بسته‌بندی دسکتاپ** | `rs.mirage.mirage` / `mirage-rs` | `com.mciart.turbo` / `mciart` | `packager.{linux,macos,windows}.toml` |

### تغییر نام نمادهای C FFI (برای کسانی که هسته را جاسازی می‌کنند)

اگر هستهٔ Rust را از طریق `turbo-ffi` در برنامهٔ خود جاسازی (embed) کرده‌اید، هدر، پرچم‌های لینکر و نمادهای C را به‌روز کنید:

- **هدر و include guard**: `mirage-ffi/include/mirage_ffi.h` (`MIRAGE_FFI_H`) → `turbo-ffi/include/turbo_ffi.h` (`TURBO_FFI_H`)
- **کتابخانهٔ استاتیک / اشتراکی**: `libmirage_ffi.{a,so,dylib}` (`-lmirage_ffi`) → `libturbo_ffi.{a,so,dylib}` (`-lturbo_ffi`)
- **انواع و enumها**: `MirageHandle` → `TurboHandle`، `MirageStatus` (`MIRAGE_STATUS_DISCONNECTED`, `MIRAGE_STATUS_CONNECTING`, `MIRAGE_STATUS_CONNECTED`, `MIRAGE_STATUS_ERROR`) → `TurboStatus` (`TURBO_STATUS_DISCONNECTED`, `TURBO_STATUS_CONNECTING`, `TURBO_STATUS_CONNECTED`, `TURBO_STATUS_ERROR`)، `MirageError` → `TurboError`، `MirageMetrics` → `TurboMetrics`، `MirageTunnelConfig` → `TurboTunnelConfig`
- **callbackها**: `MiragePacketWriteCallback` → `TurboPacketWriteCallback`، `MirageStatusCallback` → `TurboStatusCallback`، `MirageTunnelConfigCallback` → `TurboTunnelConfigCallback` (نوع `TurboPacketWriteBatchCallback` فقط در Rust وجود دارد و جزو هدر C نیست)
- **توابع صادرشده (۱۲ تابع)**: `mirage_create` → `turbo_create`، `mirage_start` → `turbo_start`، `mirage_send_packet` → `turbo_send_packet`، `mirage_send_packets` → `turbo_send_packets`، `mirage_stop` → `turbo_stop`، `mirage_destroy` → `turbo_destroy`، `mirage_get_status` → `turbo_get_status`، `mirage_get_metrics` → `turbo_get_metrics`، `mirage_free_string` → `turbo_free_string`، `mirage_validate_config` → `turbo_validate_config`، `mirage_fetch_server_pin` → `turbo_fetch_server_pin`، `mirage_insert_pin` → `turbo_insert_pin`
- **نکتهٔ JNI در اندروید**: اسکلت `android/` که هنوز منتشر نشده، فعلاً ثابت (frozen) است؛ `turbo-ffi` نمادهای فعلیِ `Java_com_mciart_mirage_MirageNative_*` و نام کلاس `com/mciart/mirage/MirageException` را بدون تغییر نگه می‌دارد.

### آنچه تا Turbo 1.0.0 خودکار کار می‌کند

همهٔ لایه‌های سازگاری قدیمیِ زیر در نسخه‌های `0.1.x` و `0.2.x` همراه با هشدار منسوخ‌شدن (deprecation) فعال می‌مانند و در **Turbo 1.0.0 حذف خواهند شد**:

- **متغیرهای محیطی (`MIRAGE_*`)**: وقتی `--env-prefix` همان پیش‌فرضِ `TURBO_` باشد، بارگذار پیکربندی متغیرهای `MIRAGE_*` را هم با اولویت پایین‌تر می‌خواند (در تعارض، `TURBO_*` همیشه برنده است) و یک هشدار می‌نویسد که فقط نام متغیرها را فهرست می‌کند (هرگز مقادیر آن‌ها را).
- **پوشهٔ لاگ FFI (`MIRAGE_LOG_DIR`)**: `turbo-ffi` ابتدا `TURBO_LOG_DIR` را بررسی می‌کند و سپس با هشدار منسوخ‌شدن به `MIRAGE_LOG_DIR` برمی‌گردد.
- **مسیر جایگزین برای `--config` در CLI**: اگر فایل درخواست‌شدهٔ `/etc/turbo/<file>` یا `~/.config/turbo/<file>` وجود نداشته باشد، `turbo` به‌جای آن `/etc/mirage/<file>` یا `~/.config/mirage/<file>` را بررسی می‌کند و با هشدار منسوخ‌شدن بارگذاری می‌کند (مسیرهای سفارشیِ صریح در جاهای دیگر بازنویسی نمی‌شوند).
- **پوشهٔ پیکربندی رابط گرافیکی دسکتاپ**: وقتی `--config-dir` صریحاً داده نشده باشد و `~/.config/turbo` (در Unix) یا `%AppData%/turbo` (در Windows) وجود نداشته باشد یا فایل `.toml` نداشته باشد، در حالی که `~/.config/mirage` (یا `%AppData%/mirage`) فایل `.toml` دارد، `turbo-client-gui` از پوشهٔ قدیمی می‌خواند و هشدار می‌دهد. فایل‌های کاربر هرگز خودکار جابه‌جا یا حذف نمی‌شوند.
- **مقدار `camouflage.mode = "mirage"` در TOML**: دقیقاً مانند `mode = "turbo"` پذیرفته می‌شود و هنگام اعتبارسنجی پیکربندی یک هشدار منسوخ‌شدن می‌دهد.
- **سازگاری کانتینر Docker**: ایمیج یک پوشهٔ خالی `/etc/mirage` را نگه می‌دارد (با مالکیت `root:turbo` و مجوز `0750`، مانند `/etc/turbo`؛ پیکربندیِ mount‌شده باید برای کاربر `turbo` داخل کانتینر قابل‌خواندن باشد) تا `-v ./config:/etc/mirage` از طریق مسیر جایگزین CLI همچنان کار کند، و `/usr/local/bin/mirage` را هم دارد (یک اسکریپت wrapper بدون `setcap` که روی stderr هشدار می‌دهد و `/usr/local/bin/turbo "$@"` را با `exec` اجرا می‌کند).

### سازگاری در سطح پروتکل (wire) حفظ شده است

- همهٔ ثابت‌های جداسازی دامنه در HKDF/HMAC (`mirage-camouflage-v1`، `mirage-secret-v1`، `mirage-inner-v2`، `mirage-c2s`، `mirage-s2c`؛ این‌ها هرگز به‌صورت متن ساده روی شبکه دیده نمی‌شوند) و `:path` پیش‌فرض gRPC (`"/mirage.MirageTunnel/Stream"`) **بدون تغییر نگه داشته شده‌اند**.
- **کلاینت‌ها/سرورهای قدیمیِ Mirage و کلاینت‌ها/سرورهای جدیدِ Turbo با نسخهٔ پروتکل یکسان با هم کار می‌کنند.** خودِ تغییر نام هیچ ناسازگاری‌ای در پروتکل ایجاد نمی‌کند. (البته ارتقاهای امنیتی `0.1.0` که در ادامه آمده‌اند، یعنی `camouflage.secret`، `camouflage.server_pins` و کلیدهای داخلیِ مخصوص هر اتصال، لازم می‌کنند که سرور و کلاینت‌ها را برای `0.1.0` با هم ارتقا دهید.)

### دستورالعمل‌های گام‌به‌گام مهاجرت

#### ۱. سرور Linux همراه با `systemd`

**گام ۱.** پوشهٔ پیکربندی را کپی کنید و مسیرهای داخلی (`certificate_file`، `certificate_key_file`، `users_file`) را در `/etc/turbo/server.toml` به‌روز کنید و `mode = "turbo"` بگذارید:

</div>

```bash
sudo cp -a /etc/mirage /etc/turbo
```

<div dir="rtl">

**گام ۲.** فایل `mirage.service` را با یک `/etc/systemd/system/turbo.service` سخت‌سازی‌شده جایگزین کنید (اگر اسکریپت‌هایتان هنوز `systemctl restart mirage` را اجرا می‌کنند، در دورهٔ گذار `Alias=mirage.service` را نگه دارید):

</div>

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

<div dir="rtl">

این unit با کاربر بدون‌امتیازِ `turbo` اجرا می‌شود و فقط همان دو capability لازم را دارد (مانند ایمیج Docker). کاربر را بسازید و پیکربندی را در اختیارش بگذارید، مثلاً `sudo useradd --system --no-create-home --shell /usr/sbin/nologin turbo && sudo chown -R root:turbo /etc/turbo && sudo chmod -R g+rX,o-rwx /etc/turbo`. hookها با همین کاربر اجرا می‌شوند: hookهای نمونهٔ `post_up` (یعنی `sysctl -w net.ipv4.ip_forward=1` و قوانین NAT در `iptables`) با کاربر `turbo` شکست می‌خورند و شکست یک hook فقط به‌صورت هشدار ثبت می‌شود؛ یعنی کلاینت‌ها وصل می‌شوند اما اینترنت نخواهند داشت. یا آن تنظیمات را از `post_up`/`post_down` بیرون ببرید و در خط‌هایی که با root اجرا می‌شوند بگذارید، مثلاً `ExecStartPre=+/usr/sbin/sysctl -w net.ipv4.ip_forward=1` (یا از `/etc/sysctl.d/` و یک ruleset از nftables که مالکش root است استفاده کنید)، یا اگر hookها باید همچنان با root اجرا شوند، خط‌های `User=`، `Group=`، `NoNewPrivileges=`، `CapabilityBoundingSet=` و `AmbientCapabilities=` را حذف کنید.

**گام ۳.** سرویس‌ها را جابه‌جا کنید. مخزن هیچ فایل unit‌ای همراه ندارد، پس unit بالا فقط یک نمونه است. `Alias=mirage.service` تنها زمانی کار می‌کند که دیگر فایل unit واقعیِ `mirage.service` وجود نداشته باشد؛ بنابراین ابتدا unit قدیمی را کنار بگذارید. دستورها در اولین خطا متوقف می‌شوند:

</div>

```bash
FRAG=$(systemctl show -p FragmentPath --value mirage.service)
echo "old unit: $FRAG"   # expect /etc/systemd/system/mirage.service
sudo systemctl disable --now mirage.service \
  && sudo mv "$FRAG" "$FRAG.bak" \
  && sudo systemctl daemon-reload \
  && sudo systemctl enable --now turbo.service
```

<div dir="rtl">

#### ۲. Docker

mount‌های قدیمیِ `-v ./config:/etc/mirage` تا `1.0.0` همراه با هشدار منسوخ‌شدن همچنان کار می‌کنند. دستور compose/run خود را به ایمیج جدید، مسیر mount جدید و دستور `turbo` به‌روز کنید:

</div>

```bash
docker run --rm \
  --cap-add=NET_ADMIN --device=/dev/net/tun \
  -p 443:443/tcp -p 443:443/udp \
  -v $(pwd)/config:/etc/turbo \
  ghcr.io/aliheidari3650-arch/turbo-vpn:latest
```

<div dir="rtl">

#### ۳. رابط گرافیکی دسکتاپ

پروفایل‌های `.toml` خود را از پوشهٔ قدیمی به پوشهٔ جدید منتقل کنید:

- **Linux / macOS**: `mkdir -p ~/.config/turbo && mv ~/.config/mirage/*.toml ~/.config/turbo/`
- **Windows (PowerShell)**: `New-Item -ItemType Directory -Force "$env:APPDATA\turbo"; Move-Item "$env:APPDATA\mirage\*.toml" "$env:APPDATA\turbo\"`

#### ۴. اپ اپل (macOS / iOS — جداسازی کامل)

چون Bundle IDها (`com.mciart.turbo` / `com.mciart.turbo.tunnel`) و App Group (`group.com.mciart.turbo`) تغییر کرده‌اند، macOS و iOS برای اپ Turbo یک کانتینر sandbox جدید می‌سازند:

1. پروفایل‌های تونل `.toml` خود را از اپ قدیمی Mirage خروجی بگیرید یا کپی کنید.
2. اپ جدید Turbo را نصب کنید و تونل‌های خود را دوباره وارد (import) یا اضافه کنید.
3. پیکربندی VPN قدیمیِ Mirage را از **System Settings → VPN** (در macOS) یا **Settings → VPN** (در iOS) حذف کنید.

#### ۵. میان‌بُر اختیاری CLI برای اسکریپت‌های موجود

نصب‌های بومی (`cargo install turbo-vpn` و فایل‌های فشردهٔ انتشار (tarball)) فقط باینری `turbo` را نصب می‌کنند (باینری تکراریِ `mirage` وجود ندارد). اگر اسکریپت‌های محلی شما هنوز `mirage` را صدا می‌زنند، یک symlink موقت بسازید:

</div>

```bash
sudo ln -s "$(command -v turbo)" /usr/local/bin/mirage
```

<div dir="rtl">

---

## ارتقا به 0.1.0 (تغییرات امنیتی و انتقال)

نسخهٔ `0.1.0` تغییرات ناسازگار دیگری هم در پیکربندی دارد:

- احراز هویتِ استتار (camouflage) از شناسه‌های کوتاه ALPN به یک توکن HMAC در session ID پیام ClientHello منتقل شده است (`camouflage.secret` جایگزین `camouflage.short_ids` می‌شود)؛
- کلاینت‌های حالت `turbo` (از جمله `mode = "mirage"` قدیمی) باید گواهی سرور را پین کنند (`camouflage.server_pins`)، مگر اینکه صریحاً تأیید گواهی را غیرفعال کنند یا هر جریان (stream) پروتکل را در یک CDN خاتمه دهند (`cdn = true` برای websocket/grpc)؛
- رمزنگاری داخلی (inner encryption) برای هر اتصال کلیدهای جداگانه تولید می‌کند (هر دو طرف باید همین نسخه را اجرا کنند)؛
- سرور می‌تواند IPv6-primary باشد و انتقال‌های WebSocket/gRPC هم در دسترس هستند؛
- یک تونل کامل (full tunnel) که فقط یک خانوادهٔ آدرس را حمل می‌کند، اکنون مسیر پیش‌فرضِ خانوادهٔ دیگر را هم می‌گیرد و درون تونل دور می‌ریزد، به‌جای اینکه اجازه دهد از تونل عبور کند؛ ترافیک به مسیرهای فیزیکیِ دقیق‌تر (LAN متصل، link-local، multicast) و به پیشوندهای `excluded_routes` همچنان گرفته نمی‌شود.
- در دسکتاپ، آدرس سرور و آدرس‌های استخر اتصال روی شبکهٔ فیزیکی می‌مانند: اگر bind کردن سوکت از یک خانوادهٔ آدرسی محافظت نکند، Turbo برای آن مسیرهای استثنای میزبان نصب می‌کند، و اگر مسیر خانوادهٔ در حال استفاده برقرار نشود، اتصال به‌صورت fail closed متوقف می‌شود.

سرور و همهٔ کلاینت‌ها را با هم ارتقا دهید: در حالت camouflage، یک همتای قدیمی (قبل از 0.1.0) نمی‌تواند در برابر همتای نسخهٔ `0.1.0` احراز هویت شود. با `inner_encryption = true`، همتایی که کلیدهای مخصوص هر اتصال را ندارد رد می‌شود و هرگز بی‌سروصدا به متن ساده برنمی‌گردد.

## چه چیزی تغییر کرد

| تغییر | قبل | اکنون |
|---|---|---|
| احراز هویت camouflage | `camouflage.short_ids` (توکن ALPN) | `camouflage.secret` (حداقل ۳۲ بایت، HMAC در `legacy_session_id`) |
| تأیید سرور (سمت کلاینت) | هیچ — هر گواهی‌ای پذیرفته می‌شد (`SslVerifyMode::NONE`) | `camouflage.server_pins` (به شکل `sha256/<base64 SPKI>`)، مگر اینکه `transport.insecure = true` باشد یا تمام streamهای پیکربندی‌شده websocket/grpc با `cdn = true` باشند |
| کلیدهای رمزنگاری داخلی | یک کلید مشترک | کلیدهای مخصوص هر اتصال که از nonceهای مبادله‌شده ساخته می‌شوند (هر دو طرف باید همین نسخه را اجرا کنند) |
| انتقال‌ها (Transports) | TCP / QUIC | علاوه بر آن‌ها WebSocket و gRPC، با گزینهٔ صریح `cdn` برای هر پروتکل |
| شبکهٔ تونل | IPv4 به‌عنوان اصلی | هر دو خانواده می‌توانند اصلی باشند، با خانوادهٔ مقابل به‌عنوان ثانویهٔ اختیاری |
| تونل کامل تک‌پشته | خانوادهٔ غایب از مسیر پیش‌فرضِ فیزیکی می‌رفت | با دو مسیر `/1` گرفته می‌شود و درون تونل دور ریخته می‌شود (در دسکتاپ؛ اپ اپل از یک آدرس جایگزین/placeholder استفاده می‌کند). مسیرهای فیزیکیِ دقیق‌تر (LAN متصل، link-local، multicast) و پیشوندهای `excluded_routes` همچنان دور زده می‌شوند. |
| خطاهای پیکربندی | یک خطای خامِ TOML ممکن بود خطِ منبعِ مشکل‌دار را، حتی با مقدار یک secret، نمایش دهد | پاک‌سازی شده: فقط محل، نوع خطا و مسیر کلید، هرگز مقدارها |
| hookهای چرخهٔ حیات (lifecycle) | `interface_name` همان‌طور که بود استفاده می‌شد | `interface_name` باید با فهرست مجاز (allowlist) مطابقت داشته باشد، وگرنه همهٔ hookهای `post_up`/`post_down` رد می‌شوند (حالت امن/fail closed؛ راه‌اندازی ادامه می‌یابد) |
| محدوده‌های obfuscation | اعتبارسنجی نمی‌شد | مقادیر نامعتبر padding/jitter اکنون باعث شکست راه‌اندازی می‌شوند (`padding_min = 0`، `padding_max > 16000`، `jitter_max_ms > 1000`، بازه‌های وارونه و …) |

`camouflage.short_ids` هنوز پذیرفته می‌شود اما نادیده گرفته می‌شود (یک هشدار ثبت می‌شود).

کلاینت قدیمیِ حالت mirage اصلاً گواهی سرور را تأیید نمی‌کرد (`SslVerifyMode::NONE`): یک مهاجم فعال در میانهٔ راه (man-in-the-middle) می‌توانست خود را به‌جای سرور جا بزند و نام کاربری و گذرواژه‌ای را که هنگام احراز هویت فرستاده می‌شود بخواند. پین‌کردن همین شکاف را می‌بندد؛ `transport.insecure = true` همان رفتار قدیمی و ناامن را نگه می‌دارد (مهاجم میانی می‌تواند گذرواژه را بخواند).

## کلاینت

قبل:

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
mode = "mirage"
target_sni = "www.microsoft.com"
short_ids = ["abcd1234"]

[log]
level = "info"
```

<div dir="rtl">

بعد (secret مشترک و پین سرور):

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

ساخت مقادیر:

- با `openssl rand -hex 32` مقدار `camouflage.secret` را بسازید (همین مقدار باید روی سرور هم گذاشته شود).
- روی سرور، دستور `turbo pin --cert server_cert.pem` مقدار `sha256/...` را چاپ می‌کند؛ آن را در `camouflage.server_pins` کپی کنید. هنگام تعویض گواهی، پین قبلی را کنار پین جدید نگه دارید.
- اگر پین را از اپراتور ندارید، `turbo pin --fetch host:port` آن را از یک سرور در حال اجرا می‌گیرد. پینِ دریافت‌شده به شیوهٔ trust-on-first-use (TOFU) است: پیش از اعتماد به آن، با خروجی `turbo pin --cert server_cert.pem` اپراتور مقایسه‌اش کنید. دستور `turbo pin --fetch --config client.toml` میزبان، پورت، SNI و تنظیمات camouflage را از پیکربندی می‌خواند؛ در حالت `turbo` لازم است `camouflage.secret` از قبل تنظیم شده باشد، وگرنه دریافت پین پیش از اتصال رد می‌شود. رابط گرافیکی دسکتاپ («Fetch server pin» / «Paste pin») و اپ اپل همین ابزارها را ارائه می‌دهند (برای ساخت نسخهٔ اپل به CI روی macOS نیاز است).

## سرور

قبل:

</div>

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

<div dir="rtl">

بعد:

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

سرور هرگز به `server_pins` نیاز ندارد؛ در صورت وجود فقط قالب آن را بررسی می‌کند.

## اختیاری: WebSocket / gRPC

سرور (listenerها را فعال کنید؛ `cdn_server_names` فهرست SNIهایی است که CDN برای رسیدن به origin استفاده می‌کند؛ این نام‌ها فقط WebSocket/gRPC سرو می‌کنند و برای هر چیز دیگری صفحهٔ `[fallback]` نمایش داده می‌شود (مسیر عدم‌تطابق در gRPC همچنان یک پاسخ ثابت `text/plain` برمی‌گرداند که فقط از `fallback.status` استفاده می‌کند و نه `content_type`/`body`)، در حالی که TCP ساده روی نام‌های غیر CDN به کار خود ادامه می‌دهد):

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

مقدار `cdn = false` (پیش‌فرض) قواعد اعتمادِ TCP را حفظ می‌کند: پین به‌علاوهٔ session ID مربوط به camouflage. `cdn = true` را فقط وقتی بگذارید که یک CDN، TLS را خاتمه می‌دهد؛ این حالت به `host` / `authority` نیاز دارد و به‌جای پین و session ID از WebPKI استفاده می‌کند:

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

CDN متن سادهٔ TLS را می‌بیند، از جمله مبادلهٔ احراز هویت را: `cdn = true` را فقط با یک CDN مورد اعتماد به کار ببرید.

## اختیاری: رمزنگاری داخلی (inner encryption)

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

مقدار `camouflage.inner_key` باید در هر دو طرف یکسان و دست‌کم ۳۲ بایت باشد. هر اتصال کلیدهای خودش را می‌سازد و MUX هرگز به متن ساده برنمی‌گردد.

## اختیاری: سرور IPv6-primary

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

مقدار `tunnel_network` می‌تواند IPv6 باشد؛ `tunnel_network_v4` ثانویهٔ اختیاریِ IPv4 است. یک مقدار V4 در `tunnel_network_v6` شکل قدیمیِ نوشتن همان ثانویه است (هر دو را با هم تنظیم نکنید). کلاینت‌هایی که از IPv6-primary پشتیبانی نمی‌کنند، ثانویهٔ IPv4 را به‌عنوان آدرس اصلی خود می‌گیرند، یا اگر ثانویهٔ IPv4 پیکربندی نشده باشد رد می‌شوند.

آدرس‌های IPv6 را می‌توان بدون کروشه یا با کروشه نوشت (`fd00::1` / `[fd00::1]`): رشته‌های اتصال به شکل `[addr]:port` هستند، آدرس‌های IP هرگز به‌عنوان SNI فرستاده نمی‌شوند (گواهی‌ها با IP SANها بررسی می‌شوند) و `turbo pin --fetch` قالب `[addr]:port` را می‌پذیرد.

## تغییر رفتار: تونل‌های تک‌پشته خانوادهٔ دیگر را هم می‌گیرند

پیش‌تر، یک تونل کامل که فقط IPv4 (یا فقط IPv6) را حمل می‌کرد، خانوادهٔ دیگر را روی مسیر پیش‌فرضِ فیزیکی رها می‌کرد: برنامه‌ها مستقیماً از آن استفاده می‌کردند، در حالی که کلاینت «متصل» نشان می‌داد. اکنون مسیر پیش‌فرضِ خانوادهٔ غایب به داخل تونل هدایت می‌شود و همان‌جا دور ریخته می‌شود؛ مسیرهای فیزیکیِ دقیق‌تر و `excluded_routes` گرفته نمی‌شوند:

- در Linux، daemon مربوط به macOS و Windows، یک تونل کامل برای خانوادهٔ غایب دو مسیر پوشاننده می‌گیرد (`::/1` + `8000::/1` برای تونل فقط-IPv4، و `0.0.0.0/1` + `128.0.0.0/1` برای تونل فقط-IPv6). یک `/0` پیکربندی‌شده از آن خانواده با این جفت جایگزین می‌شود. بسته‌ها درون تونل دور ریخته می‌شوند و مسیرها هنگام قطع اتصال برداشته می‌شوند. پیکربندی‌های فقط-split-route (بدون `/0` و بدون جفت کامل `/1`) و تونل‌های dual-stack بدون تغییر می‌مانند. این دو مسیر `/1` مسیرهای دقیق‌تر را نادیده نمی‌گیرند: زیرشبکه‌های LAN متصل، link-local (`fe80::/10`، `169.254/16`)، multicast (مثلاً `ff02::fb` برای mDNS) و هر پیشوند بلندتر دیگری روی اینترفیس فیزیکی همچنان از همان اینترفیس خارج می‌شوند، و پیشوندهای فهرست‌شده در `excluded_routes` دسکتاپ (از هر دو خانواده) هم به دروازهٔ فیزیکی اضافه می‌شوند و از تونل عبور می‌کنند.
- آدرس سرور و هر آدرس استخر اتصال که مسیرهای برنامه‌ریزی‌شده آن را می‌گرفتند، روی شبکهٔ فیزیکی می‌مانند. در دسکتاپ، سوکت‌ها سعی می‌کنند به رابط فیزیکی bind شوند (از جمله اتصال‌های rotation و self-healing). برای هر خانوادهٔ آدرسی که این bind ممکن نباشد، Turbo مسیرهای استثنای میزبان را برای آدرس‌های سرور و استخرِ همان خانواده که مسیرهای تونل آن‌ها را می‌گرفتند نصب می‌کند (Windows همیشه همین کار را انجام می‌دهد). اگر مسیر خانوادهٔ در حال استفاده برقرار نشود، اتصال به‌صورت fail closed متوقف می‌شود.
- اپ اپل همین کار را با یک آدرس جایگزین (placeholder) به‌علاوهٔ یک مسیر پیش‌فرض برای خانوادهٔ غایب انجام می‌دهد، بسته‌ها را در افزونه (extension) دور می‌ریزد و DNS را بر اساس خانوادهٔ حمل‌شده فیلتر می‌کند (به `apple/README.md` مراجعه کنید).

سرورهای DNS روی همهٔ پلتفرم‌ها به خانواده‌های حمل‌شده فیلتر می‌شوند: فقط resolverهای خانواده‌ای که تونل حمل می‌کند نصب می‌شوند و اگر همهٔ resolverهای پیکربندی‌شده متعلق به خانوادهٔ دیگر باشند، به‌جایشان resolverهای عمومیِ شناخته‌شدهٔ همان خانوادهٔ حمل‌شده استفاده می‌شوند. در دسکتاپ، اگر هیچ سرور DNS پیکربندی نشده باشد، DNS سیستم بدون تغییر می‌ماند؛ اپ اپل هر وقت فهرست فیلترشده خالی باشد (چیزی پیکربندی نشده یا همه فیلتر شده‌اند) از resolverهای عمومیِ خانوادهٔ حمل‌شده استفاده می‌کند.

اگر به این تکیه کرده بودید که IPv6 از تونل فقط-IPv4 عبور کند (یا IPv4 از تونل فقط-IPv6)، آن ترافیک دیگر از کنار تونل عبور نمی‌کند. اگر به آن نیاز دارید از تونل dual-stack یا یک split route صریح استفاده کنید. آنچه هنوز باید روی CI و دستگاه‌های واقعی راستی‌آزمایی شود (پذیرش مسیرهای `/1` توسط routing-socket/Wintun، حذف مسیرها، تنظیمات NetworkExtension) در `README.md` فهرست شده است.

## قواعد مسیریابی: استثناهای سرور، `excluded_routes` و fail-closed

این قواعد برای هر کلاینت `0.1.0` اعمال می‌شوند و خلاصهٔ [بخش مسیریابی در README](README.fa.md#routing-excluded-routes-and-fail-closed) هستند:

- مسیرهای `excluded_routes` از gateway فیزیکی عبور می‌کنند. موارد تکراری ادغام می‌شوند، `0.0.0.0/0` و `::/0` رد می‌شوند (اتصال با خطا متوقف می‌شود)، ورودی‌های مربوط به خانوادهٔ آدرسی که تونل حمل نمی‌کند با هشدار نادیده گرفته می‌شوند، و ورودی‌های IPv6 روی میزبان‌های بدون IPv6 نادیده گرفته می‌شوند.
- `excluded_routes` هرگز پیشوندی از `routes` را حذف نمی‌کند. اگر مسیری که تونل لازم دارد از قبل وجود داشته باشد، یا توسط مسیری با metric پایین‌تر پوشانده شده باشد، اتصال به‌صورت fail closed متوقف می‌شود: مسیر متعارض را حذف کنید یا `routes` را تغییر دهید.
- در Linux، مسیرهای تونل و سیاه‌چالهٔ IPv6 با metric 1 و مسیرهای IPv4 با metric 0 ساخته می‌شوند. Turbo فقط مسیرهایی را حذف می‌کند که خودش ساخته است.
- سرور مقدار `connection.timeout_s` را به بازهٔ ۱ تا ۳۰۰ ثانیه محدود می‌کند.
- در iOS، Android و Network Extension مک، مسیرها به‌صورت اعلامی (declarative) از طریق API شبکهٔ VPN سیستم‌عامل اعمال می‌شوند و Turbo جدول مسیریابی را در آن‌ها ویرایش نمی‌کند.

## چک‌لیست

- [ ] سرور و همهٔ کلاینت‌ها را به یک انتشار (release) یکسان ارتقا دهید.
- [ ] پیش از آنکه Turbo `1.0.0` لایه‌های سازگاری را حذف کند، این موارد را مهاجرت دهید: `/etc/mirage` → `/etc/turbo`، `~/.config/mirage` (`%AppData%/mirage`) → `~/.config/turbo` (`%AppData%/turbo`)، `MIRAGE_*` → `TURBO_*`، `MIRAGE_LOG_DIR` → `TURBO_LOG_DIR` و `camouflage.mode = "mirage"` → `"turbo"`.
- [ ] اپل (macOS/iOS): پروفایل‌های `.toml` را در اپ جدید Turbo دوباره وارد کنید و پروفایل VPN قدیمیِ Mirage را از System Settings / تنظیمات iOS حذف کنید.
- [ ] یک `camouflage.secret` بسازید (`openssl rand -hex 32`) و آن را در پیکربندی سرور و هر کلاینت بگذارید (هر کلاینتی که از streamِ غیر-CDN با `tcp`/`websocket`/`grpc` استفاده می‌کند؛ کلاینت‌های فقط-UDP و کلاینت‌هایی که همه‌چیزشان پشت CDN است، نه secret لازم دارند و نه پین).
- [ ] `camouflage.short_ids` را حذف کنید (با هشدار نادیده گرفته می‌شود).
- [ ] دستور `turbo pin --cert <server_cert.pem>` را اجرا کنید (یا با `turbo pin --fetch host:port` آن را بگیرید که TOFU است: با خروجی اپراتور مقایسه‌اش کنید) و پین را به هر کلاینت حالت `turbo` که کاملاً در CDN خاتمه نمی‌یابد اضافه کنید؛ هنگام تعویض گواهی پین‌های قدیمی را نگه دارید.
- [ ] `transport.insecure = true` را بیرون از محیط آزمایش تنظیم نکنید: تأیید پین را غیرفعال می‌کند، در هر اتصال هشدار می‌دهد و به یک مهاجم میانی اجازه می‌دهد خود را به‌جای سرور جا بزند و گذرواژه را بخواند.
- [ ] `interface_name` را با فهرست مجاز بسنجید (حداکثر ۱۵ نویسه، `[A-Za-z0-9_.-]`، شروع‌نشده با `-`، و نه `.`/`..`): نام غیرمجاز بی‌صدا همهٔ hookهای `post_up`/`post_down` را رد می‌کند (fail closed).
- [ ] اگر از رمزنگاری داخلی استفاده می‌کنید: همان `camouflage.inner_key` را در هر دو طرف تنظیم کنید و هر دو همتا را ارتقا دهید (همتاهای قدیمی‌تر رد می‌شوند).
- [ ] اگر از WebSocket/gRPC استفاده می‌کنید: `[websocket]` / `[grpc]` را روی سرور فعال کنید، پروتکل‌ها را در کلاینت اضافه کنید، و `cdn = true` را همراه با `host`/`authority` فقط پشت یک CDN مورد اعتماد به کار ببرید (SNIهای CDN فقط WebSocket/gRPC سرو می‌کنند؛ کلاینت‌های TCP ساده به استفاده از نام‌های غیر-CDN ادامه می‌دهند).
- [ ] اگر شبکهٔ تونل سرور IPv6 است: `tunnel_network_v4` را پیکربندی کنید یا بپذیرید که کلاینت‌های قدیمی‌تر رد می‌شوند.
- [ ] اگر تونل کامل تک‌پشته دارید: بررسی کنید که هیچ چیز به عبور خانوادهٔ دیگر از تونل وابسته نبوده باشد (ترافیک مسیر پیش‌فرض اکنون گرفته و دور ریخته می‌شود؛ ترافیک به مسیرهای فیزیکیِ دقیق‌تر مانند LAN متصل، مقصدهای link-local یا multicast، و پیشوندهای `excluded_routes` همچنان دور زده می‌شود). پیکربندی‌های فقط-split و dual-stack بدون تغییر می‌مانند. سرورهای DNS به خانوادهٔ حمل‌شده فیلتر می‌شوند (اگر همهٔ سرورهای پیکربندی‌شده متعلق به خانوادهٔ دیگر باشند، resolverهای عمومیِ همان خانواده استفاده می‌شوند؛ در دسکتاپ نبودِ سرور پیکربندی‌شده DNS سیستم را بدون تغییر می‌گذارد، در اپل فهرست فیلترشدهٔ خالی از resolverهای عمومی استفاده می‌کند).
- [ ] **همهٔ** مقادیر obfuscation موجود را دوباره بررسی کنید (نه فقط آن‌هایی که تغییر داده‌اید): `padding_probability` بین ۰٫۰ تا ۱٫۰، `padding_min ≥ 1`، `padding_min ≤ padding_max`، `padding_max ≤ 16000`، `jitter_min_ms ≤ jitter_max_ms ≤ 1000`؛ مقادیر نامعتبر اکنون باعث شکست راه‌اندازی می‌شوند.
- [ ] نام‌های کاربری را بررسی کنید: `turbo users --add` اکنون نام خالی یا نامی را که `:` یا نویسه‌های کنترلی دارد نمی‌پذیرد، و `:` در نام کاربری فایل کاربران را خراب می‌کند.
- [ ] اگر `excluded_routes` دارید، آن را با قواعد بالا بسنجید (ورودی‌های خانوادهٔ غایب و IPv6 روی میزبان بدون IPv6 نادیده گرفته می‌شوند، و `0.0.0.0/0` / `::/0` رد می‌شوند).
- [ ] Docker: ایمیج را به `ghcr.io/aliheidari3650-arch/turbo-vpn:latest` به‌روز کنید و mount‌های پیکربندی را از `/etc/mirage` به `/etc/turbo` ببرید؛ از دستور پیش‌فرض ایمیج یعنی `server --config /etc/turbo/server.toml` استفاده کنید و آرگومان قدیمیِ `mirage server --config …` را بعد از نام ایمیج نگذارید (چون `ENTRYPOINT` روی `/usr/local/bin/turbo` تنظیم شده است، آن آرگومان به‌عنوان آرگومان زیردستور خوانده می‌شود).

</div>
