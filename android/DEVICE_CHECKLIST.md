# Mirage Android — G-B device checklist (stage 7B gate)

No emulator/device exists on the build host (RAM rules, design §11 stage
7B), so gate G-B is evidenced by this checklist run on a physical device
(or the 7D CI emulator job). Work through it top to bottom; record device
model, Android version, and any failure verbatim. Never paste config
TOML, passwords or secrets into bug reports — logcat lines from Rust are
secret-free by construction and safe to share.

Build first (host):

```sh
# cargo-ndk .so into android/app/src/main/jniLibs (see README.md), then:
cd android && export JAVA_HOME=/opt/jdk-17 GRADLE_OPTS=-Xmx1g
./gradlew --max-workers 2 assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb logcat -c
```

## 1. Consent + first connect (TCP)

- [ ] Open Mirage, fill name/host/port/username/password/camouflage
      secret/server pin(s) for a TCP (`protocols = ["tcp"]`) profile.
- [ ] Tap **Connect** → Android VPN consent dialog appears
      (`VpnService.prepare()` was non-null) → **Allow**.
- [ ] Tunnel connects without a second consent prompt; status shows
      `Connected · proto=tcp · ↓… ↑…`.
- [ ] Foreground notification shows the profile name + "Connected" with a
      working **Disconnect** action.
- [ ] `adb logcat | grep -E "MirageVpnService|MirageRust"` shows
      `establishing tunnel: … builder ops` and per-socket
      `protect(fd=…) -> true` lines (debug builds).

## 2. Traffic through the tunnel

- [ ] Browser / `curl https://ifconfig.me` (or similar) shows the
      **server's** egress IP, not the device's physical IP.
- [ ] Ping/DNS work: open a site by hostname (DNS resolves via the tunnel
      DNS servers, Q5 fallback `1.1.1.1` when the profile sets none).
- [ ] Metrics counters (↓/↑ bytes) increase while traffic flows.

## 3. Disconnect cleanliness

- [ ] Tap **Disconnect** in the app: status returns to Disconnected, the
      foreground notification disappears (no zombie notification), the
      system VPN icon/key indicator clears.
- [ ] Reconnect immediately: no stale-handle/native errors in logcat
      (controller creates a fresh handle; Errored handles never restart).

## 4. Airplane-mode / network-change recovery (§9.3)

- [ ] With the tunnel up, enable airplane mode for ~10 s, then disable.
- [ ] Tunnel recovers on its own (full restart cycle: stop → destroy →
      close PFD → fresh create/start; logcat shows
      `default network changed; restarting tunnel` + a new
      `establishing tunnel:` line) and traffic flows again — without
      touching the app.
- [ ] Repeat on a Wi-Fi ↔ mobile-data handover if available.

## 5. protect() fail-closed negative test (critical, §7)

- [ ] Debug-only check: temporarily make the `SocketProtector` return
      `false` (or use a debug build flag) and connect: the connection
      must **fail closed** with an `ERR_ANDROID: … protect …` error and
      **no routing loop** (device stays usable, no spinning reconnect
      storm beyond the §9.3 backoff 1 s→30 s).
- [ ] Restore the real protector; confirm `protect(fd=…) -> true` lines
      in logcat again, one per outbound socket (TCP connect, and QUIC
      endpoint creation for a `udp` profile).
- [ ] Record: hook returning false ⇒ connect fails, tunnel never loops.

## 6. Missing-family blocked — no leak (owner Q6)

For a **v4-only server/profile** (tunnel carries no IPv6 address):

- [ ] Connect; logcat `establishing tunnel` shows v4 carried, v6 not.
- [ ] From the device, try an IPv6-only destination (e.g. a site/app
      forced to IPv6, `ping6` equivalent): it must **fail/time out** —
      IPv6 traffic is blackholed into the TUN and dropped by Rust,
      **never** answered by the physical network
      (check with a second device/host watching for direct IPv6 egress
      if available, or an IPv6 echo service showing no reply).
- [ ] v4 traffic through the tunnel still works (section 2).

For a **v6-only server/profile** (tunnel carries no IPv4 address):

- [ ] Connect; IPv4 destinations must fail/time out the same way
      (blackholed `0.0.0.0/0`, dropped in Rust), IPv6 traffic works.

For a **dual-stack / v6-primary+v4-secondary** profile:

- [ ] Both families work through the tunnel; no blackhole route is
      installed for either family.

## 7. DNS

- [ ] Profile with **no** `dns_servers`: hostname resolution works via
      the Q5 fallback (1.1.1.1 / 2606:4700:4700::1111 per carried family).
- [ ] Profile with explicit DNS servers: resolution uses them (verify
      via an IP-echo/DNS-leak test page showing the tunnel DNS, not the
      ISP resolver).
- [ ] No DNS leak: a DNS-leak test shows only tunnel DNS servers while
      connected.

## 8. Always-on / reboot (post-unlock, Q7)

- [ ] Enable Mirage as the always-on VPN in Android Settings.
- [ ] Reboot the device, unlock once: the tunnel comes up by itself
      (null-intent `START_STICKY` restart) with the last profile, no UI
      interaction. (Pre-unlock operation is explicitly out of scope, Q7.)
- [ ] Lockdown mode (Settings → Network → Lockdown VPN): same result.

## 9. Storage sanity

- [ ] Force-stop + relaunch the app: the profile fields are still there
      (Keystore-encrypted store, §8.6) and Connect works without retyping.
- [ ] `adb shell run-as com.mciart.mirage ls files` (debug build) shows
      only `profiles.enc` ciphertext — no plaintext TOML/passwords.
- [ ] Backup does not contain the profile:
      `adb backup com.mciart.mirage` is refused/empty
      (`allowBackup=false` + data-extraction rules).

## 10. Gate-fix regressions (7B fix round)

- [ ] **Item 2 (late establish):** connect on a device/main thread made
      slow (or simply: connect, then immediately disconnect/cancel
      during the handshake). No zombie VPN may appear afterwards: the
      Android VPN key indicator must clear and stay clear, and logcat
      must show `establish skipped` / `closing PFD without storing` if
      a late establish raced the teardown — never a tunnel up with no
      reader. Disconnect must leave no notification behind.
- [ ] **Item 4 (no restart loop):** connect and stay connected for
      several minutes. Logcat must show **no**
      `underlying network changed; restarting tunnel` lines caused by
      our own VPN becoming the default network; status stays Connected.
      Then toggle airplane mode on/off: while in airplane mode the
      tunnel must stay blocking (no physical egress, VPN indicator
      stays); on recovery exactly one restart, then stable Connected —
      this proves underlying changes are seen *while the VPN is the
      default network* (non-default INTERNET callback).
- [ ] **Item 6 (backoff recovery without DNS through the dead tunnel):**
      with a **hostname** profile (not an IP), make the server
      unreachable (stop the server / block its port), wait for
      `Reconnecting` backoff, then restore reachability. The tunnel
      must recover by itself. While in backoff, traffic must be
      **blocked, not routed outside the VPN** (external-IP check shows
      no physical egress; the old TUN blackholes it).
      **Two consecutive failed retries:** keep the server unreachable
      through at least two backoff retries (attempts 2 s / 5 s) and
      verify in *every* window that traffic stays blocked (no physical
      egress at any point — the VPN indicator must remain the whole
      time); then restore the server and confirm recovery.
- [ ] **Item 7 (connect while Reconnecting):** while in `Reconnecting`,
      tap Connect again. Logcat/call order must be a clean
      stop → destroy → create → start of a single fresh handle; no
      stale-state flicker (no spurious Disconnected after the new
      Connecting).

## Sign-off

| Item | Result | Device / Android version | Tester / date |
|---|---|---|---|
| 1 Consent + TCP connect | | | |
| 2 Traffic through tunnel | | | |
| 3 Disconnect cleanliness | | | |
| 4 Airplane-mode recovery | | | |
| 5 protect() fail-closed | | | |
| 6 Missing family blocked (v4-only + v6-only) | | | |
| 7 DNS (fallback + explicit, no leak) | | | |
| 8 Always-on after reboot (post-unlock) | | | |
| 9 Encrypted storage / no backup | | | |
| 10a Late-establish PFD ownership | | | |
| 10b No VPN-self restart loop | | | |
| 10c Backoff recovery via underlying DNS | | | |
| 10d Connect while Reconnecting | | | |
