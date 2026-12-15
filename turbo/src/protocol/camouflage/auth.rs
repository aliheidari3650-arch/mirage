//! Camouflage authentication via the TLS ClientHello `legacy_session_id`.
//!
//! Turbo clients prove knowledge of the shared `camouflage.secret` by placing
//! a 32-byte HMAC-authenticated token in the ClientHello `legacy_session_id`
//! field. A TLS 1.3 client already fills that field with 32 random bytes for
//! middlebox-compatibility reasons, so the token is indistinguishable from
//! ordinary browser traffic and is not passively fingerprintable (unlike the
//! deprecated ShortID ALPN token it replaces).
//!
//! ## Token layout (32 bytes)
//!
//! ```text
//! sid[0..16]   fresh random nonce
//! sid[16..20]  u32 little-endian unix time (seconds), XOR-masked
//!              with a keyed pad: first 4 bytes of
//!              HMAC-SHA256(K, b"mirage-camouflage-v1" || 0x02 || sid[0..16])
//! sid[20..32]  first 12 bytes of HMAC-SHA256(key = K, msg)
//!              msg = b"mirage-camouflage-v1" || 0x01 || sid[0..16]
//!                    || sid[16..20] || SNI
//! ```
//!
//! The tag is computed over the session ID bytes exactly as sent (the masked
//! timestamp, not the plain one). The timestamp is masked so that every byte
//! range of the token looks uniformly random to a passive observer — a real
//! TLS 1.3 `legacy_session_id` is 32 random bytes, and a plain timestamp
//! would be a detectable statistical signal.
//!
//! ## Key derivation
//!
//! `K = HKDF-SHA256(salt = b"mirage-camouflage-v1", ikm = secret bytes,
//! info = b"mirage-secret-v1", 32 bytes)`
//!
//! The derived key is held in [`zeroize::Zeroizing`] memory.
//!
//! ## Verification order
//!
//! `verify` first checks the length, then always computes and compares the
//! full 12-byte tag in constant time, and only afterwards unmasks the
//! timestamp to check the acceptance window; control flow reveals nothing
//! about how close a forged token was to valid.
//!
//! ## Replay protection
//!
//! The server tracks the nonce of every *verified* token in a bounded
//! [`ReplayCache`] (insertion happens only after MAC and timestamp
//! verification, so unauthenticated probes can never evict entries). Each
//! entry is kept until the token timestamp plus the acceptance window plus a
//! small slack, so it cannot expire while the token is still acceptable.

use std::collections::{BTreeSet, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Size of the fresh random nonce embedded in the session ID (`sid[0..16]`).
pub const NONCE_LEN: usize = 16;
/// Number of HMAC-SHA256 tag bytes carried in the session ID (`sid[20..32]`).
pub const TAG_LEN: usize = 12;
/// Acceptance window (in seconds) around the token timestamp, ±.
pub const TIMESTAMP_WINDOW_S: u32 = 120;
/// Replay cache capacity (maximum tracked nonces).
pub const REPLAY_CACHE_MAX_ENTRIES: usize = 65_536;
/// Extra seconds a replay entry is kept past the token's last valid instant
/// (`token_timestamp + TIMESTAMP_WINDOW_S`) before it may be purged.
pub const REPLAY_EXPIRY_SLACK_S: u64 = 5;

/// Total session ID size (one TLS `legacy_session_id`).
const SESSION_ID_LEN: usize = 32;
/// HKDF salt / HMAC context string (wire-format domain-separation constant, kept unchanged).
const MAC_CONTEXT: &[u8] = b"mirage-camouflage-v1";
/// HKDF info string for camouflage key derivation (wire-format constant, kept unchanged).
const HKDF_INFO: &[u8] = b"mirage-secret-v1";

/// Returns the current unix time in seconds.
///
/// Returns 0 if the system clock is set before the unix epoch; the timestamp
/// window then simply rejects tokens until the clock recovers.
pub fn unix_now_secs() -> u32 {
    u32::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    )
    .unwrap_or(0)
}

/// Why a camouflage session ID was rejected. Carries no secret material and is
/// safe to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    /// Session ID length was not exactly 32 bytes.
    InvalidLength,
    /// HMAC tag mismatch.
    BadTag,
    /// Timestamp outside the acceptance window.
    StaleTimestamp,
}

/// Outcome of verifying a camouflage session ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyResult {
    /// MAC and timestamp both verified.
    Accepted,
    /// Rejected; see the attached (log-safe) [`Rejection`].
    Rejected(Rejection),
}

/// Camouflage authentication key derived from the shared `camouflage.secret`.
///
/// The raw secret is never needed past derivation; the derived key is held in
/// [`Zeroizing`] memory.
#[derive(Clone)]
pub struct CamouflageKey {
    key: Zeroizing<[u8; 32]>,
}

impl CamouflageKey {
    /// Derives the authentication key from the shared secret.
    ///
    /// `K = HKDF-SHA256(salt = b"mirage-camouflage-v1",
    /// ikm = secret bytes, info = b"mirage-secret-v1", 32 bytes)`
    pub fn derive(secret: &str) -> Self {
        // `extract` also returns the PRK; wipe that copy. The returned
        // `Hkdf` holds its own PRK copy inside its HMAC core and hkdf 0.12
        // exposes no accessor or `ZeroizeOnDrop` for it, so that internal
        // copy cannot be wiped via this API.
        let (mut prk, hk) = Hkdf::<Sha256>::extract(Some(MAC_CONTEXT), secret.as_bytes());
        prk.as_mut_slice().zeroize();
        let mut key = Zeroizing::new([0u8; 32]);
        // HKDF-SHA256 expansion to 32 bytes is always valid (far below the
        // 255-byte limit); the secret is operator-provided configuration, not
        // network input.
        hk.expand(HKDF_INFO, &mut key[..])
            .expect("HKDF-SHA256 expand of 32 bytes is always valid");
        Self { key }
    }

    /// Computes the 12-byte authentication tag over the session ID bytes
    /// exactly as sent (the *masked* timestamp, not the plain one).
    fn tag(&self, nonce: &[u8], masked_ts: &[u8], sni: &str) -> [u8; TAG_LEN] {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key[..])
            .expect("HMAC-SHA256 accepts 32-byte keys");
        mac.update(MAC_CONTEXT);
        mac.update(&[0x01]);
        mac.update(nonce);
        mac.update(masked_ts);
        mac.update(sni.as_bytes());
        let digest = mac.finalize().into_bytes();
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&digest[..TAG_LEN]);
        tag
    }

    /// First 4 bytes of `HMAC-SHA256(K, b"mirage-camouflage-v1" || 0x02 || nonce)`:
    /// the keyed pad that hides the timestamp from passive observers.
    fn ts_mask(&self, nonce: &[u8]) -> [u8; 4] {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key[..])
            .expect("HMAC-SHA256 accepts 32-byte keys");
        mac.update(MAC_CONTEXT);
        mac.update(&[0x02]);
        mac.update(nonce);
        let digest = mac.finalize().into_bytes();
        let mut mask = [0u8; 4];
        mask.copy_from_slice(&digest[..4]);
        mask
    }

    /// Builds a fresh 32-byte camouflage session ID for `sni` valid at `now`.
    pub fn make_session_id(&self, sni: &str, now: u32) -> [u8; 32] {
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        // Mask the timestamp so no byte range of the token decodes to
        // wall-clock time for a passive observer.
        let mask = self.ts_mask(&nonce);
        let mut masked_ts = now.to_le_bytes();
        for (b, m) in masked_ts.iter_mut().zip(mask) {
            *b ^= m;
        }

        // The tag covers the masked bytes exactly as they are sent.
        let tag = self.tag(&nonce, &masked_ts, sni);

        let mut sid = [0u8; SESSION_ID_LEN];
        sid[..NONCE_LEN].copy_from_slice(&nonce);
        sid[NONCE_LEN..NONCE_LEN + 4].copy_from_slice(&masked_ts);
        sid[NONCE_LEN + 4..].copy_from_slice(&tag);
        sid
    }

    /// Verifies a 32-byte camouflage session ID against `sni` at time `now`.
    ///
    /// The full MAC comparison is always computed before any decision is made
    /// (constant-time via [`ConstantTimeEq`], over the bytes exactly as
    /// sent); the timestamp is only unmasked and window-checked afterwards,
    /// so control flow reveals nothing about how close a forged token was to
    /// valid. Tokens whose length is not exactly 32 bytes are rejected
    /// outright.
    pub fn verify(&self, sid: &[u8], sni: &str, now: u32) -> VerifyResult {
        self.verify_inner(sid, sni, now).0
    }

    /// Like [`Self::verify`], but also returns the verified token timestamp.
    ///
    /// The timestamp is `Some` only when the result is
    /// [`VerifyResult::Accepted`]; callers that feed a [`ReplayCache`] should
    /// pass it to
    /// [`ReplayCache::check_and_insert_with_token_timestamp`] so the entry
    /// expires at `timestamp + TIMESTAMP_WINDOW_S + REPLAY_EXPIRY_SLACK_S`
    /// rather than after a conservative insertion-time TTL.
    pub fn verify_with_timestamp(
        &self,
        sid: &[u8],
        sni: &str,
        now: u32,
    ) -> (VerifyResult, Option<u32>) {
        self.verify_inner(sid, sni, now)
    }

    fn verify_inner(&self, sid: &[u8], sni: &str, now: u32) -> (VerifyResult, Option<u32>) {
        if sid.len() != SESSION_ID_LEN {
            return (VerifyResult::Rejected(Rejection::InvalidLength), None);
        }
        let nonce = &sid[..NONCE_LEN];
        let masked_ts = &sid[NONCE_LEN..NONCE_LEN + 4];
        let presented_tag = &sid[NONCE_LEN + 4..];

        // Always compute and compare the full tag first — no early return.
        let expected_tag = self.tag(nonce, masked_ts, sni);
        let tag_ok: bool = expected_tag.ct_eq(presented_tag).into();

        if !tag_ok {
            return (VerifyResult::Rejected(Rejection::BadTag), None);
        }

        // MAC is valid: unmask the timestamp and check the window.
        let mask = self.ts_mask(nonce);
        let mut ts_bytes = [0u8; 4];
        for (i, b) in masked_ts.iter().enumerate() {
            ts_bytes[i] = b ^ mask[i];
        }
        let ts = u32::from_le_bytes(ts_bytes);
        // now-120 <= ts <= now+120 (saturating for small `now`)
        let lower = now.saturating_sub(TIMESTAMP_WINDOW_S);
        let upper = now.saturating_add(TIMESTAMP_WINDOW_S);
        if ts < lower || ts > upper {
            return (VerifyResult::Rejected(Rejection::StaleTimestamp), None);
        }

        (VerifyResult::Accepted, Some(ts))
    }
}

/// Bounded replay protection for camouflage session nonces.
///
/// Tracks the 16-byte nonce of every *verified* session ID until its expiry;
/// a nonce seen twice before expiry is a replay. Each entry expires at
/// `token_timestamp + TIMESTAMP_WINDOW_S + REPLAY_EXPIRY_SLACK_S`: a token is
/// acceptable while `now` is in `[ts - WINDOW, ts + WINDOW]`, and it may
/// first be used as early as `ts - WINDOW`, so an insertion-time TTL shorter
/// than the full 240 s span would forget the nonce while the token is still
/// valid. When the cache reaches [`REPLAY_CACHE_MAX_ENTRIES`] the
/// earliest-expiring entry is evicted first (oldest-inserted among equal
/// expiries), and expired entries are purged by expiry, so memory stays
/// O(capacity).
pub struct ReplayCache {
    state: Mutex<CacheState>,
}

#[derive(Default)]
struct CacheState {
    /// Every tracked nonce, for O(1) replay checks.
    nonces: HashSet<[u8; NONCE_LEN]>,
    /// `(expiry, insertion_seq, nonce)` ordered by expiry. Entries are not
    /// inserted in expiry order (a token first used early has a late expiry
    /// relative to later-inserted older tokens), so purging walks this set
    /// from the earliest expiry; `insertion_seq` only breaks expiry ties.
    by_expiry: BTreeSet<(u64, u64, [u8; NONCE_LEN])>,
    /// Monotonic insertion counter. Wrapping cannot matter in practice:
    /// reaching 2^64 insertions is unreachable, and the sequence only orders
    /// eviction among entries with equal expiry.
    next_seq: u64,
}

impl CacheState {
    /// Purges entries whose expiry instant has been reached (`expiry <= now`).
    fn purge_expired(&mut self, now: u64) {
        while let Some(entry) = self.by_expiry.iter().next().copied() {
            if entry.0 > now {
                break;
            }
            self.by_expiry.remove(&entry);
            self.nonces.remove(&entry.2);
        }
    }
}

impl ReplayCache {
    /// Creates an empty replay cache.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(CacheState::default()),
        }
    }

    /// Records a verified nonce with expiry
    /// `token_timestamp + TIMESTAMP_WINDOW_S + REPLAY_EXPIRY_SLACK_S`.
    ///
    /// Returns `true` when the nonce is fresh, `false` when it was already
    /// seen before expiry (replay). Because expiry derives from the token
    /// timestamp rather than first use, a token first used at
    /// `token_timestamp - TIMESTAMP_WINDOW_S` is still rejected as a replay
    /// at `token_timestamp + TIMESTAMP_WINDOW_S`, its last valid instant.
    ///
    /// **Must only be called after MAC and timestamp verification succeeded**
    /// (with `token_timestamp` taken from that verification, e.g.
    /// [`CamouflageKey::verify_with_timestamp`]), so unauthenticated probes
    /// can never evict entries.
    pub fn check_and_insert_with_token_timestamp(
        &self,
        nonce: &[u8; NONCE_LEN],
        now: u64,
        token_timestamp: u64,
    ) -> bool {
        let expiry = token_timestamp
            .saturating_add(TIMESTAMP_WINDOW_S as u64)
            .saturating_add(REPLAY_EXPIRY_SLACK_S);
        self.check_and_insert_expiry(nonce, now, expiry)
    }

    fn check_and_insert_expiry(&self, nonce: &[u8; NONCE_LEN], now: u64, expiry: u64) -> bool {
        let mut state = self.lock_state();

        state.purge_expired(now);

        if state.nonces.contains(nonce) {
            return false; // replay
        }

        if state.nonces.len() >= REPLAY_CACHE_MAX_ENTRIES {
            // Full: evict the earliest-expiring entry to stay bounded.
            if let Some(entry) = state.by_expiry.iter().next().copied() {
                state.by_expiry.remove(&entry);
                state.nonces.remove(&entry.2);
            }
        }

        let seq = state.next_seq;
        state.next_seq = state.next_seq.wrapping_add(1);
        state.by_expiry.insert((expiry, seq, *nonce));
        state.nonces.insert(*nonce);
        true
    }

    /// Number of nonces currently tracked.
    pub fn len(&self) -> usize {
        self.lock_state().nonces.len()
    }

    /// Returns `true` when no nonces are tracked.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Locks the cache state, recovering from poisoning (which cannot occur:
    /// the lock is never held across a panic).
    fn lock_state(&self) -> MutexGuard<'_, CacheState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

// ─── Synthetic SSL session DER ──────────────────────────────────────────────
//
// BoringSSL has no public API to set the ClientHello session ID directly, but
// the client handshake copies the session ID of any `SSL_SESSION` attached via
// `SSL_set_session` into the ClientHello `legacy_session_id`. We therefore
// build a minimal TLS 1.2 `SSL_SESSION` in ASN.1 DER (layout verified against
// boring-sys 4.21.1 `ssl/ssl_asn1.cc`) whose session ID is our token, parse it
// with `SslSession::from_der`, and attach it to the `Ssl` before connecting.
//
// ```text
// 30 <len>                       SEQUENCE
//   02 01 01                     version = 1
//   02 02 03 03                  sslVersion = TLS 1.2
//   04 02 C0 2B                  cipher = ECDHE_ECDSA_AES128_GCM_SHA256
//   04 20 <32B session_id>       the camouflage token
//   04 30 <48B master secret>    random bytes from OsRng (never used)
//   A1 <len> 02 <len> <time>     [1] time = now, minimal positive DER INTEGER
//   A2 <len> 02 <len> <timeout>  [2] timeout = 300
//   B6 03 01 01 00               [22] isServer = FALSE (MANDATORY: the ASN.1
//                                default is TRUE and a server session would be
//                                dropped by the client handshake code)
// ```

/// Cipher recorded in the synthetic session: `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (0xC02B).
const SESSION_CIPHER_TLS12: [u8; 2] = [0xC0, 0x2B];
/// Synthetic session timeout (seconds). BoringSSL drops sessions whose
/// `time + timeout` is in the past; 300 s comfortably covers connect setup.
const SESSION_TIMEOUT_S: u64 = 300;

/// Builds the DER encoding of a synthetic TLS 1.2 `SSL_SESSION` carrying
/// `session_id`, loadable with [`boring::ssl::SslSession::from_der`].
///
/// The encoded session is never used for key material; only its session ID
/// matters (it is copied verbatim into the ClientHello `legacy_session_id`).
pub fn build_synthetic_session_der(session_id: &[u8; 32], now: u64) -> Vec<u8> {
    // 48 random bytes: BoringSSL requires a master secret to parse the
    // session, but this session never takes part in any key derivation.
    let mut master_secret = [0u8; 48];
    OsRng.fill_bytes(&mut master_secret);

    let mut body = Vec::with_capacity(128);

    // version = 1
    der_tlv(0x02, &[0x01], &mut body);
    // sslVersion = TLS 1.2 (0x0303) — must be a version BoringSSL accepts
    der_tlv(0x02, &[0x03, 0x03], &mut body);
    // cipher — must be a cipher BoringSSL knows
    der_tlv(0x04, &SESSION_CIPHER_TLS12, &mut body);
    // session_id — the camouflage authentication token
    der_tlv(0x04, session_id, &mut body);
    // master secret (random, never used)
    der_tlv(0x04, &master_secret, &mut body);

    // [1] time
    let mut time_ctx = Vec::with_capacity(12);
    der_tlv(0x02, &der_integer(now), &mut time_ctx);
    der_tlv(0xA1, &time_ctx, &mut body);

    // [2] timeout
    let mut timeout_ctx = Vec::with_capacity(6);
    der_tlv(0x02, &der_integer(SESSION_TIMEOUT_S), &mut timeout_ctx);
    der_tlv(0xA2, &timeout_ctx, &mut body);

    // [22] isServer = FALSE
    der_tlv(0xB6, &[0x01, 0x01, 0x00], &mut body);

    let mut der = Vec::with_capacity(body.len() + 4);
    der_tlv(0x30, &body, &mut der);
    der
}

/// Writes `tag || length || content` into `out` in DER.
fn der_tlv(tag: u8, content: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    der_len(content.len(), out);
    out.extend_from_slice(content);
}

/// Writes a DER length: short form below 0x80, long form otherwise.
fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        // Only reached for lengths >= 0x80, which always have a nonzero byte.
        let be = len.to_be_bytes();
        let first = be
            .iter()
            .position(|&b| b != 0)
            .expect("lengths >= 0x80 have a nonzero byte");
        out.push(0x80 | (be.len() - first) as u8);
        out.extend_from_slice(&be[first..]);
    }
}

/// Minimal DER encoding of a non-negative INTEGER
/// (prepends `0x00` when the MSB of the first byte would be set).
fn der_integer(value: u64) -> Vec<u8> {
    if value == 0 {
        return vec![0x00];
    }
    let be = value.to_be_bytes();
    let first = be
        .iter()
        .position(|&b| b != 0)
        .expect("nonzero value has a nonzero byte");
    let mut content = be[first..].to_vec();
    if content[0] & 0x80 != 0 {
        content.insert(0, 0x00);
    }
    content
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "test-secret-0123456789abcdef0123456789abcdef";
    const OTHER_SECRET: &str = "other-secret-fedcba9876543210fedcba9876";
    const SNI: &str = "www.microsoft.com";
    const NOW: u32 = 1_700_000_000;

    #[test]
    fn make_verify_roundtrip_accepts() {
        let key = CamouflageKey::derive(SECRET);
        let sid = key.make_session_id(SNI, NOW);
        assert_eq!(sid.len(), 32);
        assert_eq!(key.verify(&sid, SNI, NOW), VerifyResult::Accepted);
        // The same token stays valid inside the whole window.
        assert_eq!(
            key.verify(&sid, SNI, NOW - TIMESTAMP_WINDOW_S),
            VerifyResult::Accepted
        );
        assert_eq!(
            key.verify(&sid, SNI, NOW + TIMESTAMP_WINDOW_S),
            VerifyResult::Accepted
        );
    }

    #[test]
    fn derived_keys_differ_per_secret() {
        let a = CamouflageKey::derive(SECRET);
        let b = CamouflageKey::derive(OTHER_SECRET);
        let sid = a.make_session_id(SNI, NOW);
        assert_eq!(
            b.verify(&sid, SNI, NOW),
            VerifyResult::Rejected(Rejection::BadTag)
        );
    }

    #[test]
    fn wrong_secret_rejected() {
        let honest = CamouflageKey::derive(SECRET);
        let sid = honest.make_session_id(SNI, NOW);

        let attacker = CamouflageKey::derive(OTHER_SECRET);
        assert_eq!(
            attacker.verify(&sid, SNI, NOW),
            VerifyResult::Rejected(Rejection::BadTag)
        );
    }

    #[test]
    fn tampered_nonce_rejected() {
        let key = CamouflageKey::derive(SECRET);
        let mut sid = key.make_session_id(SNI, NOW);
        sid[0] ^= 0x01; // flip one nonce bit
        assert_eq!(
            key.verify(&sid, SNI, NOW),
            VerifyResult::Rejected(Rejection::BadTag)
        );
    }

    #[test]
    fn tampered_timestamp_rejected() {
        let key = CamouflageKey::derive(SECRET);
        let mut sid = key.make_session_id(SNI, NOW);
        sid[16] ^= 0x01; // flip one masked-timestamp bit -> tag no longer matches
        assert_eq!(
            key.verify(&sid, SNI, NOW),
            VerifyResult::Rejected(Rejection::BadTag)
        );
    }

    #[test]
    fn timestamp_bytes_are_masked_not_plaintext() {
        // A passive observer must not be able to flag Turbo by decoding
        // sid[16..20] as roughly-current unix time: those bytes are the
        // timestamp XOR a per-nonce keyed pad.
        let key = CamouflageKey::derive(SECRET);
        let plain = NOW.to_le_bytes();
        let mut distinct = std::collections::HashSet::new();

        for _ in 0..1000 {
            let sid = key.make_session_id(SNI, NOW);
            let masked: [u8; 4] = sid[NONCE_LEN..NONCE_LEN + 4].try_into().unwrap();
            assert_ne!(
                masked, plain,
                "masked timestamp must never equal plain time"
            );
            distinct.insert(masked);
        }

        // Same 'now', yet the wire bytes take many distinct pseudorandom values.
        assert!(
            distinct.len() > 900,
            "1000 same-second tokens produced only {} distinct masked values",
            distinct.len()
        );
    }

    #[test]
    fn masked_timestamp_roundtrips_through_wire_bytes() {
        // Direct check of the masking construction: the tag covers the bytes
        // as sent, and unmasking recovers the plain timestamp.
        let key = CamouflageKey::derive(SECRET);
        let sid = key.make_session_id(SNI, NOW);

        let nonce: [u8; NONCE_LEN] = sid[..NONCE_LEN].try_into().unwrap();
        let mask = {
            // Recompute the pad via a second key instance (same secret).
            let verifier = CamouflageKey::derive(SECRET);
            verifier.ts_mask(&nonce)
        };
        let masked: [u8; 4] = sid[NONCE_LEN..NONCE_LEN + 4].try_into().unwrap();
        let mut ts_bytes = [0u8; 4];
        for (i, b) in masked.iter().enumerate() {
            ts_bytes[i] = b ^ mask[i];
        }
        assert_eq!(u32::from_le_bytes(ts_bytes), NOW);
    }

    #[test]
    fn tampered_tag_rejected() {
        let key = CamouflageKey::derive(SECRET);
        let mut sid = key.make_session_id(SNI, NOW);
        sid[31] ^= 0x01; // flip one tag bit
        assert_eq!(
            key.verify(&sid, SNI, NOW),
            VerifyResult::Rejected(Rejection::BadTag)
        );
    }

    #[test]
    fn wrong_sni_rejected() {
        let key = CamouflageKey::derive(SECRET);
        let sid = key.make_session_id(SNI, NOW);
        assert_eq!(
            key.verify(&sid, "evil.example.com", NOW),
            VerifyResult::Rejected(Rejection::BadTag)
        );
    }

    #[test]
    fn timestamp_window_boundaries() {
        let key = CamouflageKey::derive(SECRET);

        let old_edge = key.make_session_id(SNI, NOW - TIMESTAMP_WINDOW_S);
        assert_eq!(key.verify(&old_edge, SNI, NOW), VerifyResult::Accepted);

        let too_old = key.make_session_id(SNI, NOW - TIMESTAMP_WINDOW_S - 1);
        assert_eq!(
            key.verify(&too_old, SNI, NOW),
            VerifyResult::Rejected(Rejection::StaleTimestamp)
        );

        let new_edge = key.make_session_id(SNI, NOW + TIMESTAMP_WINDOW_S);
        assert_eq!(key.verify(&new_edge, SNI, NOW), VerifyResult::Accepted);

        let too_new = key.make_session_id(SNI, NOW + TIMESTAMP_WINDOW_S + 1);
        assert_eq!(
            key.verify(&too_new, SNI, NOW),
            VerifyResult::Rejected(Rejection::StaleTimestamp)
        );
    }

    #[test]
    fn bad_length_rejected() {
        let key = CamouflageKey::derive(SECRET);
        let sid = key.make_session_id(SNI, NOW);

        let empty: [u8; 0] = [];
        assert_eq!(
            key.verify(&empty, SNI, NOW),
            VerifyResult::Rejected(Rejection::InvalidLength)
        );
        assert_eq!(
            key.verify(&sid[..31], SNI, NOW),
            VerifyResult::Rejected(Rejection::InvalidLength)
        );
        assert_eq!(
            key.verify(&sid[..20], SNI, NOW),
            VerifyResult::Rejected(Rejection::InvalidLength)
        );
        let mut long = sid.to_vec();
        long.push(0);
        assert_eq!(
            key.verify(&long, SNI, NOW),
            VerifyResult::Rejected(Rejection::InvalidLength)
        );
    }

    #[test]
    fn timestamp_window_saturates_near_zero() {
        let key = CamouflageKey::derive(SECRET);
        // now = 10: lower bound saturates at 0 instead of wrapping.
        let edge = key.make_session_id(SNI, 130);
        assert_eq!(key.verify(&edge, SNI, 10), VerifyResult::Accepted);
    }

    #[test]
    fn replay_cache_same_nonce_twice_rejected() {
        let cache = ReplayCache::new();
        let key = CamouflageKey::derive(SECRET);

        let first = key.make_session_id(SNI, NOW);
        let nonce: [u8; NONCE_LEN] = first[..NONCE_LEN].try_into().unwrap();
        assert!(cache.check_and_insert_with_token_timestamp(&nonce, NOW as u64, NOW as u64));

        // The very same token again before its expiry is a replay.
        assert!(!cache.check_and_insert_with_token_timestamp(
            &nonce,
            (NOW + 10) as u64,
            NOW as u64
        ));
    }

    #[test]
    fn replay_cache_different_tokens_same_second_accepted() {
        let cache = ReplayCache::new();
        let key = CamouflageKey::derive(SECRET);

        let a = key.make_session_id(SNI, NOW);
        let b = key.make_session_id(SNI, NOW);
        let nonce_a: [u8; NONCE_LEN] = a[..NONCE_LEN].try_into().unwrap();
        let nonce_b: [u8; NONCE_LEN] = b[..NONCE_LEN].try_into().unwrap();
        assert!(cache.check_and_insert_with_token_timestamp(&nonce_a, NOW as u64, NOW as u64));
        assert!(cache.check_and_insert_with_token_timestamp(&nonce_b, NOW as u64, NOW as u64));
    }

    #[test]
    fn verify_with_timestamp_returns_ts_only_when_accepted() {
        let key = CamouflageKey::derive(SECRET);
        let sid = key.make_session_id(SNI, NOW);
        assert_eq!(
            key.verify_with_timestamp(&sid, SNI, NOW),
            (VerifyResult::Accepted, Some(NOW))
        );

        let mut tampered = sid;
        tampered[31] ^= 0x01;
        assert_eq!(
            key.verify_with_timestamp(&tampered, SNI, NOW),
            (VerifyResult::Rejected(Rejection::BadTag), None)
        );

        assert_eq!(
            key.verify_with_timestamp(&sid, SNI, NOW + TIMESTAMP_WINDOW_S + 1),
            (VerifyResult::Rejected(Rejection::StaleTimestamp), None)
        );
    }

    #[test]
    fn replay_cache_first_use_at_window_start_rejected_until_window_end() {
        let cache = ReplayCache::new();
        let key = CamouflageKey::derive(SECRET);
        // Token timestamp T; it is acceptable while now is in [T-120, T+120].
        let t = NOW as u64;
        let sid = key.make_session_id(SNI, NOW);
        let nonce: [u8; NONCE_LEN] = sid[..NONCE_LEN].try_into().unwrap();

        // First legitimate use at the earliest accepted instant, T-120.
        assert_eq!(
            key.verify(&sid, SNI, NOW - TIMESTAMP_WINDOW_S),
            VerifyResult::Accepted
        );
        assert!(cache.check_and_insert_with_token_timestamp(
            &nonce,
            t - TIMESTAMP_WINDOW_S as u64,
            t
        ));

        // Replays are rejected midway through and at the last valid instant
        // (the old 180 s insertion TTL wrongly allowed T+60..=T+120).
        for now in [t + 60, t + 100, t + TIMESTAMP_WINDOW_S as u64] {
            assert_eq!(
                key.verify(&sid, SNI, now as u32),
                VerifyResult::Accepted,
                "token must still verify at now={now}"
            );
            assert!(
                !cache.check_and_insert_with_token_timestamp(&nonce, now, t),
                "replay at now={now} must be rejected"
            );
        }

        // Past T+120+slack the token is stale anyway, so verification rejects
        // it before the replay cache is ever consulted.
        assert_eq!(
            key.verify(&sid, SNI, (t + 126) as u32),
            VerifyResult::Rejected(Rejection::StaleTimestamp)
        );
    }

    #[test]
    fn replay_cache_purges_by_expiry_not_insertion_order() {
        let cache = ReplayCache::new();
        let t = 10_000_u64;
        let late = [0x11u8; NONCE_LEN];
        let early = [0x22u8; NONCE_LEN];
        let fresh = [0x33u8; NONCE_LEN];

        // Late-expiring entry inserted first, early-expiring entry second:
        // expiries are T+125 and T+25 respectively.
        assert!(cache.check_and_insert_with_token_timestamp(&late, t, t));
        assert!(cache.check_and_insert_with_token_timestamp(&early, t, t - 100));

        // A later insert must purge the early entry even though the live
        // late entry was inserted before it.
        assert!(cache.check_and_insert_with_token_timestamp(&fresh, t + 30, t + 30));
        assert_eq!(cache.len(), 2);
        assert!(!cache.check_and_insert_with_token_timestamp(&late, t + 30, t));
        // Cache-level only: in production `verify` rejects this stale token
        // (t-100 at t+30) before the cache is consulted.
        assert!(cache.check_and_insert_with_token_timestamp(&early, t + 30, t - 100));
    }

    #[test]
    fn replay_cache_expiry_allows_reuse() {
        // Token-timestamp path: the entry expires at
        // token_timestamp + TIMESTAMP_WINDOW_S + REPLAY_EXPIRY_SLACK_S,
        // regardless of when it was first inserted.
        let cache = ReplayCache::new();
        let key = CamouflageKey::derive(SECRET);

        let sid = key.make_session_id(SNI, NOW);
        let nonce: [u8; NONCE_LEN] = sid[..NONCE_LEN].try_into().unwrap();
        let token_ts = 1_000_u64;
        let expiry = token_ts + TIMESTAMP_WINDOW_S as u64 + REPLAY_EXPIRY_SLACK_S;
        assert!(cache.check_and_insert_with_token_timestamp(&nonce, token_ts, token_ts));

        // One second before expiry: still a replay.
        assert!(!cache.check_and_insert_with_token_timestamp(&nonce, expiry - 1, token_ts));
        // Exactly at expiry the entry is purged and the nonce can be reused
        // (cache-level only; `verify` rejects the stale token by then).
        assert!(cache.check_and_insert_with_token_timestamp(&nonce, expiry, token_ts));
    }

    #[test]
    fn replay_cache_capacity_bounded_and_evicts_oldest_first() {
        let cache = ReplayCache::new();
        let now = 5_000_u64;

        let mut nonce = 0u128;
        let mut first_nonce = [0u8; NONCE_LEN];
        for i in 0..REPLAY_CACHE_MAX_ENTRIES + 8 {
            nonce = nonce.wrapping_add(0x9E37_79B9_7F4A_7C15); // fast increment
            let bytes: [u8; NONCE_LEN] = nonce.to_le_bytes();
            if i == 0 {
                first_nonce = bytes;
            }
            assert!(cache.check_and_insert_with_token_timestamp(&bytes, now, now));
        }

        // Size stays bounded at the maximum.
        assert_eq!(cache.len(), REPLAY_CACHE_MAX_ENTRIES);

        // All entries share one expiry here, so the oldest-inserted entries
        // (the insertion-sequence tie-break) were evicted and are fresh again...
        assert!(cache.check_and_insert_with_token_timestamp(&first_nonce, now, now));
        // ...while the most recent entries are still tracked.
        let last: [u8; NONCE_LEN] = nonce.to_le_bytes();
        assert!(!cache.check_and_insert_with_token_timestamp(&last, now, now));
    }

    #[test]
    fn synthetic_session_der_parses_with_boring() {
        use boring::ssl::SslSession;

        let sid = [7u8; 32];
        let now: u64 = 0x0102_0304;
        let der = build_synthetic_session_der(&sid, now);

        // Structural sanity: SEQUENCE header, then version/sslVersion/cipher.
        assert_eq!(der[0], 0x30);
        assert_eq!(der[1], 0x72); // body length 114, short form
        assert_eq!(&der[2..5], &[0x02, 0x01, 0x01]);
        assert_eq!(&der[5..9], &[0x02, 0x02, 0x03, 0x03]);
        assert_eq!(&der[9..13], &[0x04, 0x02, 0xC0, 0x2B]);
        // Session ID: 04 20 <our 32 bytes> at a fixed offset.
        assert_eq!(&der[13..15], &[0x04, 0x20]);
        assert_eq!(&der[15..47], &sid[..]);
        // Master secret: 04 30 + 48 random bytes (never used).
        assert_eq!(&der[47..49], &[0x04, 0x30]);
        // [1] time with a minimal 4-byte positive INTEGER.
        assert_eq!(
            &der[97..105],
            &[0xA1, 0x06, 0x02, 0x04, 0x01, 0x02, 0x03, 0x04]
        );
        // [2] timeout = 300.
        assert_eq!(&der[105..111], &[0xA2, 0x04, 0x02, 0x02, 0x01, 0x2C]);
        // [22] isServer = FALSE.
        assert_eq!(&der[111..116], &[0xB6, 0x03, 0x01, 0x01, 0x00]);
        // Total: 2-byte header + 114-byte body.
        assert_eq!(der.len(), 116);

        let session = SslSession::from_der(&der).unwrap();
        assert_eq!(session.id(), &sid[..]);
    }

    #[test]
    fn synthetic_session_der_parses_with_padded_time() {
        use boring::ssl::SslSession;

        let sid = [0xABu8; 32];
        // MSB set -> INTEGER must be padded with 0x00.
        let now: u64 = 0xFF00_0000;
        let der = build_synthetic_session_der(&sid, now);
        let session = SslSession::from_der(&der).unwrap();
        assert_eq!(session.id(), &sid[..]);
    }

    #[test]
    fn synthetic_session_der_parses_at_epoch_zero() {
        use boring::ssl::SslSession;

        let sid = [0x11u8; 32];
        let der = build_synthetic_session_der(&sid, 0);
        let session = SslSession::from_der(&der).unwrap();
        assert_eq!(session.id(), &sid[..]);
    }
}
