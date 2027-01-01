//! Public-safe, `#![forbid(unsafe_code)]` HTTP & password authentication crypto primitives:
//! - Constant-time passfile hash verification & generation (`$apr1$`, `{SHA}`, `{SHA256}`, legacy DES `crypt(3)`)
//! - RFC 7616 HTTP Digest (`MD5` & `SHA-256`) header parsing, `HA1`/response calculation,
//!   ephemeral HMAC-SHA256 signed nonces (`300s` TTL), and bounded `(nonce, nc)` anti-replay guard.
//! - Clean-room RFC 7519 JWT HS256 signing & constant-time verification (zero extra crates).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use md5::{Digest as _, Md5};

use crate::ct::ct_eq;
use crate::des_crypt::compute_unix_des_crypt;
use crate::hash::{hex_lower, hmac_sha256, md5_hex, sha1_bytes, sha256_bytes, sha256_hex};

const ITOA64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const MAX_DIGEST_HEADER_BYTES: usize = 4_096;
const DEFAULT_NONCE_TTL_SECS: u64 = 300;
const MAX_REPLAY_ENTRIES: usize = 4_096;

/// Supported RFC 7616 HTTP Digest hash algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DigestAlgorithm {
    #[default]
    Md5,
    Sha256,
}

impl DigestAlgorithm {
    pub fn as_rfc_str(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha256 => "SHA-256",
        }
    }

    pub fn from_directive(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "MD5" => Some(Self::Md5),
            "SHA-256" | "SHA256" => Some(Self::Sha256),
            _ => None,
        }
    }

    pub fn hex_len(self) -> usize {
        match self {
            Self::Md5 => 32,
            Self::Sha256 => 64,
        }
    }

    pub fn hash_hex(self, data: &[u8]) -> String {
        match self {
            Self::Md5 => md5_hex(data),
            Self::Sha256 => sha256_hex(data),
        }
    }
}

/// Parsed fields from an incoming RFC 7616 `Authorization: Digest ...` header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DigestCredentials {
    pub username: String,
    pub realm: String,
    pub nonce: String,
    pub uri: String,
    pub response: String,
    pub qop: Option<String>,
    pub nc: Option<String>,
    pub cnonce: Option<String>,
    pub algorithm: Option<String>,
    pub opaque: Option<String>,
}

/// Stateful RFC 7616 HMAC-SHA256 signed nonce issuer and bounded `(nonce, nc)` anti-replay guard.
#[derive(Clone)]
pub struct SignedNonceGuard {
    secret: [u8; 32],
    seq: Arc<AtomicU64>,
    ttl_secs: u64,
    replay_nc: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
}

impl Default for SignedNonceGuard {
    fn default() -> Self {
        Self::new(DEFAULT_NONCE_TTL_SECS)
    }
}

impl SignedNonceGuard {
    /// Creates a guard with an ephemeral OS-entropy-seeded 256-bit HMAC key.
    pub fn new(ttl_secs: u64) -> Self {
        let mut raw = [0u8; 44];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let _ = std::io::Read::read_exact(&mut f, &mut raw[..32]);
        }
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        raw[32..40].copy_from_slice(&now_ns.to_be_bytes());
        raw[40..44].copy_from_slice(&std::process::id().to_be_bytes());
        let secret = sha256_bytes(&raw);

        Self {
            secret,
            seq: Arc::new(AtomicU64::new(1)),
            ttl_secs: ttl_secs.max(1),
            replay_nc: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn sign_parts(&self, ts_hex: &str, seq_hex: &str, realm: &str) -> String {
        let msg = format!("{ts_hex}:{seq_hex}:{realm}");
        let mac = hmac_sha256(&self.secret, msg.as_bytes());
        hex_lower(&mac[..16])
    }

    /// Derives a realm-scoped opaque token (`32` hex chars).
    pub fn opaque_for_realm(&self, realm: &str) -> String {
        let msg = format!("opaque:{realm}");
        let mac = hmac_sha256(&self.secret, msg.as_bytes());
        hex_lower(&mac[..16])
    }

    /// Issues a signed nonce (`<ts_hex>.<seq_hex>.<mac_hex>`).
    pub fn issue(&self, realm: &str) -> String {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let ts_hex = format!("{ts:016x}");
        let seq_hex = format!("{seq:016x}");
        let sig_hex = self.sign_parts(&ts_hex, &seq_hex, realm);
        format!("{ts_hex}.{seq_hex}.{sig_hex}")
    }

    /// Verifies a signed nonce in constant time.
    /// Returns `None` if tampered/malformed, `Some(true)` if valid & fresh, `Some(false)` if expired (`stale=true`).
    pub fn verify(&self, nonce: &str, realm: &str) -> Option<bool> {
        let mut parts = nonce.split('.');
        let ts_hex = parts.next()?;
        let seq_hex = parts.next()?;
        let sig_hex = parts.next()?;
        if parts.next().is_some()
            || ts_hex.len() != 16
            || seq_hex.len() != 16
            || sig_hex.len() != 32
        {
            return None;
        }
        let expected_sig = self.sign_parts(ts_hex, seq_hex, realm);
        if !ct_eq(sig_hex.as_bytes(), expected_sig.as_bytes()) {
            return None;
        }
        let issued_ts = u64::from_str_radix(ts_hex, 16).ok()?;
        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Some(now_ts.saturating_sub(issued_ts) <= self.ttl_secs)
    }

    /// Records `nc_val` for `nonce`; returns `false` if replayed (`nc_val <= last_seen_nc`).
    pub fn check_and_record_nc(&self, nonce: &str, nc_val: u32) -> bool {
        let Ok(mut guard) = self.replay_nc.lock() else {
            return false;
        };
        let now = Instant::now();
        if guard.len() >= MAX_REPLAY_ENTRIES {
            guard.retain(|_, (_, seen)| {
                now.saturating_duration_since(*seen).as_secs() <= self.ttl_secs
            });
            if guard.len() >= MAX_REPLAY_ENTRIES {
                guard.clear();
            }
        }
        if let Some((last_nc, _)) = guard.get(nonce) {
            if nc_val <= *last_nc {
                return false;
            }
        }
        guard.insert(nonce.to_string(), (nc_val, now));
        true
    }
}

/// Computes an RFC 7616 HTTP Digest `HA1` hex digest (`H(username:realm:password)`).
pub fn compute_digest_ha1(
    username: &str,
    realm: &str,
    password: &str,
    algorithm: DigestAlgorithm,
) -> String {
    algorithm.hash_hex(format!("{username}:{realm}:{password}").as_bytes())
}

#[deprecated(note = "use dinkyftp_sec::auth::compute_digest_ha1")]
pub fn compute_htdigest_ha1(
    username: &str,
    realm: &str,
    password: &str,
    algorithm: DigestAlgorithm,
) -> String {
    compute_digest_ha1(username, realm, password, algorithm)
}

/// Computes an RFC 7616 `qop=auth` Digest response hex string (`H(HA1:nonce:nc:cnonce:auth:HA2)`).
pub fn compute_digest_qop_auth_response(
    algorithm: DigestAlgorithm,
    ha1: &str,
    method: &str,
    digest_uri: &str,
    nonce: &str,
    nc_hex: &str,
    cnonce: &str,
) -> String {
    let ha2 = algorithm.hash_hex(format!("{method}:{digest_uri}").as_bytes());
    algorithm.hash_hex(format!("{ha1}:{nonce}:{nc_hex}:{cnonce}:auth:{ha2}").as_bytes())
}

/// Parses an RFC 7616 `Authorization: Digest ...` header safely (bounded, fuzz-safe, zero panics).
pub fn parse_digest_auth_header(raw: &str) -> Option<DigestCredentials> {
    if raw.len() > MAX_DIGEST_HEADER_BYTES || raw.contains('\0') {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("digest ") {
        return None;
    }
    let rest = &trimmed[7..];
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut out = DigestCredentials::default();
    let mut params_seen = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        params_seen += 1;
        if params_seen > 16 {
            return None;
        }
        let k_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            return None;
        }
        let key = rest[k_start..i].trim().to_ascii_lowercase();
        i += 1;
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let val = if bytes[i] == b'"' {
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let ch = rest[i + 1..].chars().next()?;
                    s.push(ch);
                    i += 1 + ch.len_utf8();
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                let ch = rest[i..].chars().next()?;
                s.push(ch);
                i += ch.len_utf8();
            }
            if !closed {
                return None;
            }
            s
        } else {
            let v_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            rest[v_start..i].trim().to_string()
        };

        match key.as_str() {
            "username" => out.username = val,
            "realm" => out.realm = val,
            "nonce" => out.nonce = val,
            "uri" => out.uri = val,
            "response" => out.response = val,
            "qop" => out.qop = Some(val),
            "nc" => out.nc = Some(val),
            "cnonce" => out.cnonce = Some(val),
            "algorithm" => out.algorithm = Some(val),
            "opaque" => out.opaque = Some(val),
            _ => {}
        }
    }

    if out.username.is_empty()
        || out.realm.is_empty()
        || out.nonce.is_empty()
        || out.uri.is_empty()
        || out.response.is_empty()
    {
        return None;
    }
    Some(out)
}

/// Formats a `{SHA}` (base64 SHA-1) passfile hash string.
pub fn hash_passfile_sha1(password: &str) -> String {
    format!(
        "{{SHA}}{}",
        base64::engine::general_purpose::STANDARD.encode(sha1_bytes(password.as_bytes()))
    )
}

#[deprecated(note = "use dinkyftp_sec::auth::hash_passfile_sha1")]
pub fn hash_htpasswd_sha1(password: &str) -> String {
    hash_passfile_sha1(password)
}

/// Formats a `{SHA256}` (base64 SHA-256) passfile hash string.
pub fn hash_passfile_sha256(password: &str) -> String {
    format!(
        "{{SHA256}}{}",
        base64::engine::general_purpose::STANDARD.encode(sha256_bytes(password.as_bytes()))
    )
}

#[deprecated(note = "use dinkyftp_sec::auth::hash_passfile_sha256")]
pub fn hash_htpasswd_sha256(password: &str) -> String {
    hash_passfile_sha256(password)
}

/// Verifies `password` in constant time against legacy passfile hashes (`$apr1$`, `{SHA}`, `{SHA256}`, or 13-char Unix DES `crypt(3)`).
pub fn verify_passfile_hash(password: &str, stored: &str) -> bool {
    if let Some(expected_b64) = stored.strip_prefix("{SHA}") {
        let actual_b64 =
            base64::engine::general_purpose::STANDARD.encode(sha1_bytes(password.as_bytes()));
        return ct_eq(actual_b64.as_bytes(), expected_b64.as_bytes());
    }
    if let Some(expected_b64) = stored.strip_prefix("{SHA256}") {
        let actual_b64 =
            base64::engine::general_purpose::STANDARD.encode(sha256_bytes(password.as_bytes()));
        return ct_eq(actual_b64.as_bytes(), expected_b64.as_bytes());
    }
    if let Some(rest) = stored.strip_prefix("$apr1$") {
        let Some((salt, expected)) = rest.split_once('$') else {
            return false;
        };
        if salt.is_empty() || salt.len() > 8 || expected.len() != 22 {
            return false;
        }
        let computed = compute_apr1_md5(password.as_bytes(), salt.as_bytes());
        return ct_eq(computed.as_bytes(), stored.as_bytes());
    }
    if stored.len() == 13 && stored.is_ascii() {
        if let Some(computed) = compute_unix_des_crypt(password.as_bytes(), &stored.as_bytes()[..2])
        {
            return ct_eq(computed.as_bytes(), stored.as_bytes());
        }
    }
    false
}

#[deprecated(note = "use dinkyftp_sec::auth::verify_passfile_hash")]
pub fn verify_htpasswd_hash(password: &str, stored: &str) -> bool {
    verify_passfile_hash(password, stored)
}

/// 1000-round salted MD5 (`$apr1$`) password hash format implementation.
pub fn compute_apr1_md5(password: &[u8], salt: &[u8]) -> String {
    let salt = &salt[..salt.len().min(8)];

    let mut alt = Md5::new();
    alt.update(password);
    alt.update(salt);
    alt.update(password);
    let alt_sum = alt.finalize();

    let mut ctx = Md5::new();
    ctx.update(password);
    ctx.update(b"$apr1$");
    ctx.update(salt);

    let mut pl = password.len();
    while pl > 0 {
        ctx.update(&alt_sum[..pl.min(16)]);
        pl = pl.saturating_sub(16);
    }

    let mut n = password.len();
    while n > 0 {
        if (n & 1) != 0 {
            ctx.update([0u8]);
        } else if let Some(&first) = password.first() {
            ctx.update([first]);
        }
        n >>= 1;
    }

    let mut final_sum = ctx.finalize();
    for i in 0..1000 {
        let mut r = Md5::new();
        if (i & 1) != 0 {
            r.update(password);
        } else {
            r.update(final_sum);
        }
        if (i % 3) != 0 {
            r.update(salt);
        }
        if (i % 7) != 0 {
            r.update(password);
        }
        if (i & 1) != 0 {
            r.update(final_sum);
        } else {
            r.update(password);
        }
        final_sum = r.finalize();
    }

    let mut out = String::with_capacity(37);
    out.push_str("$apr1$");
    out.push_str(&String::from_utf8_lossy(salt));
    out.push('$');

    let groups: [(usize, usize, usize, usize); 5] = [
        (0, 6, 12, 4),
        (1, 7, 13, 4),
        (2, 8, 14, 4),
        (3, 9, 15, 4),
        (4, 10, 5, 4),
    ];
    for (a, b, c, count) in groups {
        let val = (u32::from(final_sum[a]) << 16)
            | (u32::from(final_sum[b]) << 8)
            | u32::from(final_sum[c]);
        encode_apr64(val, count, &mut out);
    }
    encode_apr64(u32::from(final_sum[11]), 2, &mut out);
    out
}

fn encode_apr64(mut val: u32, count: usize, out: &mut String) {
    for _ in 0..count {
        out.push(ITOA64[(val & 0x3f) as usize] as char);
        val >>= 6;
    }
}

/// Hashes `password` using OWASP-recommended Argon2id defaults (`m=19456, t=2, p=1`) with a fresh
/// 16-byte OS-entropy salt, returning a standard PHC string (`$argon2id$v=19$...`).
#[cfg(feature = "argon2")]
pub fn hash_argon2id(password: &str) -> Result<String, String> {
    use argon2::password_hash::{PasswordHasher, SaltString};
    use argon2::Argon2;

    let mut raw_salt = [0u8; 16];
    crate::token::fill_entropy_bytes(&mut raw_salt);
    let salt = SaltString::encode_b64(&raw_salt).map_err(|e| e.to_string())?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

/// Verifies `password` against an Argon2id PHC string (`$argon2id$...`) in constant time.
#[cfg(feature = "argon2")]
pub fn verify_argon2id(password: &str, phc_hash: &str) -> bool {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    use argon2::Argon2;

    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

const MAX_JWT_BYTES: usize = 8_192;
const MAX_JSON_DEPTH: usize = 16;
const JWT_HEADER_HS256: &[u8] = br#"{"alg":"HS256","typ":"JWT"}"#;

/// Standard claims verified from an RFC 7519 HS256 JWT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtClaims {
    pub sub: String,
    pub iat: u64,
    pub exp: u64,
}

/// Failure reasons returned by [`verify_jwt_hs256`] and [`verify_jwt_hs256_at`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtError {
    /// Token structure is not 3 non-empty dot-separated segments or exceeds size limits.
    MalformedToken,
    /// Segment failed unpadded base64url decoding or signature length was not 32 bytes.
    InvalidEncoding,
    /// Header or payload JSON is invalid, exceeds nesting limits, or misses required claims.
    InvalidJson,
    /// Header `alg` is missing or not `"HS256"` (e.g. `"none"`).
    UnsupportedAlgorithm,
    /// HMAC-SHA256 signature failed constant-time verification.
    InvalidSignature,
    /// Token expiration (`exp`) is at or before the current Unix timestamp.
    Expired,
}

impl std::fmt::Display for JwtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MalformedToken => f.write_str("malformed JWT structure"),
            Self::InvalidEncoding => f.write_str("invalid JWT base64url encoding"),
            Self::InvalidJson => f.write_str("invalid JWT JSON"),
            Self::UnsupportedAlgorithm => f.write_str("unsupported JWT algorithm"),
            Self::InvalidSignature => f.write_str("invalid JWT signature"),
            Self::Expired => f.write_str("JWT has expired"),
        }
    }
}

impl std::error::Error for JwtError {}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Signs a compact RFC 7519 HS256 JWT with `sub`, current Unix `iat`, and `exp = iat + ttl_secs`.
#[must_use]
pub fn sign_jwt_hs256(secret: &[u8], sub: &str, ttl_secs: u64) -> String {
    sign_jwt_hs256_at(secret, sub, unix_now_secs(), ttl_secs)
}

/// Deterministic HS256 JWT signer using caller-supplied `iat` (Unix seconds).
#[must_use]
pub fn sign_jwt_hs256_at(secret: &[u8], sub: &str, iat: u64, ttl_secs: u64) -> String {
    let exp = iat.saturating_add(ttl_secs);
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header_b64 = b64.encode(JWT_HEADER_HS256);

    let mut payload = String::with_capacity(sub.len() + 48);
    payload.push_str(r#"{"sub":""#);
    push_json_escaped(&mut payload, sub);
    payload.push_str(r#"","iat":"#);
    payload.push_str(&iat.to_string());
    payload.push_str(r#","exp":"#);
    payload.push_str(&exp.to_string());
    payload.push('}');

    let payload_b64 = b64.encode(payload.as_bytes());
    let mut token = String::with_capacity(header_b64.len() + 1 + payload_b64.len() + 1 + 43);
    token.push_str(&header_b64);
    token.push('.');
    token.push_str(&payload_b64);
    let mac = hmac_sha256(secret, token.as_bytes());
    token.push('.');
    token.push_str(&b64.encode(mac));
    token
}

/// Verifies a compact RFC 7519 HS256 JWT against `secret` and the current Unix timestamp.
///
/// # Errors
/// Returns [`JwtError`] if the token is malformed, uses an unsupported algorithm (including
/// `"none"`), fails constant-time HMAC-SHA256 verification, has invalid JSON/claims, or is expired.
pub fn verify_jwt_hs256(secret: &[u8], token: &str) -> Result<JwtClaims, JwtError> {
    verify_jwt_hs256_at(secret, token, unix_now_secs())
}

/// Deterministic HS256 JWT verifier checking `now < exp`.
///
/// # Errors
/// Returns [`JwtError`] on any structural, encoding, algorithm, signature, JSON, or expiry error.
pub fn verify_jwt_hs256_at(secret: &[u8], token: &str, now: u64) -> Result<JwtClaims, JwtError> {
    // 1. Validate compact 3-segment structure and size bound.
    if token.is_empty() || token.len() > MAX_JWT_BYTES {
        return Err(JwtError::MalformedToken);
    }
    let dot1 = token.find('.').ok_or(JwtError::MalformedToken)?;
    let rest = &token[dot1 + 1..];
    let dot2_rel = rest.find('.').ok_or(JwtError::MalformedToken)?;
    let dot2 = dot1 + 1 + dot2_rel;
    if token[dot2 + 1..].contains('.') {
        return Err(JwtError::MalformedToken);
    }
    let header_b64 = &token[..dot1];
    let payload_b64 = &token[dot1 + 1..dot2];
    let sig_b64 = &token[dot2 + 1..];
    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(JwtError::MalformedToken);
    }
    if header_b64.contains('=') || payload_b64.contains('=') || sig_b64.contains('=') {
        return Err(JwtError::InvalidEncoding);
    }

    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;

    // 2. Decode header and strictly enforce HS256 (reject "none" and mismatched algorithms).
    let header_bytes = b64
        .decode(header_b64.as_bytes())
        .map_err(|_| JwtError::InvalidEncoding)?;
    let header_str = std::str::from_utf8(&header_bytes).map_err(|_| JwtError::InvalidJson)?;
    verify_jwt_header_json(header_str)?;

    // 3. Verify HMAC-SHA256 signature in constant time before trusting payload claims.
    let sig_bytes = b64
        .decode(sig_b64.as_bytes())
        .map_err(|_| JwtError::InvalidEncoding)?;
    if sig_bytes.len() != 32 {
        return Err(JwtError::InvalidEncoding);
    }
    let expected = hmac_sha256(secret, &token.as_bytes()[..dot2]);
    if !ct_eq(&expected, &sig_bytes) {
        return Err(JwtError::InvalidSignature);
    }

    // 4. Decode payload, extract required claims, and enforce expiration.
    let payload_bytes = b64
        .decode(payload_b64.as_bytes())
        .map_err(|_| JwtError::InvalidEncoding)?;
    let payload_str = std::str::from_utf8(&payload_bytes).map_err(|_| JwtError::InvalidJson)?;
    let claims = parse_jwt_claims_json(payload_str)?;
    if now >= claims.exp {
        return Err(JwtError::Expired);
    }
    Ok(claims)
}

fn push_json_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str(r#"\""#),
            '\\' => out.push_str(r"\\"),
            '\x08' => out.push_str(r"\b"),
            '\x0c' => out.push_str(r"\f"),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!(r"\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
}

fn verify_jwt_header_json(input: &str) -> Result<(), JwtError> {
    let mut parser = JsonCursor::new(input);
    let mut alg: Option<String> = None;
    let mut typ_seen = false;
    parser.parse_object(|key, p| match key.as_str() {
        "alg" => {
            if alg.is_some() {
                return Err(JwtError::InvalidJson);
            }
            alg = Some(p.parse_string()?);
            Ok(())
        }
        "typ" => {
            if typ_seen {
                return Err(JwtError::InvalidJson);
            }
            typ_seen = true;
            let typ = p.parse_string()?;
            if !typ.eq_ignore_ascii_case("JWT") {
                return Err(JwtError::InvalidJson);
            }
            Ok(())
        }
        _ => p.skip_value(1),
    })?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(JwtError::InvalidJson);
    }
    match alg.as_deref() {
        Some("HS256") => Ok(()),
        _ => Err(JwtError::UnsupportedAlgorithm),
    }
}

fn parse_jwt_claims_json(input: &str) -> Result<JwtClaims, JwtError> {
    let mut parser = JsonCursor::new(input);
    let mut sub: Option<String> = None;
    let mut iat: Option<u64> = None;
    let mut exp: Option<u64> = None;
    parser.parse_object(|key, p| match key.as_str() {
        "sub" => {
            if sub.is_some() {
                return Err(JwtError::InvalidJson);
            }
            sub = Some(p.parse_string()?);
            Ok(())
        }
        "iat" => {
            if iat.is_some() {
                return Err(JwtError::InvalidJson);
            }
            iat = Some(p.parse_u64()?);
            Ok(())
        }
        "exp" => {
            if exp.is_some() {
                return Err(JwtError::InvalidJson);
            }
            exp = Some(p.parse_u64()?);
            Ok(())
        }
        _ => p.skip_value(1),
    })?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(JwtError::InvalidJson);
    }
    Ok(JwtClaims {
        sub: sub.ok_or(JwtError::InvalidJson)?,
        iat: iat.ok_or(JwtError::InvalidJson)?,
        exp: exp.ok_or(JwtError::InvalidJson)?,
    })
}

/// Minimal RFC 8259 JSON cursor for zero-dep JWT header/claim parsing.
struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect(&mut self, expected: u8) -> Result<(), JwtError> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(JwtError::InvalidJson)
        }
    }

    fn parse_object<F>(&mut self, mut on_entry: F) -> Result<(), JwtError>
    where
        F: FnMut(String, &mut Self) -> Result<(), JwtError>,
    {
        self.skip_ws();
        self.expect(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect(b':')?;
            self.skip_ws();
            on_entry(key, self)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(JwtError::InvalidJson),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JwtError> {
        self.skip_ws();
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(JwtError::InvalidJson);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.peek().ok_or(JwtError::InvalidJson)?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        let ch = if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(br"\u") {
                                return Err(JwtError::InvalidJson);
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(JwtError::InvalidJson);
                            }
                            let combined = 0x10000
                                + (((u32::from(code) - 0xD800) << 10)
                                    | (u32::from(low) - 0xDC00));
                            char::from_u32(combined).ok_or(JwtError::InvalidJson)?
                        } else {
                            char::from_u32(u32::from(code)).ok_or(JwtError::InvalidJson)?
                        };
                        out.push(ch);
                    }
                    _ => return Err(JwtError::InvalidJson),
                }
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| JwtError::InvalidJson)?;
                let ch = s.chars().next().ok_or(JwtError::InvalidJson)?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(JwtError::InvalidJson)
    }

    fn parse_hex4(&mut self) -> Result<u16, JwtError> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or(JwtError::InvalidJson)?;
        let s = std::str::from_utf8(slice).map_err(|_| JwtError::InvalidJson)?;
        let val = u16::from_str_radix(s, 16).map_err(|_| JwtError::InvalidJson)?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_u64(&mut self) -> Result<u64, JwtError> {
        self.skip_ws();
        let start = self.pos;
        if self.peek() == Some(b'0') {
            self.pos += 1;
            if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err(JwtError::InvalidJson);
            }
            return Ok(0);
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(JwtError::InvalidJson);
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| JwtError::InvalidJson)?;
        s.parse::<u64>().map_err(|_| JwtError::InvalidJson)
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), JwtError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JwtError::InvalidJson);
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    let _ = self.parse_string()?;
                    self.skip_ws();
                    self.expect(b':')?;
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => return Err(JwtError::InvalidJson),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => return Err(JwtError::InvalidJson),
                    }
                }
            }
            Some(b't') => self.expect_bytes(b"true"),
            Some(b'f') => self.expect_bytes(b"false"),
            Some(b'n') => self.expect_bytes(b"null"),
            Some(b'-') | Some(b'0'..=b'9') => self.skip_number(),
            _ => Err(JwtError::InvalidJson),
        }
    }

    fn expect_bytes(&mut self, lit: &[u8]) -> Result<(), JwtError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(JwtError::InvalidJson)
        }
    }

    fn skip_number(&mut self) -> Result<(), JwtError> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let start = self.pos;
        if self.peek() == Some(b'0') {
            self.pos += 1;
        } else {
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if self.pos == start {
            return Err(JwtError::InvalidJson);
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(JwtError::InvalidJson);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(JwtError::InvalidJson);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_hs256_round_trip_and_rejections() {
        let secret = b"super-secret-signing-key-32bytes";
        let iat = 1_700_000_000;
        let ttl = 3600;
        let token = sign_jwt_hs256_at(secret, "admin\"user\\1", iat, ttl);

        // Valid token before expiry
        let claims = verify_jwt_hs256_at(secret, &token, iat + 10).unwrap();
        assert_eq!(claims.sub, "admin\"user\\1");
        assert_eq!(claims.iat, iat);
        assert_eq!(claims.exp, iat + ttl);

        // Wrong secret rejected
        assert_eq!(
            verify_jwt_hs256_at(b"wrong-secret", &token, iat + 10),
            Err(JwtError::InvalidSignature)
        );

        // Expired token rejected (at exp and after exp)
        assert_eq!(
            verify_jwt_hs256_at(secret, &token, iat + ttl),
            Err(JwtError::Expired)
        );
        assert_eq!(
            verify_jwt_hs256_at(secret, &token, iat + ttl + 1),
            Err(JwtError::Expired)
        );

        // Tampered payload rejected
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut parts = token.split('.');
        let h = parts.next().unwrap();
        let _p = parts.next().unwrap();
        let s = parts.next().unwrap();
        let forged_payload = b64.encode(br#"{"sub":"root","iat":1700000000,"exp":1700003600}"#);
        let tampered_payload = format!("{h}.{forged_payload}.{s}");
        assert_eq!(
            verify_jwt_hs256_at(secret, &tampered_payload, iat + 10),
            Err(JwtError::InvalidSignature)
        );

        // Tampered signature rejected
        let mut sig_bytes = b64.decode(s).unwrap();
        sig_bytes[0] ^= 0x01;
        let tampered_sig = format!("{h}.{_p}.{}", b64.encode(sig_bytes));
        assert_eq!(
            verify_jwt_hs256_at(secret, &tampered_sig, iat + 10),
            Err(JwtError::InvalidSignature)
        );

        // alg: "none" rejected even with valid-looking HMAC
        let none_header = b64.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let none_sig_input = format!("{none_header}.{_p}");
        let none_mac = b64.encode(hmac_sha256(secret, none_sig_input.as_bytes()));
        let none_token = format!("{none_sig_input}.{none_mac}");
        assert_eq!(
            verify_jwt_hs256_at(secret, &none_token, iat + 10),
            Err(JwtError::UnsupportedAlgorithm)
        );

        // Mismatched alg rejected
        let hs512_header = b64.encode(br#"{"alg":"HS512","typ":"JWT"}"#);
        let hs512_token = format!("{hs512_header}.{_p}.{s}");
        assert_eq!(
            verify_jwt_hs256_at(secret, &hs512_token, iat + 10),
            Err(JwtError::UnsupportedAlgorithm)
        );

        // Malformed structure and base64 padding rejected
        assert_eq!(
            verify_jwt_hs256_at(secret, "not-a-jwt", iat),
            Err(JwtError::MalformedToken)
        );
        assert_eq!(
            verify_jwt_hs256_at(secret, "a.b.c.d", iat),
            Err(JwtError::MalformedToken)
        );
        assert_eq!(
            verify_jwt_hs256_at(secret, "a..c", iat),
            Err(JwtError::MalformedToken)
        );
        assert_eq!(
            verify_jwt_hs256_at(secret, &format!("{h}.{_p}.{s}="), iat),
            Err(JwtError::InvalidEncoding)
        );
        assert_eq!(
            verify_jwt_hs256_at(secret, "!!!.!!!.!!!", iat),
            Err(JwtError::InvalidEncoding)
        );

        // Live clock helper round-trips
        let live = sign_jwt_hs256(secret, "alice", 60);
        let live_claims = verify_jwt_hs256(secret, &live).unwrap();
        assert_eq!(live_claims.sub, "alice");
        assert_eq!(live_claims.exp, live_claims.iat + 60);
    }

    #[test]
    fn jwt_accepts_extra_claims_and_rejects_bad_json() {
        let secret = b"secret";
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let h = b64.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let p = b64.encode(
            br#"{"sub":"u1","iat":100,"exp":200,"roles":["admin"],"meta":{"ok":true,"n":-1.5,"x":null}}"#,
        );
        let input = format!("{h}.{p}");
        let sig = b64.encode(hmac_sha256(secret, input.as_bytes()));
        let token = format!("{input}.{sig}");
        let claims = verify_jwt_hs256_at(secret, &token, 150).unwrap();
        assert_eq!(claims.sub, "u1");

        // Duplicate sub claim rejected
        let dup_p = b64.encode(br#"{"sub":"u1","sub":"u2","iat":100,"exp":200}"#);
        let dup_in = format!("{h}.{dup_p}");
        let dup_sig = b64.encode(hmac_sha256(secret, dup_in.as_bytes()));
        assert_eq!(
            verify_jwt_hs256_at(secret, &format!("{dup_in}.{dup_sig}"), 150),
            Err(JwtError::InvalidJson)
        );
    }

    #[test]
    fn verifies_apr1_sha1_sha256_and_digest_nonces() {
        let apr = compute_apr1_md5(b"test-secret", b"Salt1234");
        assert!(verify_passfile_hash("test-secret", &apr));
        assert!(!verify_passfile_hash("wrong", &apr));

        let s1 = hash_passfile_sha1("password");
        assert_eq!(s1, "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=");
        assert!(verify_passfile_hash("password", &s1));

        #[cfg(feature = "argon2")]
        {
            let phc = hash_argon2id("fleet-super-secret").unwrap();
            assert!(phc.starts_with("$argon2id$"));
            assert!(verify_argon2id("fleet-super-secret", &phc));
            assert!(!verify_argon2id("wrong-password", &phc));
        }

        let s256 = hash_passfile_sha256("correct-horse");
        assert!(verify_passfile_hash("correct-horse", &s256));
        assert!(!verify_passfile_hash("wrong", &s256));

        let guard = SignedNonceGuard::default();
        let nonce = guard.issue("Vault");
        assert_eq!(guard.verify(&nonce, "Vault"), Some(true));
        assert_eq!(guard.verify(&nonce, "OtherRealm"), None);
        assert!(guard.check_and_record_nc(&nonce, 1));
        assert!(!guard.check_and_record_nc(&nonce, 1));
        assert!(guard.check_and_record_nc(&nonce, 2));

        let ha1 = compute_digest_ha1("alice", "Vault", "pass", DigestAlgorithm::Sha256);
        assert_eq!(ha1.len(), 64);
        let resp = compute_digest_qop_auth_response(
            DigestAlgorithm::Sha256,
            &ha1,
            "GET",
            "/v",
            &nonce,
            "00000001",
            "cn",
        );
        assert_eq!(resp.len(), 64);
    }
}
