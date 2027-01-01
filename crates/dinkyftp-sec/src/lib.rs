//! # `dinkyftp-sec` — `#![forbid(unsafe_code)]` Security, Auth, Hashing & Path-Confinement Primitives
//!
//! Trimmed, `#![forbid(unsafe_code)]` crate providing constant-time equality, MD5/SHA/HMAC
//! hashing, password verification (including optional Argon2id), OS-entropy tokens, path
//! confinement, and symlink-refusing atomic file writes.

#![forbid(unsafe_code)]

#[cfg(feature = "auth")]
pub mod auth;
#[cfg(feature = "ct")]
pub mod ct;
#[cfg(feature = "auth")]
mod des_crypt;
#[cfg(feature = "fs")]
pub mod fs;
#[cfg(feature = "hash")]
pub mod hash;
#[cfg(feature = "path")]
pub mod path;
#[cfg(feature = "token")]
pub mod token;

#[cfg(feature = "auth")]
pub use auth::{
    compute_apr1_md5, compute_digest_ha1, compute_digest_qop_auth_response, hash_passfile_sha1,
    hash_passfile_sha256, parse_digest_auth_header, sign_jwt_hs256, sign_jwt_hs256_at,
    verify_jwt_hs256, verify_jwt_hs256_at, verify_passfile_hash, DigestAlgorithm,
    DigestCredentials, JwtClaims, JwtError, SignedNonceGuard,
};
#[cfg(feature = "argon2")]
pub use auth::{hash_argon2id, verify_argon2id};
#[cfg(feature = "ct")]
pub use ct::{ct_eq, ct_eq_fixed, ct_eq_str};
#[cfg(feature = "fs")]
pub use fs::{atomic_write_file, create_unique_temp, refuse_symlink};
#[cfg(feature = "hash")]
pub use hash::{
    hex_decode, hex_lower, hmac_sha256, hmac_sha256_hex, md5_bytes, md5_hex, sha1_bytes, sha1_hex,
    sha256_bytes, sha256_hex, sha512_bytes, sha512_hex, HashAlgorithm, HmacSha256,
};
#[cfg(feature = "path")]
pub use path::{
    ensure_confined_output_path, ensure_confined_path, normalize_lex_path,
    strip_windows_verbatim_prefix, validate_relative_path, PathError,
};
#[cfg(feature = "token")]
pub use token::{fill_entropy_bytes, random_bytes_32, random_token_b64url, UniqueIdGenerator};
