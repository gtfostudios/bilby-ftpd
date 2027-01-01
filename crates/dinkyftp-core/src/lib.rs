//! `dinkyftp-core` — Configuration, user/quota/ACL models, auth, and telemetry for `dinkyftpd`.
//! Reuses `dinkyftp-math` for O(n) latency histograms/EWMA/glob matching and `dinkyftp-sec` for tokens/auth.

#![forbid(unsafe_code)]

pub mod acl;
pub mod auth;
pub mod config;
pub mod migrate;
pub mod store;

use dinkyftp_math::stats::{Ewma, Log2Histogram, OnlineStats};
use dinkyftp_sec::token::UniqueIdGenerator;

/// Protocol listener toggles. Plaintext FTP is intentionally disabled by default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolFlags {
    pub sftp_enabled: bool,
    pub ftps_enabled: bool,
    pub plaintext_ftp_enabled: bool,
}

impl Default for ProtocolFlags {
    fn default() -> Self {
        Self {
            sftp_enabled: true,
            ftps_enabled: true,
            plaintext_ftp_enabled: false,
        }
    }
}

/// Per-daemon transfer and latency telemetry backed by zero-dep `dinkyftp-math` primitives.
#[derive(Debug)]
pub struct TransferMetrics {
    pub latency_us: Log2Histogram,
    pub throughput_ewma_bps: Ewma,
    pub payload_bytes: OnlineStats,
    ids: UniqueIdGenerator,
}

impl Default for TransferMetrics {
    fn default() -> Self {
        Self {
            latency_us: Log2Histogram::new(),
            throughput_ewma_bps: Ewma::new(0.2),
            payload_bytes: OnlineStats::new(),
            ids: UniqueIdGenerator::new(),
        }
    }
}

impl TransferMetrics {
    /// Mint a unique, URL-safe connection ID via `dinkyftp-sec`.
    #[must_use]
    pub fn next_connection_id(&self, worker_id: u32) -> String {
        self.ids.next_id(worker_id)
    }

    /// Record a completed transfer sample.
    pub fn record_transfer(&mut self, bytes: u64, duration_us: u64) {
        self.latency_us.record(duration_us);
        self.payload_bytes.push(bytes as f64);
        if duration_us > 0 {
            let bps = (bytes as f64) * 1_000_000.0 / (duration_us as f64);
            self.throughput_ewma_bps.update(bps);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_disable_plaintext_ftp() {
        let flags = ProtocolFlags::default();
        assert!(flags.sftp_enabled);
        assert!(flags.ftps_enabled);
        assert!(!flags.plaintext_ftp_enabled);
    }

    #[test]
    fn metrics_record_and_mint_unique_ids() {
        let mut m = TransferMetrics::default();
        let a = m.next_connection_id(1);
        let b = m.next_connection_id(1);
        assert_ne!(a, b);
        m.record_transfer(1_048_576, 10_000);
        assert_eq!(m.payload_bytes.count(), 1);
        assert!(m.throughput_ewma_bps.value().unwrap_or(0.0) > 0.0);
    }
}
