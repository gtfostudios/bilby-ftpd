//! Apples-to-apples external Explicit FTPS benchmark runner.
//! Measures idle process-tree memory, sequential deterministic upload/download throughput & CPU,
//! and idle authenticated FTPS connection concurrency against any live FTP/FTPS daemon.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::Semaphore;

use crate::ftps_client::{build_external_ftps_connector, FtpsClient};
use crate::metrics::{sample_proc_tree, ProcTreeSnapshot};

const CONNECT_CONCURRENCY: usize = 16;

pub struct ExternalFtpsConfig {
    pub label: Option<String>,
    pub addr: SocketAddr,
    pub ca_cert: Option<PathBuf>,
    pub insecure: bool,
    pub user: String,
    pub pass: String,
    pub pid: Option<u32>,
    pub transfer_bytes: u64,
    pub remote_name: String,
    pub conn_tiers: Vec<usize>,
    pub skip_transfer: bool,
    pub skip_conns: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExternalTransferMetric {
    pub bytes: u64,
    pub wall_ms: f64,
    pub mib_per_sec: f64,
    pub server_cpu_user_ms: u64,
    pub server_cpu_sys_ms: u64,
    pub server_cpu_ms: u64,
    pub cpu_pct_per_gib_s: f64,
    pub verified: bool,
    pub before: Option<ProcTreeSnapshot>,
    pub after: Option<ProcTreeSnapshot>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExternalConcurrencyTier {
    pub requested: usize,
    pub established: usize,
    pub failed: usize,
    pub elapsed_ms: f64,
    pub first_error: Option<String>,
    pub baseline: Option<ProcTreeSnapshot>,
    pub snapshot: Option<ProcTreeSnapshot>,
    pub pss_delta_kib_per_conn: Option<f64>,
    pub rss_delta_kib_per_conn: Option<f64>,
    pub private_delta_kib_per_conn: Option<f64>,
    pub process_delta: Option<i64>,
    pub thread_delta: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExternalFtpsReport {
    pub label: String,
    pub addr: String,
    pub pid: Option<u32>,
    pub tls_version: String,
    pub tls_cipher: String,
    pub idle_baseline: Option<ProcTreeSnapshot>,
    pub transfer_bytes: u64,
    pub upload: Option<ExternalTransferMetric>,
    pub download: Option<ExternalTransferMetric>,
    pub concurrency: Vec<ExternalConcurrencyTier>,
}

/// Run the external Explicit FTPS benchmark suite against `cfg.addr`.
pub async fn run_external_ftps(cfg: &ExternalFtpsConfig) -> io::Result<ExternalFtpsReport> {
    let label = cfg
        .label
        .clone()
        .unwrap_or_else(|| cfg.addr.to_string());
    let connector = build_external_ftps_connector(cfg.ca_cert.as_deref(), cfg.insecure)?;

    // 1. Sample server process tree before opening any connection.
    let idle_baseline = cfg.pid.and_then(sample_proc_tree);

    // 2. Sequential upload & download on a single pre-authenticated FTPS session
    //    so password-hash auth cost is excluded from streaming CPU time.
    let (tls_version, tls_cipher, upload, download) = if cfg.skip_transfer {
        let mut probe =
            FtpsClient::connect_and_login(cfg.addr, connector.clone(), &cfg.user, &cfg.pass)
                .await?;
        let ver = probe.tls_version().to_owned();
        let cipher = probe.tls_cipher().to_owned();
        let _ = probe.quit().await;
        (ver, cipher, None, None)
    } else {
        let mut client =
            FtpsClient::connect_and_login(cfg.addr, connector.clone(), &cfg.user, &cfg.pass)
                .await?;
        let ver = client.tls_version().to_owned();
        let cipher = client.tls_cipher().to_owned();

        eprintln!(
            "[external:{label}] Upload {} bytes ({ver} / {cipher})...",
            cfg.transfer_bytes
        );
        let ul_before = cfg.pid.and_then(sample_proc_tree);
        let t0 = Instant::now();
        let ul_bytes = client
            .upload_deterministic(&cfg.remote_name, cfg.transfer_bytes)
            .await?;
        let ul_wall = t0.elapsed();
        let ul_after = cfg.pid.and_then(sample_proc_tree);
        let ul = build_metric(ul_bytes, ul_wall, ul_before, ul_after, true);
        eprintln!(
            "[external:{label}] Upload done: {:.1} MiB/s ({:.1} ms, CPU={} ms)",
            ul.mib_per_sec, ul.wall_ms, ul.server_cpu_ms
        );

        eprintln!(
            "[external:{label}] Download & verify {} bytes...",
            cfg.transfer_bytes
        );
        let dl_before = cfg.pid.and_then(sample_proc_tree);
        let t1 = Instant::now();
        let dl_bytes = client
            .download_verify(&cfg.remote_name, cfg.transfer_bytes)
            .await?;
        let dl_wall = t1.elapsed();
        let dl_after = cfg.pid.and_then(sample_proc_tree);
        let dl = build_metric(dl_bytes, dl_wall, dl_before, dl_after, true);
        eprintln!(
            "[external:{label}] Download done: {:.1} MiB/s ({:.1} ms, CPU={} ms)",
            dl.mib_per_sec, dl.wall_ms, dl.server_cpu_ms
        );

        let _ = client.quit().await;
        (ver, cipher, Some(ul), Some(dl))
    };

    // 3. Idle authenticated FTPS concurrency tiers.
    let mut concurrency = Vec::new();
    if !cfg.skip_conns {
        for &tier in &cfg.conn_tiers {
            if tier == 0 {
                continue;
            }
            // Wait briefly for any prior forked workers to exit and settle RSS/Pss.
            tokio::time::sleep(Duration::from_millis(500)).await;
            let baseline = cfg.pid.and_then(sample_proc_tree);
            eprintln!("[external:{label}] Opening {tier} idle authenticated FTPS sessions...");
            let res = measure_concurrency_tier(
                cfg.addr,
                connector.clone(),
                &cfg.user,
                &cfg.pass,
                cfg.pid,
                tier,
                baseline,
            )
            .await;
            eprintln!(
                "[external:{label}] Conns {}/{} established (failed={}, delta Pss={:?} KiB/conn)",
                res.established, res.requested, res.failed, res.pss_delta_kib_per_conn
            );
            concurrency.push(res);
            // Allow closed sessions to tear down before the next tier.
            tokio::time::sleep(Duration::from_millis(750)).await;
        }
    }

    Ok(ExternalFtpsReport {
        label,
        addr: cfg.addr.to_string(),
        pid: cfg.pid,
        tls_version,
        tls_cipher,
        idle_baseline,
        transfer_bytes: cfg.transfer_bytes,
        upload,
        download,
        concurrency,
    })
}

async fn measure_concurrency_tier(
    addr: SocketAddr,
    connector: tokio_rustls::TlsConnector,
    user: &str,
    pass: &str,
    pid: Option<u32>,
    requested: usize,
    baseline: Option<ProcTreeSnapshot>,
) -> ExternalConcurrencyTier {
    let t0 = Instant::now();
    let sem = Arc::new(Semaphore::new(CONNECT_CONCURRENCY));
    let mut handles = Vec::with_capacity(requested);

    for _ in 0..requested {
        let sem = sem.clone();
        let conn = connector.clone();
        let u = user.to_owned();
        let p = pass.to_owned();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire().await.map_err(|e| e.to_string())?;
            let res = tokio::time::timeout(
                Duration::from_secs(20),
                FtpsClient::connect_and_login(addr, conn, &u, &p),
            )
            .await;
            match res {
                Ok(Ok(client)) => Ok(client),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err("connect/login timeout".to_owned()),
            }
        }));
    }

    let mut clients = Vec::with_capacity(requested);
    let mut failed = 0usize;
    let mut first_error = None;

    for h in handles {
        match h.await {
            Ok(Ok(c)) => clients.push(c),
            Ok(Err(e)) => {
                failed += 1;
                if first_error.is_none() {
                    first_error = Some(e);
                }
            }
            Err(e) => {
                failed += 1;
                if first_error.is_none() {
                    first_error = Some(e.to_string());
                }
            }
        }
    }

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let established = clients.len();

    // Let allocations settle, then snapshot the server process tree.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let snapshot = pid.and_then(sample_proc_tree);

    let (pss_delta, rss_delta, priv_delta, proc_delta, thread_delta) =
        match (&baseline, &snapshot, established) {
            (Some(b), Some(s), n) if n > 0 => {
                let nf = n as f64;
                let smaps_complete = b.smaps_readable_count == b.process_count
                    && s.smaps_readable_count == s.process_count;
                (
                    smaps_complete.then_some((s.pss_kib as f64 - b.pss_kib as f64) / nf),
                    Some((s.vm_rss_kib as f64 - b.vm_rss_kib as f64) / nf),
                    smaps_complete.then_some(
                        (s.private_total_kib() as f64 - b.private_total_kib() as f64) / nf,
                    ),
                    Some(s.process_count as i64 - b.process_count as i64),
                    Some(s.threads as i64 - b.threads as i64),
                )
            }
            _ => (None, None, None, None, None),
        };

    // Tear down all idle sessions gracefully with bounded parallelism.
    let close_sem = Arc::new(Semaphore::new(32));
    let mut close_handles = Vec::with_capacity(clients.len());
    for mut c in clients {
        let sem = close_sem.clone();
        close_handles.push(tokio::spawn(async move {
            let _permit = sem.acquire().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), c.quit()).await;
            drop(c);
        }));
    }
    for h in close_handles {
        let _ = h.await;
    }

    ExternalConcurrencyTier {
        requested,
        established,
        failed,
        elapsed_ms,
        first_error,
        baseline,
        snapshot,
        pss_delta_kib_per_conn: pss_delta,
        rss_delta_kib_per_conn: rss_delta,
        private_delta_kib_per_conn: priv_delta,
        process_delta: proc_delta,
        thread_delta,
    }
}

fn build_metric(
    bytes: u64,
    wall: Duration,
    before: Option<ProcTreeSnapshot>,
    after: Option<ProcTreeSnapshot>,
    verified: bool,
) -> ExternalTransferMetric {
    let wall_secs = wall.as_secs_f64().max(1e-6);
    let mib_per_sec = (bytes as f64) / (1024.0 * 1024.0) / wall_secs;
    let gib_per_sec = (bytes as f64) / (1024.0 * 1024.0 * 1024.0) / wall_secs;
    let (user_ms, sys_ms) = match (&before, &after) {
        (Some(b), Some(a)) => (
            a.cpu_user_ms.saturating_sub(b.cpu_user_ms),
            a.cpu_sys_ms.saturating_sub(b.cpu_sys_ms),
        ),
        _ => (0, 0),
    };
    let total_cpu_ms = user_ms.saturating_add(sys_ms);
    let cpu_pct = (total_cpu_ms as f64 / 1000.0) / wall_secs * 100.0;
    let cpu_pct_per_gib_s = if gib_per_sec > 0.0 {
        cpu_pct / gib_per_sec
    } else {
        0.0
    };

    ExternalTransferMetric {
        bytes,
        wall_ms: wall_secs * 1000.0,
        mib_per_sec,
        server_cpu_user_ms: user_ms,
        server_cpu_sys_ms: sys_ms,
        server_cpu_ms: total_cpu_ms,
        cpu_pct_per_gib_s,
        verified,
        before,
        after,
    }
}
