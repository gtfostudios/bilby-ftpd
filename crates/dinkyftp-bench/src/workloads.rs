//! All 4 Planned Workload Benchmarks from `BENCHMARKS.md` plus idle baseline footprint.

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dinkyftp_defender::{Defender, DefenderPolicy};
use dinkyftp_net::cidr::CidrSet;
use serde::Serialize;

use crate::ftps_client::{build_ftps_connector, FtpsClient};
use crate::harness::{DaemonInstance, BENCH_PASS, BENCH_USER};
use crate::metrics::{file_size_bytes, sample_self, LatencyMs, LatencyUs, ProcSnapshot};
use crate::sftp_client::{fill_deterministic_chunk, SftpClient};

pub const ONE_GIB: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct IdleBaselineReport {
    pub binary_size_bytes: u64,
    pub binary_size_mib: f64,
    pub snapshot: ProcSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetadataReport {
    pub data_dir_label: String,
    pub total_ops: usize,
    pub clients: usize,
    pub stat_ops: usize,
    pub readdir_ops: usize,
    pub put_4k_ops: usize,
    pub wall_ms: f64,
    pub ops_per_sec: f64,
    pub stat_latency: LatencyMs,
    pub readdir_latency: LatencyMs,
    pub put_4k_latency: LatencyMs,
    pub aggregate_latency: LatencyMs,
    pub server_cpu_ms: u64,
    pub before: ProcSnapshot,
    pub after: ProcSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct TransferMetric {
    pub bytes: u64,
    pub wall_ms: f64,
    pub mib_per_sec: f64,
    pub server_cpu_ms: u64,
    pub cpu_pct_per_gib_s: f64,
    pub after: ProcSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct StreamingReport {
    pub payload_bytes: u64,
    pub sftp_pipelined_upload: TransferMetric,
    pub sftp_pipelined_download: TransferMetric,
    pub ftps_tls_version: String,
    pub ftps_upload: TransferMetric,
    pub ftps_download: TransferMetric,
    pub openssh_sftp_upload: Option<TransferMetric>,
    pub openssh_sftp_download: Option<TransferMetric>,
    pub peak_vm_rss_kib: u64,
    pub peak_vm_hwm_kib: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConcurrencyTier {
    pub sessions: usize,
    pub snapshot: ProcSnapshot,
    pub pss_delta_kib_per_conn: f64,
    pub rss_delta_kib_per_conn: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConcurrencyReport {
    pub baseline_idle: ProcSnapshot,
    pub tier_100: ConcurrencyTier,
    pub tier_500: ConcurrencyTier,
    pub probe_stat_under_500: LatencyMs,
    pub probe_put_4k_under_500: LatencyMs,
}

#[derive(Debug, Clone, Serialize)]
pub struct DefenderEngineReport {
    pub max_tracked_ips: usize,
    pub sustained_target_ops_s: u64,
    pub sustained_events: usize,
    pub sustained_wall_ms: f64,
    pub sustained_ops_per_sec: f64,
    pub sustained_tracked_count: usize,
    pub sustained_valid_ip_check_us: LatencyUs,
    pub burst_events: usize,
    pub burst_wall_ms: f64,
    pub burst_ops_per_sec: f64,
    pub burst_tracked_count: usize,
    pub burst_valid_ip_check_us: LatencyUs,
    pub rss_before_kib: u64,
    pub rss_after_kib: u64,
    pub rss_delta_kib: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DefenderLiveReport {
    pub baseline_stat_500: LatencyMs,
    pub flood_stat_500: LatencyMs,
    pub flood_attempts_completed: u64,
    pub flood_ftps_attempts: u64,
    pub flood_sftp_attempts: u64,
    pub flood_wall_ms: f64,
    pub flood_attempts_per_sec: f64,
    pub server_before: ProcSnapshot,
    pub server_after: ProcSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct DefenderReport {
    pub engine: DefenderEngineReport,
    pub live_daemon: DefenderLiveReport,
}

/// Measure stripped release binary size and idle baseline footprint.
pub async fn measure_idle_baseline(
    bin_path: &Path,
    data_dir: Option<&Path>,
) -> io::Result<IdleBaselineReport> {
    let daemon = DaemonInstance::spawn(bin_path, data_dir, "idle")?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let snapshot = daemon.snapshot();
    let binary_size_bytes = file_size_bytes(bin_path);
    Ok(IdleBaselineReport {
        binary_size_bytes,
        binary_size_mib: (binary_size_bytes as f64) / (1024.0 * 1024.0),
        snapshot,
    })
}

/// Workload 1: 10,000 SFTP ops (4,000 stat + 2,000 readdir + 4,000 4 KiB put) across 32 clients.
pub async fn run_metadata_storm(
    bin_path: &Path,
    data_dir: Option<&Path>,
    label: &str,
) -> io::Result<MetadataReport> {
    let safe_label = label.trim_matches('/').replace('/', "-");
    let daemon = DaemonInstance::spawn(bin_path, data_dir, &format!("meta-{safe_label}"))?;

    // 1. Pre-seed 64 small files so `stat` and `readdir` inspect realistic directory entries.
    fs::create_dir_all(daemon.home_dir.join("seed"))?;
    let payload_4k = vec![0xA5u8; 4096];
    for i in 0..64 {
        fs::write(daemon.home_dir.join("seed").join(format!("f{i:03}.bin")), &payload_4k)?;
    }

    // 2. Open 32 concurrent authenticated SFTP clients before starting the timed storm.
    let num_clients = 32usize;
    let mut clients = Vec::with_capacity(num_clients);
    for _ in 0..num_clients {
        let c = SftpClient::connect_pubkey(
            daemon.sftp_addr,
            BENCH_USER,
            Arc::clone(&daemon.client_key),
        )
        .await?;
        clients.push(c);
    }

    let before = daemon.snapshot();
    let wall_start = Instant::now();

    // 3. Dispatch exact 4,000 stat + 2,000 readdir + 4,000 4 KiB put across 32 tasks.
    let mut tasks = Vec::with_capacity(num_clients);
    for (idx, mut client) in clients.into_iter().enumerate() {
        let n_stat = 125usize; // 32 * 125 = 4,000
        let n_readdir = if idx < 16 { 63usize } else { 62usize }; // 16*63 + 16*62 = 2,000
        let n_put = 125usize; // 32 * 125 = 4,000
        let data = payload_4k.clone();
        tasks.push(tokio::spawn(async move {
            let mut stat_d = Vec::with_capacity(n_stat);
            let mut readdir_d = Vec::with_capacity(n_readdir);
            let mut put_d = Vec::with_capacity(n_put);

            for i in 0..n_stat {
                let target = format!("/seed/f{:03}.bin", (idx + i) % 64);
                let t0 = Instant::now();
                client.stat(&target).await?;
                stat_d.push(t0.elapsed());
            }
            for _ in 0..n_readdir {
                let t0 = Instant::now();
                let _cnt = client.readdir_count("/seed").await?;
                readdir_d.push(t0.elapsed());
            }
            for i in 0..n_put {
                let target = format!("/put_c{idx:02}_{i:03}.bin");
                let t0 = Instant::now();
                client.put_bytes(&target, &data).await?;
                put_d.push(t0.elapsed());
            }
            Ok::<_, io::Error>((stat_d, readdir_d, put_d))
        }));
    }

    let mut all_stat = Vec::with_capacity(4000);
    let mut all_readdir = Vec::with_capacity(2000);
    let mut all_put = Vec::with_capacity(4000);
    for t in tasks {
        let (s, r, p) = t
            .await
            .map_err(|e| io::Error::other(format!("meta task join: {e}")))??;
        all_stat.extend(s);
        all_readdir.extend(r);
        all_put.extend(p);
    }

    let wall = wall_start.elapsed();
    let after = daemon.snapshot();

    let mut agg = Vec::with_capacity(10_000);
    agg.extend_from_slice(&all_stat);
    agg.extend_from_slice(&all_readdir);
    agg.extend_from_slice(&all_put);
    let total_ops = agg.len();
    let wall_ms = wall.as_secs_f64() * 1000.0;

    Ok(MetadataReport {
        data_dir_label: label.to_owned(),
        total_ops,
        clients: num_clients,
        stat_ops: all_stat.len(),
        readdir_ops: all_readdir.len(),
        put_4k_ops: all_put.len(),
        wall_ms,
        ops_per_sec: (total_ops as f64) / wall.as_secs_f64(),
        stat_latency: LatencyMs::from_durations(&all_stat),
        readdir_latency: LatencyMs::from_durations(&all_readdir),
        put_4k_latency: LatencyMs::from_durations(&all_put),
        aggregate_latency: LatencyMs::from_durations(&agg),
        server_cpu_ms: after.cpu_total_ms().saturating_sub(before.cpu_total_ms()),
        before,
        after,
    })
}

/// Workload 2: 1 GiB sequential upload & download over pipelined SFTP, OpenSSH `sftp`,
/// and Explicit FTPS TLS 1.3.
pub async fn run_streaming(
    bin_path: &Path,
    data_dir: Option<&Path>,
    run_openssh_crosscheck: bool,
) -> io::Result<StreamingReport> {
    let daemon = DaemonInstance::spawn(bin_path, data_dir, "streaming")?;
    let mut peak_rss = 0u64;
    let mut peak_hwm = 0u64;

    let track_peak = |snap: &ProcSnapshot, rss: &mut u64, hwm: &mut u64| {
        *rss = (*rss).max(snap.vm_rss_kib);
        *hwm = (*hwm).max(snap.vm_hwm_kib);
    };

    // 1. SFTP 64-deep × 255 KiB pipelined 1 GiB upload & download
    let mut sftp = SftpClient::connect_pubkey(
        daemon.sftp_addr,
        BENCH_USER,
        Arc::clone(&daemon.client_key),
    )
    .await?;

    let b = daemon.snapshot();
    let t0 = Instant::now();
    eprintln!("[streaming] sftp 64-deep UL starting...");
    let up_bytes = sftp.upload_pipelined_deterministic("/stream_sftp.bin", ONE_GIB).await?;
    let wall = t0.elapsed();
    eprintln!("[streaming] sftp 64-deep UL done: {:.1} ms ({:.1} MiB/s)", wall.as_secs_f64() * 1000.0, (up_bytes as f64 / 1048576.0) / wall.as_secs_f64());
    let a = daemon.snapshot();
    track_peak(&a, &mut peak_rss, &mut peak_hwm);
    let sftp_pipelined_upload = build_transfer_metric(up_bytes, wall, &b, &a);

    let b = daemon.snapshot();
    let t0 = Instant::now();
    eprintln!("[streaming] sftp 64-deep DL starting...");
    let dl_bytes = sftp.download_pipelined_verify("/stream_sftp.bin", ONE_GIB).await?;
    let wall = t0.elapsed();
    eprintln!("[streaming] sftp 64-deep DL done: {:.1} ms ({:.1} MiB/s)", wall.as_secs_f64() * 1000.0, (dl_bytes as f64 / 1048576.0) / wall.as_secs_f64());
    let a = daemon.snapshot();
    track_peak(&a, &mut peak_rss, &mut peak_hwm);
    let sftp_pipelined_download = build_transfer_metric(dl_bytes, wall, &b, &a);
    drop(sftp);

    // 2. OpenSSH `sftp` 1 GiB upload & download cross-check against the same running server
    let (openssh_sftp_upload, openssh_sftp_download) = if run_openssh_crosscheck {
        let local_src = daemon.root_dir.join("openssh_src.bin");
        let local_dst = daemon.root_dir.join("openssh_dst.bin");
        eprintln!("[streaming] writing 1 GiB openssh_src.bin...");
        write_deterministic_file(&local_src, ONE_GIB)?;

        let b = daemon.snapshot();
        let t0 = Instant::now();
        eprintln!("[streaming] openssh sftp UL starting...");
        run_openssh_sftp_batch(
            &daemon,
            &format!("put {} /stream_openssh.bin\nbye\n", local_src.display()),
        )?;
        let wall = t0.elapsed();
        eprintln!("[streaming] openssh sftp UL done: {:.1} ms", wall.as_secs_f64() * 1000.0);
        let a = daemon.snapshot();
        track_peak(&a, &mut peak_rss, &mut peak_hwm);
        let up_size = fs::metadata(daemon.home_dir.join("stream_openssh.bin"))?.len();
        if up_size != ONE_GIB {
            return Err(io::Error::other(format!("openssh upload size {up_size} != {ONE_GIB}")));
        }
        let up = build_transfer_metric(up_size, wall, &b, &a);

        let b = daemon.snapshot();
        let t0 = Instant::now();
        eprintln!("[streaming] openssh sftp DL starting...");
        run_openssh_sftp_batch(
            &daemon,
            &format!("get /stream_openssh.bin {}\nbye\n", local_dst.display()),
        )?;
        let wall = t0.elapsed();
        eprintln!("[streaming] openssh sftp DL done: {:.1} ms", wall.as_secs_f64() * 1000.0);
        let a = daemon.snapshot();
        track_peak(&a, &mut peak_rss, &mut peak_hwm);
        let dl_size = fs::metadata(&local_dst)?.len();
        if dl_size != ONE_GIB {
            return Err(io::Error::other(format!("openssh download size {dl_size} != {ONE_GIB}")));
        }
        verify_deterministic_file(&local_dst, ONE_GIB)?;
        let dl = build_transfer_metric(dl_size, wall, &b, &a);

        let _ = fs::remove_file(&local_src);
        let _ = fs::remove_file(&local_dst);
        let _ = fs::remove_file(daemon.home_dir.join("stream_openssh.bin"));
        (Some(up), Some(dl))
    } else {
        (None, None)
    };
    let _ = fs::remove_file(daemon.home_dir.join("stream_sftp.bin"));

    // 3. Explicit FTPS TLS 1.3 1 GiB upload & download via real tokio-rustls client
    let connector = build_ftps_connector(&daemon.tls_ca_path)?;
    let mut ftps = FtpsClient::connect_and_login(daemon.ftps_addr, connector, BENCH_USER, BENCH_PASS).await?;
    let ftps_tls_version = ftps.tls_version().to_owned();

    let b = daemon.snapshot();
    let t0 = Instant::now();
    eprintln!("[streaming] ftps ({ftps_tls_version}) UL starting...");
    let fup_bytes = ftps.upload_deterministic("/stream_ftps.bin", ONE_GIB).await?;
    let wall = t0.elapsed();
    eprintln!("[streaming] ftps UL done: {:.1} ms", wall.as_secs_f64() * 1000.0);
    let a = daemon.snapshot();
    track_peak(&a, &mut peak_rss, &mut peak_hwm);
    let ftps_upload = build_transfer_metric(fup_bytes, wall, &b, &a);

    let b = daemon.snapshot();
    let t0 = Instant::now();
    eprintln!("[streaming] ftps ({ftps_tls_version}) DL starting...");
    let fdl_bytes = ftps.download_verify("/stream_ftps.bin", ONE_GIB).await?;
    let wall = t0.elapsed();
    eprintln!("[streaming] ftps DL done: {:.1} ms", wall.as_secs_f64() * 1000.0);
    let a = daemon.snapshot();
    track_peak(&a, &mut peak_rss, &mut peak_hwm);
    let ftps_download = build_transfer_metric(fdl_bytes, wall, &b, &a);
    let _ = ftps.quit().await;

    Ok(StreamingReport {
        payload_bytes: ONE_GIB,
        sftp_pipelined_upload,
        sftp_pipelined_download,
        ftps_tls_version,
        ftps_upload,
        ftps_download,
        openssh_sftp_upload,
        openssh_sftp_download,
        peak_vm_rss_kib: peak_rss,
        peak_vm_hwm_kib: peak_hwm,
    })
}

/// Workload 3: 100 & 500 idle authenticated SFTP sessions + live probe under 500 sessions.
pub async fn run_concurrency(bin_path: &Path, data_dir: Option<&Path>) -> io::Result<ConcurrencyReport> {
    let daemon = DaemonInstance::spawn(bin_path, data_dir, "concurrency")?;
    fs::write(daemon.home_dir.join("probe.bin"), vec![0x5Au8; 4096])?;

    tokio::time::sleep(Duration::from_millis(300)).await;
    let baseline_idle = daemon.snapshot();

    let mut sessions = Vec::with_capacity(500);
    // Open first 100 authenticated SFTP sessions in batches of 20 to avoid handshake bursts.
    open_sftp_batch(&daemon, &mut sessions, 100).await?;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let snap_100 = daemon.snapshot();
    let tier_100 = ConcurrencyTier {
        sessions: sessions.len(),
        pss_delta_kib_per_conn: (snap_100.pss_kib as f64 - baseline_idle.pss_kib as f64) / 100.0,
        rss_delta_kib_per_conn: (snap_100.vm_rss_kib as f64 - baseline_idle.vm_rss_kib as f64) / 100.0,
        snapshot: snap_100,
    };

    // Open remaining 400 sessions (total 500 simultaneous authenticated SFTP sessions).
    open_sftp_batch(&daemon, &mut sessions, 400).await?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let snap_500 = daemon.snapshot();
    let tier_500 = ConcurrencyTier {
        sessions: sessions.len(),
        pss_delta_kib_per_conn: (snap_500.pss_kib as f64 - baseline_idle.pss_kib as f64) / 500.0,
        rss_delta_kib_per_conn: (snap_500.vm_rss_kib as f64 - baseline_idle.vm_rss_kib as f64) / 500.0,
        snapshot: snap_500,
    };

    // Run live probe client (100 stat + 20 4 KiB put) while all 500 sessions stay open.
    let mut probe = SftpClient::connect_pubkey(
        daemon.sftp_addr,
        BENCH_USER,
        Arc::clone(&daemon.client_key),
    )
    .await?;
    let mut stat_d = Vec::with_capacity(100);
    for _ in 0..100 {
        let t0 = Instant::now();
        probe.stat("/probe.bin").await?;
        stat_d.push(t0.elapsed());
    }
    let payload_4k = vec![0x33u8; 4096];
    let mut put_d = Vec::with_capacity(20);
    for i in 0..20 {
        let t0 = Instant::now();
        probe.put_bytes(&format!("/probe_put_{i:02}.bin"), &payload_4k).await?;
        put_d.push(t0.elapsed());
    }

    drop(probe);
    drop(sessions);

    Ok(ConcurrencyReport {
        baseline_idle,
        tier_100,
        tier_500,
        probe_stat_under_500: LatencyMs::from_durations(&stat_d),
        probe_put_4k_under_500: LatencyMs::from_durations(&put_d),
    })
}

/// Workload 4: Two-layer Defender stress (direct engine O(1) bound + live daemon under flood).
pub async fn run_defender_stress(bin_path: &Path, data_dir: Option<&Path>) -> io::Result<DefenderReport> {
    let engine = run_defender_engine_stress();
    let live_daemon = run_defender_live_flood(bin_path, data_dir).await?;
    Ok(DefenderReport {
        engine,
        live_daemon,
    })
}

fn run_defender_engine_stress() -> DefenderEngineReport {
    let max_tracked_ips = 16_384usize;
    let defender = Arc::new(Defender::new(DefenderPolicy {
        ban_threshold: 5,
        observation_window: Duration::from_secs(900),
        base_ban_duration: Duration::from_secs(1800),
        max_tracked_ips,
        exempt: CidrSet::new(),
        ..Default::default()
    }));
    let valid_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    let rss_before_kib = sample_self().map(|s| s.vm_rss_kib).unwrap_or(0);

    // (a1) Sustained paced >= 5,000/s rotating public IPv4/IPv6 flood (25,000 events at 5,500/s)
    let sustained_events = 25_000usize;
    let sustained_target = 5_500u64;
    let (sustained_wall, sustained_lat) = run_engine_phase(&defender, valid_ip, sustained_events, 0, Some(sustained_target));
    let sustained_tracked_count = defender.tracked_count();

    // (a2) Unthrottled max-rate rotating public IPv4/IPv6 flood (100,000 events)
    let burst_events = 100_000usize;
    let (burst_wall, burst_lat) = run_engine_phase(&defender, valid_ip, burst_events, 25_000, None);
    let burst_tracked_count = defender.tracked_count();

    let rss_after_kib = sample_self().map(|s| s.vm_rss_kib).unwrap_or(0);

    DefenderEngineReport {
        max_tracked_ips,
        sustained_target_ops_s: sustained_target,
        sustained_events,
        sustained_wall_ms: sustained_wall.as_secs_f64() * 1000.0,
        sustained_ops_per_sec: (sustained_events as f64) / sustained_wall.as_secs_f64(),
        sustained_tracked_count,
        sustained_valid_ip_check_us: sustained_lat,
        burst_events,
        burst_wall_ms: burst_wall.as_secs_f64() * 1000.0,
        burst_ops_per_sec: (burst_events as f64) / burst_wall.as_secs_f64(),
        burst_tracked_count,
        burst_valid_ip_check_us: burst_lat,
        rss_before_kib,
        rss_after_kib,
        rss_delta_kib: rss_after_kib as i64 - rss_before_kib as i64,
    }
}

fn run_engine_phase(
    defender: &Arc<Defender>,
    valid_ip: IpAddr,
    events: usize,
    offset: usize,
    pace_ops_s: Option<u64>,
) -> (Duration, LatencyUs) {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_reader = Arc::clone(&stop);
    let def_reader = Arc::clone(defender);

    let reader_handle = std::thread::spawn(move || {
        let mut samples = Vec::with_capacity(16_384);
        while !stop_reader.load(Ordering::Relaxed) {
            let t0 = Instant::now();
            let banned = def_reader.is_banned(valid_ip);
            let dt = t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
            debug_assert!(!banned);
            if samples.len() < 100_000 {
                samples.push(dt);
            }
        }
        samples
    });

    let t0 = Instant::now();
    for i in 0..events {
        let idx = (offset + i) as u32;
        let ip = rotating_public_ip(idx);
        let _ = defender.record_violation(ip, 1);
        if let Some(target_rate) = pace_ops_s {
            if i % 64 == 63 {
                let expected = Duration::from_secs_f64(((i + 1) as f64) / (target_rate as f64));
                let elapsed = t0.elapsed();
                if expected > elapsed {
                    std::thread::sleep(expected - elapsed);
                }
            }
        }
    }
    let wall = t0.elapsed();
    stop.store(true, Ordering::Relaxed);
    let samples = reader_handle.join().unwrap_or_default();
    (wall, LatencyUs::from_nanos(&samples))
}

/// Deterministic public IPv4/IPv6 generator avoiding reserved/private/loopback ranges.
fn rotating_public_ip(i: u32) -> IpAddr {
    if i % 4 == 0 {
        let b = (i >> 16) as u16;
        let c = (i & 0xFFFF) as u16;
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1000, b, 0, 0, 1, c))
    } else {
        // 11.x.y.z .. 180.x.y.z (public unicast, avoids 10/8, 127/8, 172.16/12, 192.168/16)
        let first = 11 + ((i >> 16) % 150) as u8;
        let second = ((i >> 8) & 0xFF) as u8;
        let third = (i & 0xFF) as u8;
        let fourth = 1 + ((i.wrapping_mul(37)) % 253) as u8;
        IpAddr::V4(Ipv4Addr::new(first, second, third, fourth))
    }
}

async fn run_defender_live_flood(
    bin_path: &Path,
    data_dir: Option<&Path>,
) -> io::Result<DefenderLiveReport> {
    let daemon = DaemonInstance::spawn(bin_path, data_dir, "defender")?;
    fs::write(daemon.home_dir.join("probe.bin"), vec![0x77u8; 4096])?;

    let mut valid = SftpClient::connect_pubkey(
        daemon.sftp_addr,
        BENCH_USER,
        Arc::clone(&daemon.client_key),
    )
    .await?;

    // Baseline: 500 stat probes on valid authenticated SFTP session.
    let mut base_d = Vec::with_capacity(500);
    for _ in 0..500 {
        let t0 = Instant::now();
        valid.stat("/probe.bin").await?;
        base_d.push(t0.elapsed());
    }
    let server_before = daemon.snapshot();

    // Launch concurrent FTPS bad-auth (16 workers) + SFTP bad-auth (16 workers) flooders.
    // Valid probe runs on loopback (exempt by default in DefenderPolicy::default()).
    let stop = Arc::new(AtomicBool::new(false));
    let ftps_count = Arc::new(AtomicU64::new(0));
    let sftp_count = Arc::new(AtomicU64::new(0));
    let connector = build_ftps_connector(&daemon.tls_ca_path)?;
    let mut flood_tasks = Vec::with_capacity(32);

    for w in 0..16usize {
        let stop_f = Arc::clone(&stop);
        let cnt_f = Arc::clone(&ftps_count);
        let conn = connector.clone();
        let addr = daemon.ftps_addr;
        flood_tasks.push(tokio::spawn(async move {
            let mut n = 0u64;
            while !stop_f.load(Ordering::Relaxed) {
                let user = format!("bad_ftp_{w}_{n}");
                if FtpsClient::try_bad_login(addr, conn.clone(), &user, "wrong").await.is_ok() {
                    cnt_f.fetch_add(1, Ordering::Relaxed);
                }
                n += 1;
            }
        }));
    }

    for w in 0..16usize {
        let stop_s = Arc::clone(&stop);
        let cnt_s = Arc::clone(&sftp_count);
        let addr = daemon.sftp_addr;
        flood_tasks.push(tokio::spawn(async move {
            let mut n = 0u64;
            while !stop_s.load(Ordering::Relaxed) {
                let user = format!("bad_ssh_{w}_{n}");
                if SftpClient::try_bad_password_auth(addr, &user, "wrong").await.is_ok() {
                    cnt_s.fetch_add(1, Ordering::Relaxed);
                }
                n += 1;
            }
        }));
    }

    // Brief ramp-up so flooders are actively hitting the daemon during the probe window.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let t_flood = Instant::now();
    let mut flood_d = Vec::with_capacity(500);
    for _ in 0..500 {
        let t0 = Instant::now();
        valid.stat("/probe.bin").await?;
        flood_d.push(t0.elapsed());
    }
    let flood_wall = t_flood.elapsed();
    stop.store(true, Ordering::Relaxed);

    for t in flood_tasks {
        let _ = tokio::time::timeout(Duration::from_secs(3), t).await;
    }

    let server_after = daemon.snapshot();
    let fc = ftps_count.load(Ordering::Relaxed);
    let sc = sftp_count.load(Ordering::Relaxed);
    let total = fc + sc;
    let wall_ms = flood_wall.as_secs_f64() * 1000.0;

    Ok(DefenderLiveReport {
        baseline_stat_500: LatencyMs::from_durations(&base_d),
        flood_stat_500: LatencyMs::from_durations(&flood_d),
        flood_attempts_completed: total,
        flood_ftps_attempts: fc,
        flood_sftp_attempts: sc,
        flood_wall_ms: wall_ms,
        flood_attempts_per_sec: (total as f64) / flood_wall.as_secs_f64(),
        server_before,
        server_after,
    })
}

async fn open_sftp_batch(
    daemon: &DaemonInstance,
    out: &mut Vec<SftpClient>,
    count: usize,
) -> io::Result<()> {
    let mut remaining = count;
    while remaining > 0 {
        let batch = remaining.min(20);
        let mut futs = Vec::with_capacity(batch);
        for _ in 0..batch {
            let addr = daemon.sftp_addr;
            let key = Arc::clone(&daemon.client_key);
            futs.push(tokio::spawn(async move {
                SftpClient::connect_pubkey(addr, BENCH_USER, key).await
            }));
        }
        for f in futs {
            let c = f
                .await
                .map_err(|e| io::Error::other(format!("concurrency connect join: {e}")))??;
            out.push(c);
        }
        remaining -= batch;
    }
    Ok(())
}

fn build_transfer_metric(
    bytes: u64,
    wall: Duration,
    before: &ProcSnapshot,
    after: &ProcSnapshot,
) -> TransferMetric {
    let secs = wall.as_secs_f64().max(1e-9);
    let mib = (bytes as f64) / (1024.0 * 1024.0);
    let gib = (bytes as f64) / (1024.0 * 1024.0 * 1024.0);
    let cpu_ms = after.cpu_total_ms().saturating_sub(before.cpu_total_ms());
    let cpu_secs = (cpu_ms as f64) / 1000.0;
    TransferMetric {
        bytes,
        wall_ms: secs * 1000.0,
        mib_per_sec: mib / secs,
        server_cpu_ms: cpu_ms,
        // CPU % per GiB/s == (cpu_secs / wall_secs * 100) / (gib / wall_secs) == cpu_secs / gib * 100
        cpu_pct_per_gib_s: (cpu_secs / gib) * 100.0,
        after: after.clone(),
    }
}

fn run_openssh_sftp_batch(daemon: &DaemonInstance, batch_cmds: &str) -> io::Result<()> {
    let batch_path = daemon.root_dir.join("sftp_batch.txt");
    fs::write(&batch_path, batch_cmds)?;
    let out = Command::new("sftp")
        .args([
            "-q",
            "-P",
            &daemon.sftp_addr.port().to_string(),
            "-i",
        ])
        .arg(&daemon.client_key_path)
        .args([
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "IdentitiesOnly=yes",
            "-b",
        ])
        .arg(&batch_path)
        .arg(format!("{BENCH_USER}@127.0.0.1"))
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "openssh sftp failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

fn write_deterministic_file(path: &Path, total_bytes: u64) -> io::Result<()> {
    use std::io::Write;
    let mut f = io::BufWriter::with_capacity(1024 * 1024, fs::File::create(path)?);
    let mut chunk = vec![0u8; 256 * 1024];
    let mut offset = 0u64;
    while offset < total_bytes {
        let len = (total_bytes - offset).min(chunk.len() as u64) as usize;
        fill_deterministic_chunk(&mut chunk[..len], offset);
        f.write_all(&chunk[..len])?;
        offset += len as u64;
    }
    f.flush()
}

fn verify_deterministic_file(path: &Path, total_bytes: u64) -> io::Result<()> {
    use std::io::Read;
    let mut f = io::BufReader::with_capacity(1024 * 1024, fs::File::open(path)?);
    let mut buf = vec![0u8; 256 * 1024];
    let mut verify = vec![0u8; 256 * 1024];
    let mut offset = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        fill_deterministic_chunk(&mut verify[..n], offset);
        if buf[..n] != verify[..n] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("openssh file integrity mismatch at offset {offset}"),
            ));
        }
        offset += n as u64;
    }
    if offset != total_bytes {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("openssh file size mismatch {offset} != {total_bytes}"),
        ));
    }
    Ok(())
}
