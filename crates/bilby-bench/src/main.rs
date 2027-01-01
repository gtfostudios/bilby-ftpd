//! `bilby-bench` — Reproducible benchmark suite for `bilby-ftpd`.
//! Executes all 4 planned workload benchmarks from `BENCHMARKS.md` against a real
//! release `bilby-ftpd` binary with Linux `/proc/<pid>` memory, thread, and CPU sampling.

#![forbid(unsafe_code)]

mod ftps_client;
mod harness;
mod metrics;
mod sftp_client;
mod workloads;

use std::env;
use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::metrics::{
    read_cpu_model, read_kernel_release, read_nofile_soft_limit, read_total_ram_gib,
};
use crate::workloads::{
    measure_idle_baseline, run_concurrency, run_defender_stress, run_metadata_storm, run_streaming,
    ConcurrencyReport, DefenderReport, IdleBaselineReport, MetadataReport, StreamingReport,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Workload {
    All,
    Metadata,
    Streaming,
    Concurrency,
    Defender,
}

struct CliArgs {
    bin_path: PathBuf,
    workload: Workload,
    data_dir: Option<PathBuf>,
    json: bool,
    skip_openssh: bool,
}

#[derive(Debug, Serialize)]
struct HostMeta {
    arch: String,
    os: String,
    kernel: String,
    cpu_model: String,
    logical_cpus: usize,
    ram_gib: f64,
    nofile_soft_limit: Option<u64>,
}

#[derive(Debug, Serialize)]
struct BenchReport {
    host: HostMeta,
    bin_path: String,
    data_dir: String,
    idle_baseline: IdleBaselineReport,
    metadata: Option<MetadataReport>,
    streaming: Option<StreamingReport>,
    concurrency: Option<ConcurrencyReport>,
    defender: Option<DefenderReport>,
}

fn parse_args() -> Result<CliArgs, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "Usage: bilby-bench [--bin <path>] [--workload all|metadata|streaming|concurrency|defender] [--data-dir <path>] [--json] [--skip-openssh]"
        );
        std::process::exit(0);
    }

    let mut bin_path = PathBuf::from("target/release/bilby-ftpd");
    let mut workload = Workload::All;
    let mut data_dir = None;
    let mut json = false;
    let mut skip_openssh = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bin" => {
                i += 1;
                bin_path = PathBuf::from(args.get(i).ok_or("--bin requires a path")?);
            }
            "--workload" => {
                i += 1;
                let v = args.get(i).ok_or("--workload requires a value")?;
                workload = match v.as_str() {
                    "all" => Workload::All,
                    "metadata" => Workload::Metadata,
                    "streaming" => Workload::Streaming,
                    "concurrency" => Workload::Concurrency,
                    "defender" => Workload::Defender,
                    other => return Err(format!("unknown workload '{other}'")),
                };
            }
            "--data-dir" => {
                i += 1;
                data_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--data-dir requires a path")?,
                ));
            }
            "--json" => json = true,
            "--skip-openssh" => skip_openssh = true,
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }

    Ok(CliArgs {
        bin_path,
        workload,
        data_dir,
        json,
        skip_openssh,
    })
}

fn collect_host_meta() -> HostMeta {
    HostMeta {
        arch: env::consts::ARCH.to_owned(),
        os: env::consts::OS.to_owned(),
        kernel: read_kernel_release(),
        cpu_model: read_cpu_model(),
        logical_cpus: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
        ram_gib: read_total_ram_gib(),
        nofile_soft_limit: read_nofile_soft_limit(),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args()?;
    if !args.bin_path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("binary not found: {}", args.bin_path.display()),
        )
        .into());
    }

    let host = collect_host_meta();
    if matches!(args.workload, Workload::All | Workload::Concurrency) {
        if let Some(lim) = host.nofile_soft_limit {
            if lim < 2048 {
                eprintln!(
                    "WARN: soft open-file limit is {lim} (< 2048); 500 concurrent sessions need ~1100+ fds. Run `ulimit -n 65536`."
                );
            }
        }
    }

    let data_dir_ref = args.data_dir.as_deref();
    let dir_label = data_dir_ref
        .map(Path::display)
        .map(|d| d.to_string())
        .unwrap_or_else(|| "temp".to_owned());

    eprintln!("[bilby-bench] Measuring idle baseline...");
    let idle_baseline = measure_idle_baseline(&args.bin_path, data_dir_ref).await?;

    let metadata = if matches!(args.workload, Workload::All | Workload::Metadata) {
        eprintln!("[bilby-bench] Running Workload 1: metadata storm (10,000 ops, 32 clients)...");
        Some(run_metadata_storm(&args.bin_path, data_dir_ref, &dir_label).await?)
    } else {
        None
    };

    let streaming = if matches!(args.workload, Workload::All | Workload::Streaming) {
        eprintln!("[bilby-bench] Running Workload 2: 1 GiB streaming (SFTP + OpenSSH + FTPS TLS 1.3)...");
        Some(run_streaming(&args.bin_path, data_dir_ref, !args.skip_openssh).await?)
    } else {
        None
    };

    let concurrency = if matches!(args.workload, Workload::All | Workload::Concurrency) {
        eprintln!("[bilby-bench] Running Workload 3: 100 & 500 idle authenticated sessions...");
        Some(run_concurrency(&args.bin_path, data_dir_ref).await?)
    } else {
        None
    };

    let defender = if matches!(args.workload, Workload::All | Workload::Defender) {
        eprintln!("[bilby-bench] Running Workload 4: Defender stress (engine + live flood)...");
        Some(run_defender_stress(&args.bin_path, data_dir_ref).await?)
    } else {
        None
    };

    let report = BenchReport {
        host,
        bin_path: args.bin_path.display().to_string(),
        data_dir: dir_label,
        idle_baseline,
        metadata,
        streaming,
        concurrency,
        defender,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_summary(&report);
    }

    Ok(())
}

fn print_summary(r: &BenchReport) {
    println!("=== bilby-bench report ===");
    println!(
        "Host: {} {} | kernel={} | cpu={} ({} threads) | RAM={:.1} GiB | nofile={:?}",
        r.host.os,
        r.host.arch,
        r.host.kernel,
        r.host.cpu_model,
        r.host.logical_cpus,
        r.host.ram_gib,
        r.host.nofile_soft_limit
    );
    println!("Binary: {} ({:.2} MiB)", r.bin_path, r.idle_baseline.binary_size_mib);
    let ib = &r.idle_baseline.snapshot;
    println!(
        "Idle Baseline: VmRSS={:.2} MiB | Pss={:.2} MiB | Private={:.2} MiB | VmHWM={:.2} MiB | VmSize={:.1} MiB | Threads={}",
        ib.vm_rss_kib as f64 / 1024.0,
        ib.pss_kib as f64 / 1024.0,
        ib.private_total_kib() as f64 / 1024.0,
        ib.vm_hwm_kib as f64 / 1024.0,
        ib.vm_size_kib as f64 / 1024.0,
        ib.threads
    );

    if let Some(m) = &r.metadata {
        println!("\n[Workload 1: Metadata Storm ({})]", m.data_dir_label);
        println!(
            "  {} ops ({} clients) in {:.1} ms -> {:.1} ops/s | CPU={} ms | VmHWM={:.2} MiB | Pss={:.2} MiB",
            m.total_ops,
            m.clients,
            m.wall_ms,
            m.ops_per_sec,
            m.server_cpu_ms,
            m.after.vm_hwm_kib as f64 / 1024.0,
            m.after.pss_kib as f64 / 1024.0
        );
        println!("  stat    p50={:.2}ms p95={:.2}ms p99={:.2}ms", m.stat_latency.p50_ms, m.stat_latency.p95_ms, m.stat_latency.p99_ms);
        println!("  readdir p50={:.2}ms p95={:.2}ms p99={:.2}ms", m.readdir_latency.p50_ms, m.readdir_latency.p95_ms, m.readdir_latency.p99_ms);
        println!("  put_4k  p50={:.2}ms p95={:.2}ms p99={:.2}ms", m.put_4k_latency.p50_ms, m.put_4k_latency.p95_ms, m.put_4k_latency.p99_ms);
        println!("  agg     p50={:.2}ms p95={:.2}ms p99={:.2}ms", m.aggregate_latency.p50_ms, m.aggregate_latency.p95_ms, m.aggregate_latency.p99_ms);
    }

    if let Some(s) = &r.streaming {
        println!("\n[Workload 2: 1 GiB Sequential Streaming]");
        println!("  SFTP (64-deep) UL: {:.1} MiB/s ({:.1} ms, CPU={} ms, {:.1}%/GiB/s)", s.sftp_pipelined_upload.mib_per_sec, s.sftp_pipelined_upload.wall_ms, s.sftp_pipelined_upload.server_cpu_ms, s.sftp_pipelined_upload.cpu_pct_per_gib_s);
        println!("  SFTP (64-deep) DL: {:.1} MiB/s ({:.1} ms, CPU={} ms, {:.1}%/GiB/s)", s.sftp_pipelined_download.mib_per_sec, s.sftp_pipelined_download.wall_ms, s.sftp_pipelined_download.server_cpu_ms, s.sftp_pipelined_download.cpu_pct_per_gib_s);
        if let (Some(u), Some(d)) = (&s.openssh_sftp_upload, &s.openssh_sftp_download) {
            println!("  OpenSSH sftp   UL: {:.1} MiB/s ({:.1} ms, CPU={} ms, {:.1}%/GiB/s)", u.mib_per_sec, u.wall_ms, u.server_cpu_ms, u.cpu_pct_per_gib_s);
            println!("  OpenSSH sftp   DL: {:.1} MiB/s ({:.1} ms, CPU={} ms, {:.1}%/GiB/s)", d.mib_per_sec, d.wall_ms, d.server_cpu_ms, d.cpu_pct_per_gib_s);
        }
        println!("  FTPS ({}) UL: {:.1} MiB/s ({:.1} ms, CPU={} ms, {:.1}%/GiB/s)", s.ftps_tls_version, s.ftps_upload.mib_per_sec, s.ftps_upload.wall_ms, s.ftps_upload.server_cpu_ms, s.ftps_upload.cpu_pct_per_gib_s);
        println!("  FTPS ({}) DL: {:.1} MiB/s ({:.1} ms, CPU={} ms, {:.1}%/GiB/s)", s.ftps_tls_version, s.ftps_download.mib_per_sec, s.ftps_download.wall_ms, s.ftps_download.server_cpu_ms, s.ftps_download.cpu_pct_per_gib_s);
        println!("  Peak VmRSS={:.2} MiB | Peak VmHWM={:.2} MiB", s.peak_vm_rss_kib as f64 / 1024.0, s.peak_vm_hwm_kib as f64 / 1024.0);
    }

    if let Some(c) = &r.concurrency {
        println!("\n[Workload 3: Idle Authenticated SFTP Concurrency]");
        println!("  Baseline: Pss={:.2} MiB | VmRSS={:.2} MiB | Threads={}", c.baseline_idle.pss_kib as f64 / 1024.0, c.baseline_idle.vm_rss_kib as f64 / 1024.0, c.baseline_idle.threads);
        println!("  100 conn: Pss={:.2} MiB ({:.1} KiB/conn) | VmRSS={:.2} MiB ({:.1} KiB/conn) | Threads={}", c.tier_100.snapshot.pss_kib as f64 / 1024.0, c.tier_100.pss_delta_kib_per_conn, c.tier_100.snapshot.vm_rss_kib as f64 / 1024.0, c.tier_100.rss_delta_kib_per_conn, c.tier_100.snapshot.threads);
        println!("  500 conn: Pss={:.2} MiB ({:.1} KiB/conn) | VmRSS={:.2} MiB ({:.1} KiB/conn) | Threads={}", c.tier_500.snapshot.pss_kib as f64 / 1024.0, c.tier_500.pss_delta_kib_per_conn, c.tier_500.snapshot.vm_rss_kib as f64 / 1024.0, c.tier_500.rss_delta_kib_per_conn, c.tier_500.snapshot.threads);
        println!("  Probe @500 stat  p50={:.2}ms p95={:.2}ms p99={:.2}ms", c.probe_stat_under_500.p50_ms, c.probe_stat_under_500.p95_ms, c.probe_stat_under_500.p99_ms);
        println!("  Probe @500 put4k p50={:.2}ms p95={:.2}ms p99={:.2}ms", c.probe_put_4k_under_500.p50_ms, c.probe_put_4k_under_500.p95_ms, c.probe_put_4k_under_500.p99_ms);
    }

    if let Some(d) = &r.defender {
        println!("\n[Workload 4: Defender Rotating-IP Stress]");
        let e = &d.engine;
        println!("  Engine sustained: {} events -> {:.0} ops/s | tracked={}/{} | valid is_banned p50={}us p99={}us", e.sustained_events, e.sustained_ops_per_sec, e.sustained_tracked_count, e.max_tracked_ips, e.sustained_valid_ip_check_us.p50_us, e.sustained_valid_ip_check_us.p99_us);
        println!("  Engine burst:     {} events -> {:.0} ops/s | tracked={}/{} | valid is_banned p50={}us p99={}us | RSS delta={} KiB", e.burst_events, e.burst_ops_per_sec, e.burst_tracked_count, e.max_tracked_ips, e.burst_valid_ip_check_us.p50_us, e.burst_valid_ip_check_us.p99_us, e.rss_delta_kib);
        let l = &d.live_daemon;
        println!("  Live flood:       {} bad-auth (FTPS={}, SFTP={}) -> {:.1}/s | VmRSS={:.2} MiB | VmHWM={:.2} MiB", l.flood_attempts_completed, l.flood_ftps_attempts, l.flood_sftp_attempts, l.flood_attempts_per_sec, l.server_after.vm_rss_kib as f64 / 1024.0, l.server_after.vm_hwm_kib as f64 / 1024.0);
        println!("  Valid stat base:  p50={:.2}ms p95={:.2}ms p99={:.2}ms", l.baseline_stat_500.p50_ms, l.baseline_stat_500.p95_ms, l.baseline_stat_500.p99_ms);
        println!("  Valid stat flood: p50={:.2}ms p95={:.2}ms p99={:.2}ms", l.flood_stat_500.p50_ms, l.flood_stat_500.p95_ms, l.flood_stat_500.p99_ms);
    }
}
