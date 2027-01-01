//! Linux `/proc/<pid>` resource metrics sampler and latency summary helpers.
//! Pure safe Rust — reads `smaps_rollup`, `status`, `stat`, and `/proc/self/limits`.

use std::fs;
use std::path::Path;
use std::time::Duration;

use bilby_math::stats::LatencySummary;
use serde::Serialize;

/// Point-in-time Linux process memory, thread, and CPU snapshot.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ProcSnapshot {
    pub pid: u32,
    pub vm_rss_kib: u64,
    pub vm_hwm_kib: u64,
    pub vm_size_kib: u64,
    pub pss_kib: u64,
    pub rss_rollup_kib: u64,
    pub private_clean_kib: u64,
    pub private_dirty_kib: u64,
    pub swap_pss_kib: u64,
    pub threads: u32,
    pub cpu_user_ms: u64,
    pub cpu_sys_ms: u64,
}

impl ProcSnapshot {
    /// Total CPU time (user + system) in milliseconds.
    #[must_use]
    pub const fn cpu_total_ms(&self) -> u64 {
        self.cpu_user_ms.saturating_add(self.cpu_sys_ms)
    }

    /// Private memory approximation (`Private_Clean + Private_Dirty + SwapPss`) in KiB.
    #[must_use]
    pub const fn private_total_kib(&self) -> u64 {
        self.private_clean_kib
            .saturating_add(self.private_dirty_kib)
            .saturating_add(self.swap_pss_kib)
    }
}

/// Sample `/proc/<pid>` metrics for a live Linux process.
pub fn sample_proc(pid: u32) -> Option<ProcSnapshot> {
    let base = format!("/proc/{pid}");
    let status = fs::read_to_string(format!("{base}/status")).ok()?;
    let stat = fs::read_to_string(format!("{base}/stat")).ok()?;
    let smaps = fs::read_to_string(format!("{base}/smaps_rollup")).ok();

    let mut snap = ProcSnapshot {
        pid,
        ..Default::default()
    };

    for line in status.lines() {
        if let Some(v) = parse_kib_field(line, "VmRSS:") {
            snap.vm_rss_kib = v;
        } else if let Some(v) = parse_kib_field(line, "VmHWM:") {
            snap.vm_hwm_kib = v;
        } else if let Some(v) = parse_kib_field(line, "VmSize:") {
            snap.vm_size_kib = v;
        } else if let Some(v) = line.strip_prefix("Threads:") {
            snap.threads = v.trim().parse().unwrap_or(0);
        }
    }

    if let Some(rollup) = smaps {
        for line in rollup.lines() {
            if let Some(v) = parse_kib_field(line, "Pss:") {
                snap.pss_kib = v;
            } else if let Some(v) = parse_kib_field(line, "Rss:") {
                snap.rss_rollup_kib = v;
            } else if let Some(v) = parse_kib_field(line, "Private_Clean:") {
                snap.private_clean_kib = v;
            } else if let Some(v) = parse_kib_field(line, "Private_Dirty:") {
                snap.private_dirty_kib = v;
            } else if let Some(v) = parse_kib_field(line, "SwapPss:") {
                snap.swap_pss_kib = v;
            }
        }
    }

    // Parse utime (field 14) and stime (field 15) after the final ')' of comm.
    if let Some(rparen) = stat.rfind(')') {
        let rest: Vec<&str> = stat[rparen + 1..].split_whitespace().collect();
        // After ')': index 0 is state (field 3), so utime (14) -> 11, stime (15) -> 12.
        if rest.len() > 12 {
            let utime_ticks: u64 = rest[11].parse().unwrap_or(0);
            let stime_ticks: u64 = rest[12].parse().unwrap_or(0);
            // Linux x86_64/aarch64 USER_HZ is universally 100 ticks/sec (10 ms/tick).
            snap.cpu_user_ms = utime_ticks.saturating_mul(10);
            snap.cpu_sys_ms = stime_ticks.saturating_mul(10);
        }
    }

    Some(snap)
}

/// Sample the current benchmark process itself.
pub fn sample_self() -> Option<ProcSnapshot> {
    sample_proc(std::process::id())
}

/// Aggregated Linux process-tree metrics (parent + all descendant workers).
/// Captures both live child CPU (`utime` + `stime`) and already-reaped child CPU
/// (`cutime` + `cstime` on the root process) so fork-per-connection servers are measured accurately.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ProcTreeSnapshot {
    pub root_pid: u32,
    pub process_count: usize,
    pub smaps_readable_count: usize,
    pub vm_rss_kib: u64,
    pub vm_hwm_kib: u64,
    pub vm_size_kib: u64,
    pub pss_kib: u64,
    pub private_clean_kib: u64,
    pub private_dirty_kib: u64,
    pub swap_pss_kib: u64,
    pub threads: u32,
    pub cpu_user_ms: u64,
    pub cpu_sys_ms: u64,
}

impl ProcTreeSnapshot {
    /// Private memory approximation (`Private_Clean + Private_Dirty + SwapPss`) in KiB.
    #[must_use]
    pub const fn private_total_kib(&self) -> u64 {
        self.private_clean_kib
            .saturating_add(self.private_dirty_kib)
            .saturating_add(self.swap_pss_kib)
    }
}

/// Sample `/proc/<pid>` metrics aggregated across `root_pid` and all live descendants.
pub fn sample_proc_tree(root_pid: u32) -> Option<ProcTreeSnapshot> {
    let pids = collect_descendants(root_pid);
    if pids.is_empty() {
        return None;
    }

    let mut tree = ProcTreeSnapshot {
        root_pid,
        ..Default::default()
    };

    for pid in pids {
        let Some(snap) = sample_proc(pid) else {
            continue;
        };
        tree.process_count += 1;
        if snap.pss_kib > 0 || snap.rss_rollup_kib > 0 {
            tree.smaps_readable_count += 1;
        }
        tree.vm_rss_kib = tree.vm_rss_kib.saturating_add(snap.vm_rss_kib);
        tree.vm_hwm_kib = tree.vm_hwm_kib.saturating_add(snap.vm_hwm_kib);
        tree.vm_size_kib = tree.vm_size_kib.saturating_add(snap.vm_size_kib);
        tree.pss_kib = tree.pss_kib.saturating_add(snap.pss_kib);
        tree.private_clean_kib = tree.private_clean_kib.saturating_add(snap.private_clean_kib);
        tree.private_dirty_kib = tree.private_dirty_kib.saturating_add(snap.private_dirty_kib);
        tree.swap_pss_kib = tree.swap_pss_kib.saturating_add(snap.swap_pss_kib);
        tree.threads = tree.threads.saturating_add(snap.threads);
        tree.cpu_user_ms = tree.cpu_user_ms.saturating_add(snap.cpu_user_ms);
        tree.cpu_sys_ms = tree.cpu_sys_ms.saturating_add(snap.cpu_sys_ms);
    }

    if tree.process_count == 0 {
        return None;
    }

    // Add already-exited child CPU accumulated by Linux on the root process.
    let (cutime_ms, cstime_ms) = read_children_cpu_ms(root_pid);
    tree.cpu_user_ms = tree.cpu_user_ms.saturating_add(cutime_ms);
    tree.cpu_sys_ms = tree.cpu_sys_ms.saturating_add(cstime_ms);

    Some(tree)
}

fn read_children_cpu_ms(pid: u32) -> (u64, u64) {
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return (0, 0);
    };
    let Some(rparen) = stat.rfind(')') else {
        return (0, 0);
    };
    let rest: Vec<&str> = stat[rparen + 1..].split_whitespace().collect();
    // After ')': index 0 is state (field 3), so cutime (16) -> 13, cstime (17) -> 14.
    if rest.len() > 14 {
        let cutime_ticks: u64 = rest[13].parse().unwrap_or(0);
        let cstime_ticks: u64 = rest[14].parse().unwrap_or(0);
        (
            cutime_ticks.saturating_mul(10),
            cstime_ticks.saturating_mul(10),
        )
    } else {
        (0, 0)
    }
}

fn collect_descendants(root_pid: u32) -> Vec<u32> {
    if !Path::new(&format!("/proc/{root_pid}")).exists() {
        return Vec::new();
    }
    // Prefer `/proc/<pid>/task/*/children`, falling back to full PPid map if unavailable.
    let mut visited = std::collections::BTreeSet::new();
    let mut queue = std::collections::VecDeque::new();
    visited.insert(root_pid);
    queue.push_back(root_pid);

    let mut fallback_ppid_map: Option<std::collections::HashMap<u32, Vec<u32>>> = None;

    while let Some(pid) = queue.pop_front() {
        let children = match read_direct_children(pid) {
            Some(c) => c,
            None => {
                let map = fallback_ppid_map.get_or_insert_with(build_ppid_children_map);
                map.get(&pid).cloned().unwrap_or_default()
            }
        };
        for child in children {
            if visited.insert(child) {
                queue.push_back(child);
            }
        }
    }

    visited.into_iter().collect()
}

fn read_direct_children(pid: u32) -> Option<Vec<u32>> {
    let entries = fs::read_dir(format!("/proc/{pid}/task")).ok()?;
    let mut found = false;
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path().join("children");
        if let Ok(text) = fs::read_to_string(path) {
            found = true;
            for tok in text.split_whitespace() {
                if let Ok(c) = tok.parse::<u32>() {
                    out.push(c);
                }
            }
        }
    }
    found.then_some(out)
}

fn build_ppid_children_map() -> std::collections::HashMap<u32, Vec<u32>> {
    let mut map: std::collections::HashMap<u32, Vec<u32>> = std::collections::HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return map;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(rparen) = stat.rfind(')') else {
            continue;
        };
        let rest: Vec<&str> = stat[rparen + 1..].split_whitespace().collect();
        // After ')': index 0 is state (field 3), so ppid (field 4) -> 1.
        if rest.len() > 1 {
            if let Ok(ppid) = rest[1].parse::<u32>() {
                map.entry(ppid).or_default().push(pid);
            }
        }
    }
    map
}

/// Read the soft `Max open files` limit from `/proc/self/limits`.
pub fn read_nofile_soft_limit() -> Option<u64> {
    let text = fs::read_to_string("/proc/self/limits").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Max open files") {
            let first = rest.split_whitespace().next()?;
            return first.parse().ok();
        }
    }
    None
}

/// Read a single key's value from `/proc/cpuinfo` (first match).
pub fn read_cpu_model() -> String {
    let Ok(text) = fs::read_to_string("/proc/cpuinfo") else {
        return "unknown".to_owned();
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("model name") {
            if let Some((_, val)) = rest.split_once(':') {
                return val.trim().to_owned();
            }
        }
    }
    "unknown".to_owned()
}

/// Read total physical RAM in GiB from `/proc/meminfo`.
pub fn read_total_ram_gib() -> f64 {
    let Ok(text) = fs::read_to_string("/proc/meminfo") else {
        return 0.0;
    };
    for line in text.lines() {
        if let Some(kib) = parse_kib_field(line, "MemTotal:") {
            return (kib as f64) / (1024.0 * 1024.0);
        }
    }
    0.0
}

/// Read kernel release from `/proc/sys/kernel/osrelease`.
pub fn read_kernel_release() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "unknown".to_owned())
}

/// File size in bytes on disk.
pub fn file_size_bytes(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn parse_kib_field(line: &str, prefix: &str) -> Option<u64> {
    let rest = line.strip_prefix(prefix)?;
    let num = rest.split_whitespace().next()?;
    num.parse().ok()
}

/// Serializable latency percentiles in milliseconds.
#[derive(Debug, Clone, Default, Serialize)]
pub struct LatencyMs {
    pub count: usize,
    pub min_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub mean_ms: f64,
}

impl LatencyMs {
    #[must_use]
    pub fn from_durations(durations: &[Duration]) -> Self {
        let mut us: Vec<u64> = durations
            .iter()
            .map(|d| d.as_micros().min(u128::from(u64::MAX)) as u64)
            .collect();
        let s = LatencySummary::from_samples(&mut us);
        Self {
            count: s.count,
            min_ms: (s.min as f64) / 1000.0,
            p50_ms: (s.p50 as f64) / 1000.0,
            p95_ms: (s.p95 as f64) / 1000.0,
            p99_ms: (s.p99 as f64) / 1000.0,
            max_ms: (s.max as f64) / 1000.0,
            mean_ms: s.mean / 1000.0,
        }
    }
}

/// Serializable latency percentiles in microseconds (for sub-millisecond hot paths).
#[derive(Debug, Clone, Default, Serialize)]
pub struct LatencyUs {
    pub count: usize,
    pub min_us: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
    pub mean_us: f64,
}

impl LatencyUs {
    #[must_use]
    pub fn from_nanos(samples_ns: &[u64]) -> Self {
        let mut us: Vec<u64> = samples_ns.iter().map(|n| n / 1000).collect();
        let s = LatencySummary::from_samples(&mut us);
        Self {
            count: s.count,
            min_us: s.min,
            p50_us: s.p50,
            p95_us: s.p95,
            p99_us: s.p99,
            max_us: s.max,
            mean_us: s.mean,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn sample_proc_tree_self_is_nonzero() {
        let snap = sample_proc_tree(std::process::id()).expect("self proc tree");
        assert!(snap.process_count >= 1);
        assert!(snap.vm_rss_kib > 0);
        assert!(snap.threads >= 1);
    }
}
