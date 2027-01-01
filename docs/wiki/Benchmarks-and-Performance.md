# Benchmarks and Performance

This page summarizes measured memory footprint, throughput, concurrency scaling, and flood resistance for `bilby-ftpd` v0.1.0, plus instructions for running `bilby-bench` on your own hardware. Raw tables and earlier phase logs live in [BENCHMARKS.md](https://github.com/gtfostudios/bilby-ftpd/blob/main/BENCHMARKS.md).

## Running `bilby-bench` on Your Server

Copy-paste commands to build and run the benchmark harness locally:

```bash
# Build both the daemon and the benchmark harness in release mode
cargo build --release -p bilby-ftpd -p bilby-bench

# Raise open-file limit so the 500-session test has enough descriptors
ulimit -n 65536

# Run all 4 workloads on durable storage and emit raw JSON
./target/release/bilby-bench --bin ./target/release/bilby-ftpd --workload all --data-dir /var/tmp --json

# Run only the metadata ceiling test on tmpfs
./target/release/bilby-bench --bin ./target/release/bilby-ftpd --workload metadata --data-dir /dev/shm --json

# Run streaming without requiring the OpenSSH sftp client binary
./target/release/bilby-bench --bin ./target/release/bilby-ftpd --workload streaming --data-dir /var/tmp --skip-openssh

# Benchmark an external Explicit FTPS server (ProFTPD, Pure-FTPd, unFTP, or standalone bilby-ftpd)
./target/release/bilby-bench --external-ftps 127.0.0.1:2121 --ca-cert /path/to/ca.pem --user bench --pass secret --pid 12345 --label bilby-ftpd-0.1.0 --conns 100,500 --json
```

| Flag | Default | Purpose |
| :--- | :--- | :--- |
| `--bin <path>` | `target/release/bilby-ftpd` | Path to the `bilby-ftpd` binary to spawn and measure |
| `--workload <name>` | `all` | One of `all`, `metadata`, `streaming`, `concurrency`, `defender` |
| `--data-dir <path>` | temp dir | Directory for test payloads (point at real disk or `/dev/shm`) |
| `--json` | off | Print machine-readable JSON with `/proc/<pid>` snapshots |
| `--skip-openssh` | off | Skip the OpenSSH `sftp` subprocess comparison in `streaming` |
| `--external-ftps <host:port>` | none | Target an existing Explicit FTPS server instead of spawning `bilby-ftpd` |
| `--ca-cert <path>` / `--insecure` | none | Trust a custom CA PEM file or skip TLS cert verification |
| `--user <u>` / `--pass <p>` | none | Login credentials for `--external-ftps` |
| `--pid <pid>` | none | Root PID for `/proc/<pid>` process-tree CPU and memory sampling |
| `--label <name>` | addr | Label recorded in the JSON output |
| `--size-mib <n>` | `1024` | Sequential transfer size in MiB |
| `--remote-name <path>` | `/bench_ftps.bin` | Remote filename for transfer tests |
| `--conns <n1,n2>` | `100,500` | Comma-separated idle concurrency tiers |
| `--skip-transfer` / `--skip-conns` | off | Skip either the transfer phase or the concurrency phase |

## Hardware Profiles

Measurements cover two Linux profiles running stripped fat-LTO release builds:

| Profile | CPU | RAM | Kernel | Storage | Purpose |
| :--- | :--- | :--- | :--- | :--- | :--- |
| ARM64 Edge Oracle (Raspberry Pi 5) | 4x Cortex-A76 | `7.7 GiB` | `7.0.0-1024-raspi` | Local flash | Idle footprint vs SFTPGo `2.7.6` and 16 MiB SFTP baseline |
| x86_64 Linux (`rustc 1.93.1`, `OpenSSH 10.2p1`, `OpenSSL 3.5.5`) | `Intel(R) Core(TM) i9-14900K` (32 threads) | `47.0 GiB` | `6.18.58.1-microsoft-standard-WSL2` | `ext4` (`/var/tmp`) and `tmpfs` (`/dev/shm`) | All 4 `bilby-bench` workload suites (`ulimit -n 65536`) |

## Idle Footprint and Binary Size

| Build / Server | Binary Size | `VmRSS` | `Pss` | Private (`Anon+Swap`) | `VmHWM` | `VmSize` | Threads |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SFTPGo `2.7.6` (ARM64 Pi 5 oracle) | `50.72 MiB` | `24.85 MiB` | `23.46 MiB` | `25.61 MiB` (`12.65` swap) | `59.69 MiB` | `1.89 GiB` | `10` |
| `bilby-ftpd` v0.1.0 (ARM64 Pi 5) | `5.07 MiB` | `8.09 MiB` | `6.52 MiB` | `4.36 MiB` (`0` swap) | `10.39 MiB` | `139 MiB` | `3` |
| `bilby-ftpd` v0.1.0 (`x86_64` Linux) | `7.01 MiB` | `6.86 MiB` | `4.47 MiB` | `4.40 MiB` (`0` swap) | `6.86 MiB` | `140.2 MiB` | `3` |

`bilby-ftpd` starts with `2` Tokio worker threads (`512 KiB` stacks) plus the main thread, giving `3` total OS threads at idle. Memory stays flat because there is no garbage collector or embedded web UI runtime.

## Measured Workload Results (`x86_64`)

### 1. Small-File Metadata Storm

10,000 SFTP ops across 32 concurrent clients: 4,000 `stat`, 2,000 `readdir`, and 4,000 4 KiB atomic `put` ops (temp file, `sync_all()`, rename).

| Storage | Wall ms | Throughput | Server CPU | `stat` p99 | `readdir` p99 | `put_4k` p99 | Peak `VmHWM` | Post `Pss` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ext4` (`/var/tmp`, `fsync`) | `11,680.6` | `856.1 ops/s` | `690 ms` | `0.438 ms` | `28.390 ms` | `129.651 ms` | `10.83 MiB` | `8.41 MiB` |
| `tmpfs` (`/dev/shm`) | `253.5` | `39,446.5 ops/s` | `410 ms` | `1.752 ms` | `2.294 ms` | `3.143 ms` | `10.64 MiB` | `8.26 MiB` |

The 46x gap between `ext4` and `tmpfs` comes straight from durable per-file `sync_all()` plus rename calls, not CPU saturation. On `ext4`, the daemon used only `690 ms` of CPU across `11.68 s` of wall time while keeping `stat` p99 under half a millisecond (`0.438 ms`).

### 2. 1 GiB Sequential Streaming

All transfers move `1,073,741,824` bytes against `ext4` (`/var/tmp`) with byte-exact content verification.

| Protocol / Client | Direction | Throughput | Server CPU | CPU % per GiB/s | Post `VmRSS` |
| :--- | :--- | ---: | ---: | ---: | ---: |
| SFTP (`64-deep x 255 KiB`, `russh`) | Upload | `1,842.1 MiB/s` | `650 ms` | `65.0%` | `18.14 MiB` |
| SFTP (`64-deep x 255 KiB`, `russh`) | Download | `1,739.6 MiB/s` | `620 ms` | `62.0%` | `21.55 MiB` |
| OpenSSH `sftp` `10.2p1` | Upload | `669.3 MiB/s` | `1,210 ms` | `121.0%` | `23.01 MiB` |
| OpenSSH `sftp` `10.2p1` | Download | `781.3 MiB/s` | `1,010 ms` | `101.0%` | `21.69 MiB` |
| Explicit FTPS (`TLSv1_3`, `rustls`) | Upload | `1,642.6 MiB/s` | `480 ms` | `48.0%` | `22.08 MiB` |
| Explicit FTPS (`TLSv1_3`, `rustls`) | Download | `2,526.5 MiB/s` | `300 ms` | `30.0%` | `22.08 MiB` |

Peak streaming `VmRSS` was `23.01 MiB` and peak `VmHWM` was `40.12 MiB` (`3` threads). Client pipelining matters more than server code for SFTP: stock OpenSSH `sftp` keeps fewer requests in flight than a 64-deep client, while Explicit FTPS over TLS 1.3 avoids SSH packet framing entirely and reaches `2.47 GiB/s` on download at `30%` of one CPU core per GiB/s.

### 3. Connection Concurrency (100 and 500 Sessions)

| Tier | `Pss` | `VmRSS` | Delta / conn | Threads |
| :--- | ---: | ---: | ---: | ---: |
| Baseline idle | `4.51 MiB` | `6.93 MiB` | n/a | `3` |
| 100 idle authenticated SFTP sessions | `11.12 MiB` | `13.54 MiB` | `67.64 KiB` | `3` |
| 500 idle authenticated SFTP sessions | `33.62 MiB` | `36.04 MiB` | `59.62 KiB` | `3` |

While 500 sessions stayed open, a separate probe client measured `100` `stat` calls at `0.100 ms` p50 (`0.143 ms` p99, `0.225 ms` max) and `20` atomic 4 KiB `put` calls at `3.566 ms` p50 (`4.077 ms` p99). Per-session memory settles near `60 KiB` because Tokio multiplexes sessions across the same `3` threads instead of spawning one OS thread per client.

### 4. Defender Rotating-IP Flood Stress

Direct engine test (`bilby_defender::Defender`, `max_tracked_ips = 16,384`, empty exempt list, rotating public IPv4 and IPv6 addresses):

| Mode | Events | Rate | `tracked_count` | Valid-IP `is_banned` p50 / p99 / max |
| :--- | ---: | ---: | ---: | :--- |
| Sustained (paced at 5,500/s) | `25,000` | `5,508.7 ops/s` | `16,384 / 16,384` | `0 / 0 / 41 us` |
| Burst (unthrottled) | `100,000` | `4,213,511 ops/s` | `16,384 / 16,384` | `0 / 1 / 51 us` |

Harness RSS grew by only `932 KiB` across `125,000` rotating IPs because the state table evicts oldest entries in O(1) amortized time via a bounded FIFO queue.

Live daemon test (16 FTPS TLS 1.3 workers plus 16 SFTP workers sending bad auth; valid probe on loopback):

| Metric | Value |
| :--- | :--- |
| Flood attempts during `168.2 ms` probe | `3,966` (`FTPS = 3,950`, `SFTP = 16`, `23,574.3/s`) |
| Valid-user 500 `stat` baseline (p50 / p95 / p99) | `0.082 / 0.106 / 0.147 ms` |
| Valid-user 500 `stat` under flood (p50 / p95 / p99) | `0.326 / 0.534 / 0.632 ms` |
| Server `VmRSS` / `Pss` after flood | `10.94 MiB` / `8.49 MiB` (`3` threads) |

SFTP completed fewer flood attempts than FTPS because `russh` enforces an anti-timing rejection delay (`auth_rejection_time_initial = 250 ms`).

## Head-to-Head Explicit FTPS Comparison (`x86_64`)

Measured on the same `x86_64` host (`Intel(R) Core(TM) i9-14900K`, 32 logical CPUs, `47.0 GiB` RAM, kernel `6.18.58.1-microsoft-standard-WSL2`, `ext4` `/var/tmp`, `ulimit -n 65536`) using `bilby-bench --external-ftps` and one shared ECDSA P-256 CA and leaf certificate. All four binaries are dynamically linked. `bilby-ftpd` v0.1.0 grew from `7.01 MiB` to `8.53 MiB` (`5e4afaa`) after adding JWT HS256, ACL rules, SFTP extensions, and PROXY Protocol v1/v2.

| Server | Version | Stripped Bin | TLS | Idle `Pss` / `VmRSS` (Procs/Thr) | 1 GiB UL (CPU ms) | 1 GiB DL (CPU ms) | 500c Total `Pss` / `VmRSS` | 500c `ΔPss` / conn |
| :--- | :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| `bilby-ftpd` | `0.1.0` (`5e4afaa`) | `8.53 MiB` | `TLSv1_3` | `4.96` / `7.39 MiB` (`1/3`) | `1,649.1 MiB/s` (`440`) | `3,094.2 MiB/s` (`320`) | `57.12` / `59.56 MiB` | `21.8 KiB` |
| ProFTPD | `1.3.9` (Ubuntu 26.04 deb) | `1.09` + `0.25` `mod_tls` MiB | `TLSv1_3` | `n/a` / `12.64 MiB` (`1/1`) | `1,687.4 MiB/s` (`590`) | `1,801.5 MiB/s` (`560`) | `n/a` / `4,733.01 MiB` | `n/a` (`501p`) |
| Pure-FTPd | `1.0.50` (Ubuntu 26.04 deb) | `0.19 MiB` | `TLSv1_3` | `2.73` / `8.70 MiB` (`1/1`) | `2,324.6 MiB/s` (`430`) | `2,606.7 MiB/s` (`340`) | `387.66` / `6,801.53 MiB` | `788.3 KiB` (`1,001p`) |
| unFTP | `0.19.0` (`libunftp 0.27.2`) | `13.36 MiB` (`15.94` unstripped) | `TLSv1_2` | `4.28` / `6.88 MiB` (`1/34`) | `234.2 MiB/s` (`4,680`) | `207.1 MiB/s` (`4,870`) | `20.66` / `23.25 MiB` | `24.2 KiB` |

Three details matter when reading those numbers:

- `bilby-ftpd` runs Argon2id (`m=19456, t=2, p=1`), which warms glibc malloc arenas during the 100-login burst (`6.08 MiB` to `46.47 MiB` `Pss`, `413.6 KiB/conn`). After the 100-session tier closes and arenas are warm, opening 500 sessions moves `Pss` from the warm 0-session baseline of `46.48 MiB` to `57.12 MiB` (`21.8 KiB/conn` incremental, or `104.53 KiB/conn` averaged from cold idle). Its uploads stage atomically with `fsync`.
- ProFTPD marks itself non-dumpable, so unprivileged `smaps_rollup` reads fail (`Pss` shown as `n/a`); summed `VmRSS` counts shared pages across `501` processes. Pure-FTPd wins upload at `2,324.6 MiB/s` without per-file `fsync`, but its 2-process privsep spawns `1,001` processes at 500 sessions.
- unFTP ships GCS, OpenDAL, LDAP, REST, and PAM backends and uses plaintext JSON auth here, but rejects TLS 1.3-only clients (negotiating `TLSv1_2`), runs `34` idle threads, and spends `4,680` to `4,870 ms` of CPU per 1 GiB transfer. Full 100c/500c tables and trade-offs live in [BENCHMARKS.md](https://github.com/gtfostudios/bilby-ftpd/blob/main/BENCHMARKS.md).

## Practical Tuning Notes (v0.1.0)

| Knob | Default / Range | Operator Guidance |
| :--- | :--- | :--- |
| `BILBY_WORKER_THREADS` | `2` (`1` to `16`), `512 KiB` stack | Raise only if you saturate both workers under sustained TLS or SSH encryption. Keeping it at `2` keeps idle RSS under `7 MiB`. |
| Open-file limit (`ulimit -n`) | OS default (often `1024`) | Raise `nofile` (for example `ulimit -n 65536` or `LimitNOFILE=65536` in systemd) when serving more than a few hundred concurrent SFTP or FTPS sessions. |
| Storage `fsync` latency | Filesystem dependent | Small-file write throughput tracks disk flush latency because atomic uploads call `sync_all()` before renaming into place. Fast NVMe storage helps metadata-heavy workloads more than extra CPU cores. |
| `defender.max_tracked_ips` | `16,384` (`64` to `262,144`) | Leave the default for normal servers. Raise it only if you need wider ban tracking against distributed botnets and have spare RAM. |
| Loopback exemption | Built-in (`127.0.0.1/8`, `::1/128`) | Loopback is always exempt via the built-in loopback guard so local health checks, monitoring probes, and admin scripts cannot lock themselves out. Custom `defender.exempt_cidrs` entries are not yet wired into `DefenderPolicy` in v0.1.0. |

## See Also

- [[bilby-ftpd|bilby-ftpd]]
- [[Security, Defender, and Systemd|Security-Defender-and-Systemd]]
- [[Troubleshooting and FAQ|Troubleshooting-and-FAQ]]
- [BENCHMARKS.md](https://github.com/gtfostudios/bilby-ftpd/blob/main/BENCHMARKS.md)
