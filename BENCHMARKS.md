# `dinkyftpd` Benchmarks

All measurements are raw, reproducible, and captured with real release binaries. We split results into two hardware profiles: an ARM64 Raspberry Pi 5 oracle for head-to-head idle footprint against SFTPGo, and an x86_64 Linux workstation running all four `dinkyftp-bench` workload suites.

## Hardware Profile 1: ARM64 Edge Oracle (Raspberry Pi 5)

- Host: Raspberry Pi 5 (`aarch64`)
- CPU: 4x ARM Cortex-A76
- RAM: 7.7 GiB
- Kernel: Linux `7.0.0-1024-raspi`
- Date captured: `2026-12-26`

### Head-to-Head Idle Footprint vs SFTPGo

| Server | Version | Lang | Binary Size | Idle `VmRSS` | Idle `Pss` | Private (`Anon+Swap`) | Peak `VmHWM` | Threads | `VmSize` |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SFTPGo (live oracle) | `2.7.6` | Go | `50.72 MiB` | `24.85 MiB` | `23.46 MiB` | `25.61 MiB` (`12.96 + 12.65` swap) | `59.69 MiB` | `10` | `1.89 GiB` |
| `dinkyftpd` (v0.1.0 initial) | `0.1.0` | Rust | `5.32 MiB` | `13.03 MiB` | `11.39 MiB` | `8.41 MiB` (`0` swap) | `15.60 MiB` | `5` | `275 MiB` |
| `dinkyftpd` (v0.1.0 tuned + fat LTO) | `0.1.0` | Rust | **`5.07 MiB`** (10.0x smaller) | **`8.09 MiB`** (3.1x lower) | **`6.52 MiB`** (3.6x lower) | **`4.36 MiB`** (`0` swap, 5.9x lower) | **`10.39 MiB`** (5.7x lower) | **`3`** (3.3x fewer) | **`139 MiB`** (13.9x smaller) |

Honest trade-off: SFTPGo ships a web admin UI, event-driven workflow automation, and built-in cloud object-storage backends (S3, GCS, Azure Blob). `dinkyftpd` focuses strictly on local/POSIX virtual filesystems, low memory overhead, and `#![forbid(unsafe_code)]`.

### Live Encrypted SFTP Streaming (16 MiB Random Payload)

Measured end-to-end on the Raspberry Pi 5 with hybrid post-quantum KEX (`mlkem768x25519-sha256` / `sntrup761x25519`), Ed25519 pubkey auth, `cap-std` `openat2(RESOLVE_BENEATH)`, 4 MiB kernel socket buffers, atomic `fsync` plus rename, and SHA-256 byte-exact verification.

| Client | Direction | Elapsed | Throughput | Notes |
| :--- | :--- | ---: | ---: | :--- |
| OpenSSH `sftp` | Upload (atomic staged) | `424.1 ms` | `37.7 MiB/s` | Tuned from initial `753.9 ms` (`21.2 MiB/s`) and `479.6 ms` (`33.4 MiB/s`) |
| OpenSSH `sftp` | Download | `404.5 ms` | `39.6 MiB/s` | Tuned from initial `579.4 ms` (`27.6 MiB/s`) |
| Pipelined Rust SFTP (`64-deep x 255 KiB`) | Upload (atomic staged) | `443.4 ms` | `36.1 MiB/s` | Captured under Pi 5 loadavg `16.27` |
| Pipelined Rust SFTP (`64-deep x 255 KiB`) | Download | `390.9 ms` | `40.9 MiB/s` | Captured under Pi 5 loadavg `16.27` |

Post-transfer footprint on the idle Pi 5 was `10.41 MiB` `VmRSS` and `14.41 MiB` `VmHWM` across `3` threads.

### Cross-Platform Stripped Binary Sizes (Fat LTO)

- `aarch64-unknown-linux-gnu`: `5.4 MB` (`5.07 MiB`)
- `x86_64-unknown-linux-gnu`: `7.3 MB` (`7.01 MiB`, `7,346,448` B)

## Hardware Profile 2: x86_64 Linux Workload Suite

All four `dinkyftp-bench` workloads were executed against release `target/release/dinkyftpd` v0.1.0 with `ulimit -n 65536` (default soft limit was `1024`).

- CPU: `Intel(R) Core(TM) i9-14900K` (32 logical CPUs)
- RAM: `47.0 GiB`
- OS / Kernel: Linux `x86_64`, `6.18.58.1-microsoft-standard-WSL2`
- Filesystems: `/var/tmp` (`ext4`, durable `fsync` run) and `/dev/shm` (`tmpfs`, ceiling run)
- Tooling: `rustc 1.93.1`, `OpenSSH 10.2p1`, `OpenSSL 3.5.5`
- Open-file limit: `65536`

### Idle Baseline (`dinkyftpd` v0.1.0, `x86_64`)

| Binary Size | `VmRSS` | `Pss` | Private (`Clean+Dirty+Swap`) | `VmHWM` | `VmSize` | Threads |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `7,346,448` B (`7.01 MiB`) | `7,028 KiB` (`6.86 MiB`) | `4,579 KiB` (`4.47 MiB`) | `4,504 KiB` (`4.40 MiB`, `0` swap) | `7,028 KiB` (`6.86 MiB`) | `143,572 KiB` (`140.2 MiB`) | `3` |

### Workload 1: Small-File Metadata Storm

10,000 SFTP operations across 32 concurrent clients: 4,000 `stat`, 2,000 `readdir`, and 4,000 4 KiB atomic `put` operations (stage temp file, `sync_all()`, rename).

| Storage | Wall ms | Throughput | Server CPU | `stat` p50 / p95 / p99 (ms) | `readdir` p50 / p95 / p99 (ms) | `put_4k` p50 / p95 / p99 (ms) | Aggregate p50 / p95 / p99 (ms) | Peak `VmHWM` | Post `Pss` |
| :--- | ---: | ---: | ---: | :--- | :--- | :--- | :--- | ---: | ---: |
| `ext4` (`/var/tmp`, `fsync`) | `11,680.6` | **`856.1 ops/s`** | `690 ms` | `0.194 / 0.338 / 0.438` | `1.742 / 2.240 / 28.390` | `91.178 / 117.888 / 129.651` | `1.742 / 109.699 / 122.993` | `11,088 KiB` (`10.83 MiB`) | `8,607 KiB` (`8.41 MiB`) |
| `tmpfs` (`/dev/shm`) | `253.5` | **`39,446.5 ops/s`** | `410 ms` | `0.225 / 0.401 / 1.752` | `1.665 / 2.076 / 2.294` | `0.661 / 0.853 / 3.143` | `0.606 / 1.873 / 2.331` | `10,900 KiB` (`10.64 MiB`) | `8,458 KiB` (`8.26 MiB`) |

On durable `ext4`, `put_4k` latency is dominated by real per-file `sync_all()` plus atomic rename durability (server CPU used only `690 ms` out of `11.68 s` wall time). `stat` remained sub-millisecond at p99 (`0.438 ms`, max `0.755 ms`). Running the same mix on `tmpfs` shows the daemon protocol and Tokio ceiling at `39,446.5 ops/s`.

### Workload 2: 1 GiB Sequential Streaming (`ext4` `/var/tmp`)

Every transfer moves `1,073,741,824` bytes (1 GiB) with deterministic, chunk-boundary-invariant byte-exact verification.

| Protocol / Client | Direction | Wall ms | Throughput | Server CPU | CPU % per GiB/s | Post `VmRSS` |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| SFTP (`64-deep x 255 KiB`, `russh`) | Upload | `555.9` | **`1,842.1 MiB/s`** | `650 ms` | `65.0%` | `18,576 KiB` (`18.14 MiB`) |
| SFTP (`64-deep x 255 KiB`, `russh`) | Download | `588.6` | **`1,739.6 MiB/s`** | `620 ms` | `62.0%` | `22,064 KiB` (`21.55 MiB`) |
| OpenSSH `sftp` `10.2p1` | Upload | `1,529.9` | **`669.3 MiB/s`** | `1,210 ms` | `121.0%` | `23,560 KiB` (`23.01 MiB`) |
| OpenSSH `sftp` `10.2p1` | Download | `1,310.6` | **`781.3 MiB/s`** | `1,010 ms` | `101.0%` | `22,208 KiB` (`21.69 MiB`) |
| Explicit FTPS (`TLSv1_3`, `rustls`) | Upload | `623.4` | **`1,642.6 MiB/s`** | `480 ms` | `48.0%` | `22,612 KiB` (`22.08 MiB`) |
| Explicit FTPS (`TLSv1_3`, `rustls`) | Download | `405.3` | **`2,526.5 MiB/s`** | `300 ms` | `30.0%` | `22,612 KiB` (`22.08 MiB`) |

Overall streaming peak `VmRSS` was `23,560 KiB` (`23.01 MiB`) and peak `VmHWM` was `41,084 KiB` (`40.12 MiB`) across `3` threads. Honest trade-off: OpenSSH `sftp` runs slower (`669.3` to `781.3 MiB/s`) than the 64-deep pipelined client because of its smaller default packet/request queue, and FTPS TLS 1.3 beats both on download CPU efficiency because it avoids SSH framing overhead.

### Workload 3: Connection Concurrency (100 and 500 Idle Authenticated SFTP Sessions)

| Tier | `Pss` | `VmRSS` | `Pss` / conn | `VmRSS` / conn | Threads |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Baseline idle (0 sessions) | `4,622 KiB` (`4.51 MiB`) | `7,100 KiB` (`6.93 MiB`) | n/a | n/a | `3` |
| 100 idle authenticated sessions | `11,386 KiB` (`11.12 MiB`) | `13,864 KiB` (`13.54 MiB`) | `67.64 KiB` | `67.64 KiB` | `3` |
| 500 idle authenticated sessions | `34,430 KiB` (`33.62 MiB`) | `36,908 KiB` (`36.04 MiB`) | **`59.62 KiB`** | **`59.62 KiB`** | `3` |

Probe latency from a separate client while all 500 sessions stayed open:

| Probe Op | Count | min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `stat` | `100` | `0.078` | `0.100` | `0.122` | `0.143` | `0.225` |
| `put_4k` (atomic `fsync` + rename) | `20` | `2.587` | `3.566` | `3.790` | `4.077` | `4.077` |

### Workload 4: Defender Rotating-IP Stress

**Layer A: Direct `dinkyftp_defender::Defender` engine** (`max_tracked_ips = 16,384`, empty exempt list, rotating public IPv4 and IPv6 addresses):

| Mode | Events | Wall ms | Throughput | `tracked_count` | Valid-IP `is_banned` checks | p50 (us) | p99 (us) | max (us) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Sustained (paced at 5,500/s) | `25,000` | `4,538.3` | `5,508.7 ops/s` | `16,384 / 16,384` | `100,000` | `0` | `0` | `41` |
| Burst (unthrottled) | `100,000` | `23.73` | `4,213,511 ops/s` | `16,384 / 16,384` | `72,526` | `0` | `1` | `51` |

Across all 125,000 rotating IP events, harness RSS moved by only `+932 KiB` (`81,556 KiB` to `82,488 KiB`), with `tracked_count` strictly capped at `16,384` by the O(1) amortized FIFO eviction queue.

**Layer B: Live daemon under concurrent bad-auth flood** (16 FTPS TLS 1.3 workers plus 16 SFTP workers sending bad credentials; valid probe runs on loopback, which is exempt by default):

- Flood attempts completed during the `168.2 ms` probe window: `3,966` (`FTPS = 3,950`, `SFTP = 16`, `23,574.3 attempts/s`). SFTP completed 16 attempts because `russh` enforces an `auth_rejection_time_initial` anti-timing delay of `250 ms`.
- Valid-user 500 `stat` baseline: p50 `0.082 ms`, p95 `0.106 ms`, p99 `0.147 ms`, max `0.186 ms`.
- Valid-user 500 `stat` under flood: p50 `0.326 ms`, p95 `0.534 ms`, p99 `0.632 ms`, max `0.913 ms`.
- Server memory before flood: `VmRSS 8,092 KiB` / `Pss 5,583 KiB`.
- Server memory after flood: `VmRSS 11,204 KiB` / `VmHWM 11,204 KiB` / `Pss 8,695 KiB` (`3` threads).

### Head-to-Head Explicit FTPS Comparison (`x86_64` Linux)

Captured on the same `x86_64` host (`Intel(R) Core(TM) i9-14900K`, 32 logical CPUs, `47.0 GiB` RAM, kernel `6.18.58.1-microsoft-standard-WSL2`, `ext4` `/var/tmp`, `ulimit -n 65536`) using the same ephemeral ECDSA P-256 CA and leaf certificate and the same `dinkyftp-bench --external-ftps` Rust client.

All four binaries are dynamically linked against glibc on Linux. `dinkyftpd` v0.1.0 grew from `7.01 MiB` (`7,346,448` B) in the earlier workload run above to `8.53 MiB` (`8,939,816` B, commit `5e4afaa`) after adding JWT HS256, ACL rules, SFTP extensions, and PROXY Protocol v1/v2.

| Server | Version | Lang / Model | Stripped Bin | TLS | Idle `Pss` | Idle `VmRSS` | Idle Procs / Thr |
| :--- | :--- | :--- | ---: | :--- | ---: | ---: | ---: |
| `dinkyftpd` | `0.1.0` (`5e4afaa`) | Rust (Tokio + `rustls`/`aws-lc-rs`) | `8.53 MiB` | `TLSv1_3` | `4.96 MiB` (`5,075 KiB`) | `7.39 MiB` (`7,572 KiB`) | `1 / 3` |
| ProFTPD | `1.3.9` (Ubuntu 26.04 deb) | C (fork-per-conn + OpenSSL 3.x) | `1.09 MiB` + `0.25 MiB` `mod_tls.so` (`1.33 MiB` total) | `TLSv1_3` | `n/a` (non-dumpable) | `12.64 MiB` (`12,948 KiB`) | `1 / 1` |
| Pure-FTPd | `1.0.50-2.2build4` (Ubuntu 26.04 deb) | C (2-proc privsep + OpenSSL 3.x + libsodium) | `0.19 MiB` (`194,240` B) | `TLSv1_3` | `2.73 MiB` (`2,796 KiB`) | `8.70 MiB` (`8,908 KiB`) | `1 / 1` |
| unFTP | `0.19.0` (`libunftp 0.27.2`, GitHub release) | Rust (Tokio + `rustls`) | `13.36 MiB` (`15.94 MiB` unstripped) | `TLSv1_2` | `4.28 MiB` (`4,386 KiB`) | `6.88 MiB` (`7,044 KiB`) | `1 / 34` |

1 GiB (`1,073,741,824` B) sequential `ext4` transfers with byte-exact content verification:

| Server | 1 GiB Upload | UL CPU ms | UL CPU % / GiB/s | 1 GiB Download | DL CPU ms | DL CPU % / GiB/s |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `dinkyftpd` | `1,649.1 MiB/s` (`1.61 GiB/s`, `620.9 ms`) | `440` (`220u / 220s`) | `44.0%` | **`3,094.2 MiB/s`** (`3.02 GiB/s`, `330.9 ms`) | **`320`** (`190u / 130s`) | **`32.0%`** |
| ProFTPD | `1,687.4 MiB/s` (`1.65 GiB/s`, `606.9 ms`) | `590` (`230u / 360s`) | `59.0%` | `1,801.5 MiB/s` (`1.76 GiB/s`, `568.4 ms`) | `560` (`230u / 330s`) | `56.0%` |
| Pure-FTPd | **`2,324.6 MiB/s`** (`2.27 GiB/s`, `440.5 ms`) | **`430`** (`170u / 260s`) | **`43.0%`** | `2,606.7 MiB/s` (`2.55 GiB/s`, `392.8 ms`) | `340` (`210u / 130s`) | `34.0%` |
| unFTP | `234.2 MiB/s` (`0.23 GiB/s`, `4,373.2 ms`) | `4,680` (`880u / 3,800s`) | `468.0%` | `207.1 MiB/s` (`0.20 GiB/s`, `4,943.6 ms`) | `4,870` (`880u / 3,990s`) | `487.0%` |

100 and 500 concurrent idle authenticated Explicit FTPS sessions (all tiers established 100% of requested sessions with `0` failures):

| Server | 100c Total `Pss` / `VmRSS` | 100c `ΔPss` / `ΔRSS` per conn (Procs / Thr) | 500c Total `Pss` / `VmRSS` | 500c `ΔPss` / `ΔRSS` per conn (Procs / Thr) |
| :--- | ---: | ---: | ---: | ---: |
| `dinkyftpd` | `46.47 MiB` / `48.91 MiB` | `413.6 KiB` / `413.6 KiB` (`1 / 3`) | `57.12 MiB` / `59.56 MiB` | **`21.8 KiB`** / **`21.8 KiB`** (`1 / 3`) |
| ProFTPD | `n/a` / `946.89 MiB` | `n/a` / `9,566.6 KiB` (`101 / 101`) | `n/a` / `4,733.01 MiB` | `n/a` / `9,667.2 KiB` (`501 / 501`) |
| Pure-FTPd | `84.24 MiB` / `1,367.14 MiB` | `834.7 KiB` / `13,910.5 KiB` (`201 / 201`) | `387.66 MiB` / `6,801.53 MiB` | `788.3 KiB` / `13,911.7 KiB` (`1,001 / 1,001`) |
| unFTP | `8.84 MiB` / `11.44 MiB` | `30.0 KiB` / `30.0 KiB` (`1 / 36`) | `20.66 MiB` / `23.25 MiB` | `24.2 KiB` / `24.2 KiB` (`1 / 36`) |

Notes on memory accounting and measurement parity:

- `dinkyftpd` verifies passwords with OWASP Argon2id (`m=19456, t=2, p=1`), which warms glibc malloc arenas during the rapid 100-login burst (`6.08 MiB` to `46.47 MiB` `Pss`, `413.6 KiB/conn` measured across that burst). After the 100-session tier closes and arenas are warm, opening 500 sessions moves `Pss` from the warm 0-session baseline of `46.48 MiB` to `57.12 MiB` (`21.8 KiB/conn` incremental across `1` process and `3` threads). Averaged from the cold 100c baseline (`6,227 KiB`) to the 500c snapshot (`58,494 KiB`) including the Argon2id arenas, the total cost is `104.53 KiB/conn`.
- ProFTPD marks its processes non-dumpable, so `/proc/<pid>/smaps_rollup` is unreadable as an unprivileged user; `dinkyftp-bench` reports `Pss` as `n/a` rather than `0` when `smaps_readable_count < process_count`. Summed `VmRSS` across `101` and `501` forked processes double-counts shared OpenSSL and libc pages (`946.89 MiB` at 100c, `4,733.01 MiB` at 500c). It was run unprivileged without `DefaultRoot`, with `ControlsEngine off`, `TLSOptions NoSessionReuseRequired`, and SHA-512 crypt auth.
- Pure-FTPd was run inside a rootless 2-UID user namespace (`newuidmap` `0->1000, 1000->100000`) with `-c 600 -C 600 -Y 2`, PureDB SHA-512 crypt, and TLS session reuse enforced by default. Its privsep model forks 2 processes per session (`201` processes at 100c, `1,001` at 500c), so total `Pss` reaches `387.66 MiB` (`788.3 KiB/conn`) and summed `VmRSS` reaches `6,801.53 MiB` at 500c.
- unFTP was run with its official release binary, Prometheus HTTP listener bound to `127.0.0.1:0`, `--ftps-session-reuse optional`, and a plaintext JSON auth file (so login does not incur Argon2id arena warmup).

Honest trade-offs per server:

- Pure-FTPd wins 1 GiB upload at `2,324.6 MiB/s` (`430 ms` CPU) and ships a tiny `0.19 MiB` dynamically linked C binary. It does not call per-file `fsync` on upload, and its 2-process-per-session privsep adds heavy memory cost at 500 concurrent clients (`387.66 MiB` `Pss` vs `dinkyftpd`'s `57.12 MiB`).
- `dinkyftpd` leads 1 GiB download at `3,094.2 MiB/s` (`320 ms` CPU) and has the lowest steady-state incremental memory cost (`21.8 KiB/conn` `Pss` at 500c). Its uploads stage atomically with `fsync`, trading peak upload throughput (`1,649.1 MiB/s`) for durability, and its binary (`8.53 MiB`) is larger than the C daemons.
- ProFTPD carries a large, mature module ecosystem for enterprise deployments and stays competitive on single-stream upload (`1,687.4 MiB/s`). Its fork-per-connection model consumes more CPU (`560` to `590 ms`) and process overhead than async Rust.
- unFTP ships built-in cloud and enterprise auth backends (GCS, OpenDAL, LDAP, REST, PAM) and keeps steady-state concurrency memory low (`24.2 KiB/conn` at 500c). In this release (`0.19.0`), it rejects TLS 1.3-only clients (negotiating `TLSv1_2` with `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`), spawns `34` idle threads (`2.15 GiB` `VmSize`), and uses roughly 10x to 15x more CPU on 1 GiB transfers (`4,680` to `4,870 ms`).

## Reproducing These Benchmarks

Build both release binaries (`dinkyftp-bench` lives in the workspace and is omitted from `default-members` so normal builds stay lean):

```bash
cargo build --release -p dinkyftpd -p dinkyftp-bench
```

Raise the soft open-file limit so the 500-session concurrency tier does not hit the common `1024` fd default, then run the full suite against durable disk and the metadata ceiling against `tmpfs`:

```bash
ulimit -n 65536
./target/release/dinkyftp-bench --bin ./target/release/dinkyftpd --workload all --data-dir /var/tmp --json
./target/release/dinkyftp-bench --bin ./target/release/dinkyftpd --workload metadata --data-dir /dev/shm --json
```

Supported flags for `dinkyftp-bench`:

- `--bin <path>` sets the path to the `dinkyftpd` binary (default `target/release/dinkyftpd`).
- `--workload all|metadata|streaming|concurrency|defender` selects one suite or all four.
- `--data-dir <path>` chooses the storage mount for test files (use a real disk for durable results or `/dev/shm` for `tmpfs` ceiling tests).
- `--json` prints machine-readable JSON with raw Linux `/proc/<pid>` snapshots.
- `--skip-openssh` omits the OpenSSH `sftp` subprocess comparison during the streaming workload.

To benchmark any external Explicit FTPS server (such as ProFTPD, Pure-FTPd, unFTP, or a standalone `dinkyftpd` instance) using the same client and process-tree `/proc/<pid>` sampling:

```bash
./target/release/dinkyftp-bench \
  --external-ftps 127.0.0.1:2121 \
  --ca-cert /path/to/ca.pem \
  --user bench \
  --pass secret \
  --pid "$(pgrep -n dinkyftpd)" \
  --label dinkyftpd-0.1.0 \
  --size-mib 1024 \
  --conns 100,500 \
  --json
```

External FTPS flags:

- `--external-ftps <host:port>` targets an already running Explicit FTPS server instead of spawning `dinkyftpd`.
- `--ca-cert <path>` verifies the server certificate against a custom CA PEM file.
- `--insecure` skips TLS certificate verification when a CA file is not available.
- `--user <name>` and `--pass <secret>` supply login credentials.
- `--pid <pid>` attaches `/proc/<pid>` process-tree sampling (including reaped children `cutime`/`cstime` and `smaps_rollup` readability checks).
- `--label <name>` sets the server label emitted in the JSON report.
- `--size-mib <n>` sets the sequential transfer payload size in MiB (default `1024`).
- `--remote-name <path>` sets the remote filename used for transfers (default `/bench_ftps.bin`).
- `--conns <n1,n2>` sets comma-separated idle concurrency tiers (default `100,500`).
- `--skip-transfer` skips the sequential upload/download transfer phase.
- `--skip-conns` skips the idle concurrency phase.
