# `bilby-ftpd` Benchmarks

All measurements are raw, reproducible, and captured with identical hardware and workload methodology.

## Hardware Profile (ARM64 Edge Oracle)
- **Host**: Raspberry Pi 5 (`aarch64`)
- **CPU**: 4x ARM Cortex-A76
- **RAM**: 7.7 GiB
- **Kernel**: Linux `7.0.0-1024-raspi`

## Head-to-Head Footprint & Throughput (Raspberry Pi 5 `aarch64`)

Captured `2026-12-26` on identical hardware (Raspberry Pi 5, 4x Cortex-A76, 7.7 GiB RAM, Linux `7.0.0-1024-raspi`):

| Server | Version | Lang | Binary Size | Idle `VmRSS` | Idle `Pss` | Private (`Anon+Swap`) | Peak `VmHWM` | Threads | `VmSize` |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **SFTPGo** *(live oracle)* | `2.7.6` | Go | `50.72 MiB` | `24.85 MiB` | `23.46 MiB` | `25.61 MiB` (`12.96 + 12.65` swap) | `59.69 MiB` | `10` | `1.89 GiB` |
| **bilby-ftpd** *(v0.1.0 initial)* | `0.1.0` | Rust | `5.32 MiB` | `13.03 MiB` | `11.39 MiB` | `8.41 MiB` (`0` swap) | `15.60 MiB` | `5` | `275 MiB` |
| **bilby-ftpd** *(v0.1.0 tuned + fat LTO)* | `0.1.0` | Rust | **`5.07 MiB`** *(10.0× smaller)* | **`8.09 MiB`** *(3.1× lower)* | **`6.52 MiB`** *(3.6× lower)* | **`4.36 MiB`** (`0` swap — **5.9× lower**) | **`10.39 MiB`** *(5.7× lower)* | **`3`** *(3.3× fewer)* | **`139 MiB`** *(13.9× smaller)* |

### Live Raspberry Pi 5 (`aarch64`) Encrypted SFTP Streaming Benchmark (16 MiB Random Payload)
Measured end-to-end with hybrid post-quantum KEX (`mlkem768x25519-sha256` / `sntrup761x25519`), Ed25519 pubkey auth, `cap-std` `openat2(RESOLVE_BENEATH)`, `bilby-net::tune` 4 MiB kernel socket buffers, atomic `fsync` + rename, and SHA-256 byte-exact verification:
- **OpenSSH `sftp` (idle Pi 5)**:
  - **Upload (16 MiB atomic staged)**: `753.9 ms` (`21.2 MiB/s`) → `479.6 ms` (`33.4 MiB/s`) → **`424.1 ms` (`37.7 MiB/s`, +78% faster)**
  - **Download (16 MiB)**: `579.4 ms` (`27.6 MiB/s`) → **`404.5 ms` (`39.6 MiB/s`, +43% faster)**
- **`wallaby-rd` `wcp --sftp` (`64-deep × 255 KiB` pipelined pure-Rust client, measured under heavy Pi 5 CPU contention loadavg `16.27`)**:
  - **Upload (16 MiB atomic staged)**: **`443.4 ms` (`36.1 MiB/s`)**
  - **Download (16 MiB)**: **`390.9 ms` (`40.9 MiB/s`)**
- **Post-transfer `VmRSS` / `VmHWM` (idle Pi 5)**: **`10.41 MiB` / `14.41 MiB`** (`3` threads)

### Cross-Platform Binary Sizes (Fat LTO, Stripped)
- `aarch64-unknown-linux-gnu` (Pi 5 release): **`5.4 MB`**
- `x86_64-unknown-linux-gnu` (Desktop/MSI release): **`6.9 MB`**

## Planned Workload Benchmarks (Phase 2–5)
1. **Small-file metadata storm**: 10,000 `stat` / `readdir` / 4 KiB `put` ops across 32 concurrent clients (ops/s, p50/p95/p99 latency, CPU ms, peak RSS).
2. **Large-file streaming**: 1 GiB sequential upload & download over SFTP and FTPS TLS 1.3 (MiB/s, CPU % per GiB/s, peak RSS).
3. **Connection concurrency**: 100 & 500 idle authenticated sessions (`Pss` per connection, latency under load).
4. **Defender stress**: 5,000 auth-failure attempts/sec from rotating IPs (memory bound verification, zero OOM, valid-user p99 unaffected).
