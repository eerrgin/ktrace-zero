# ktrace-zero

**An educational Linux networking observability prototype** that samples TCP smoothed round-trip time (SRTT) through eBPF sock_ops, transfers events through a BPF ring buffer, aggregates latency buckets in cache-line-aligned Rust atomics, and writes periodic snapshots with io_uring.

> **Scope:** this is a learning and experimentation project, not a production monitoring agent, network security product, or benchmark suite. The kernel-side collector runs on Linux with the required privileges. A browser demonstration, if hosted separately, is illustrative only and does not load eBPF.

## Architecture

| Component | Responsibility |
| --- | --- |
| bpf/tcp_rtt.bpf.c | Arms BPF_SOCK_OPS_RTT_CB_FLAG on active and passive TCP establishment and emits SRTT events to a 16 MiB BPF ring buffer. |
| src/main.rs | Loads the BPF object through libbpf-rs, attaches the sockops program to a cgroup v2, polls events, and handles SIGINT/SIGTERM cleanup. |
| src/ring.rs | Aggregates samples into four cache-line-aligned atomic counters and writes snapshots through an io_uring submission/completion queue. |
| build.rs | Compiles the BPF C source with Clang for the BPF target. |

Data path:

TCP sock_ops callback → BPF ring buffer → libbpf-rs poller → interval + cumulative Rust histogram → io_uring → /tmp/ktrace_rtt.jsonl

The collector writes one JSON Lines record approximately every 200 ms. Each record contains interval bucket counts, lifetime cumulative bucket counts, and BPF ring-buffer reservation failures. Buckets are <100 µs, 100 µs–1 ms, 1–10 ms, and ≥10 ms.

## Requirements

- Linux with cgroup v2 and a kernel that supports the required sockops, BPF ring-buffer, and io_uring features.
- Clang/LLVM with BPF target support.
- libbpf development headers, pkg-config, libelf and zlib development packages.
- Rust toolchain (stable; Rust 1.75+ is the declared minimum).
- Root or equivalent capabilities to load/attach the BPF program and access the selected cgroup.

The checked-in installer currently targets Ubuntu/Debian-style systems. Other distributions may need equivalent package names and manual setup.

## Build and run (Ubuntu)

    git clone https://github.com/eerrgin/ktrace-zero.git
    cd ktrace-zero
    bash install.sh
    sudo -E ./target/release/ktrace-zero

Or use the installer's combined mode:

    bash install.sh --run

Stop with Ctrl-C or SIGTERM. The collector attempts to detach and remove its pin during normal shutdown. Read the output with:

    tail -f /tmp/ktrace_rtt.jsonl

### Scope of collection

By default, the process resolves its current cgroup v2 path. Set KTRACE_CGROUP=/sys/fs/cgroup to explicitly select a broader cgroup subtree. **That can widen collection to unrelated workloads.** Only do so on systems you own or administer and where monitoring is authorized.

Set KTRACE_OBJ=/absolute/path/to/tcp_rtt.bpf.o to select a BPF object explicitly.

## Important measurement and privacy limitations

- The histogram reports cumulative counts; it does not currently calculate percentiles, throughput, packet loss, or per-connection time series.
- The BPF event structure contains IPv4 address and port fields, but the current Rust callback only consumes srtt_us; it does not write those endpoint fields to the log.
- The PID field is populated from the current task context in the BPF callback. In kernel callback contexts this must **not** be treated as a reliable attribution of the owning userspace process.
- The event structure currently carries IPv4 fields only. IPv6 endpoint addresses are not decoded by this prototype.
- Ring-buffer reservation failures are counted in the BPF event_drops map and exported as dropped_interval / dropped_total. These are telemetry-buffer losses, not network packet loss.
- Metrics are written to /tmp/ktrace_rtt.jsonl by default (override with KTRACE_METRICS); this is a local diagnostic output, not a durable telemetry store.
- Results depend on kernel version, traffic pattern, cgroup placement, CPU scheduling, and system load. Do not compare runs as controlled benchmarks without a separate methodology.

## Student lab and browser dashboard

- Browser dashboard: [web/index.html](web/index.html). It imports a real JSONL measurement file locally, charts RTT buckets and ring-buffer reservation failures, and exports CSV. It does not load eBPF or send files to a server.
- Clearly labeled demonstration data: [web/sample-metrics.jsonl](web/sample-metrics.jsonl).
- Turkish hands-on lab: [docs/STUDENT-LAB-TR.md](docs/STUDENT-LAB-TR.md).

The dashboard plots per-interval sample counts, not latency percentiles. Its demo data is illustrative and must not be presented as a real measurement.

## Educational technical notes

See [docs/ERGIN-KAPLAN-ILERI-TEKNIK-NOTLAR.md](docs/ERGIN-KAPLAN-ILERI-TEKNIK-NOTLAR.md) for the Turkish student guide, and [docs/ADVANCED_TECHNICAL_NOTES.md](docs/ADVANCED_TECHNICAL_NOTES.md) for the English technical reference. Both cover the event lifecycle, SRTT fixed-point representation, ring-buffer design, cache-line alignment, io_uring write lifecycle, observability limitations, and suggested student exercises.

## Development and validation

    cargo test
    cargo build --release

The GitHub Actions workflow builds the userspace crate and BPF object on Ubuntu. A passing CI build is a compile-time check; it does **not** prove that the program can load or attach on every target kernel. Runtime validation requires a suitable Linux host and authorized privileges.

## License and attribution

- Rust userspace code: MIT; see LICENSE.
- BPF C source: dual-licensed under MIT or GPL-2.0-only as declared by its SPDX header (GPL-2.0-only OR MIT); see LICENSE-GPL-2.0.txt.
- Third-party Rust crates and system libraries retain their own licenses; see THIRD_PARTY_NOTICES.md and each upstream project for exact terms.

This repository does not require Grok, xAI, or another generative-AI service at runtime. The current source tree contains no such API integration. This statement describes the inspected source tree, not the historical authorship of every line.

## Project showcase

Part of the Ergin Kaplan technical projects collection:

**[Ergin Kaplan — Technical Projects](https://eerrgin.github.io/ergin-kaplan/)**

Project source: [github.com/eerrgin/ktrace-zero](https://github.com/eerrgin/ktrace-zero)

---

Created and maintained by **Ergin Kaplan**.
