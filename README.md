# ktrace-zero

TCP smoothed RTT, taken from `sock_ops` without a copy into a `BPF_MAP_TYPE_RINGBUF`, counted into cache-line aligned atomics, and appended with `io_uring`.

The browser console next to this repo is a live stand-in. It does not load eBPF. The kernel program runs only on Linux, as root, via [`install.sh`](install.sh).

## What actually runs

| Piece | Role |
| --- | --- |
| `bpf/tcp_rtt.bpf.c` | On active and passive establish, arms `BPF_SOCK_OPS_RTT_CB_FLAG`, then emits `srtt_us >> 3` into a 16 MiB ring. |
| `src/ring.rs` | Four `#[repr(align(64))]` atomic buckets: `<100us`, `100us-1ms`, `1ms-10ms`, `>10ms`. `AsyncSink` writes with an explicit offset, not `O_APPEND`. |
| `src/main.rs` | Loads the object with libbpf, attaches to this process's cgroup v2, polls `events`, and on SIGINT/SIGTERM drops the link and unpins `/sys/fs/bpf/ktrace_tcp_rtt`. |
| `build.rs` | Invokes `clang -target bpf` so `cargo build` produces `bpf/tcp_rtt.bpf.o`. |

A poll thread records. A writer thread snapshots every 200 ms into `/tmp/ktrace_rtt.log`. The buckets sit on separate cache lines so those two threads do not false-share.

## Fixes versus the naive installer

- `BPF_SOCK_OPS_RTT_CB` never fires until `bpf_sock_ops_cb_flags_set(..., BPF_SOCK_OPS_RTT_CB_FLAG)` runs on establish. Passive accepts are armed too.
- `signal_hook::flag` sets the flag to **true**. A loop that waits for `true` to become false never exits.
- `/sys/fs/bpf/...` after `bpftool prog load` is a pinned **program**, not the ring buffer. Userspace opens the object and polls the `events` map.
- `O_APPEND` ignores the write offset. The sink opens the file without append and tracks the cursor.
- Default cgroup is the caller's, not the machine root. Widen with `KTRACE_CGROUP=/sys/fs/cgroup`.

## Install and run

Ubuntu 24.04 or newer, kernel with cgroup v2 (default), clang, and libbpf headers. Rust 1.75+ (the script installs rustup if `apt`'s rustc is older).

```bash
git clone https://github.com/eerrgin/ktrace-zero.git
cd ktrace-zero
bash install.sh --run
```

`install.sh` alone installs packages and builds. `--run` execs the release binary under sudo. `--push` creates the GitHub repo with `gh`. A lone copy of `install.sh` materializes the tree, then builds.

Stop with Ctrl-C. The process detaches sock_ops and deletes the pin before it prints `ktrace-zero temiz sekilde kapatildi.`

```bash
tail -f /tmp/ktrace_rtt.log
```

Override the object path with `KTRACE_OBJ` if the `.o` is not next to the source tree.

## Layout of one sample

```text
struct rtt_event {
    u64 ts_ns;
    u32 pid;
    u32 srtt_us;   /* microseconds, already >> 3 */
    u32 saddr;     /* IPv4 only; zero on v6 */
    u32 daddr;
    u16 sport;     /* host order */
    u16 dport;     /* host order */
    u16 family;
    u16 op;
};
```

Handshake samples with `srtt_us == 0` are delivered and ignored by the histogram.

## License

MIT for the userspace crate. The eBPF object is Dual MIT/GPL so the kernel accepts the helpers.
