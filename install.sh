#!/usr/bin/env bash
set -euo pipefail

# ktrace-zero installer.
# In the repo: installs host packages and builds.
# Copied alone: materializes the tree beside itself, then builds.
#   bash install.sh            build only
#   bash install.sh --run      build, then sudo the profiler (blocks until SIGINT)
#   bash install.sh --push     build, then gh repo create + push
#   bash install.sh --skip-apt skip package installation

RUN=0
PUSH=0
SKIP_APT=0
for arg in "$@"; do
  case "$arg" in
    --run) RUN=1 ;;
    --push) PUSH=1 ;;
    --skip-apt) SKIP_APT=1 ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *) echo "bilinmeyen arguman: $arg" >&2; exit 2 ;;
  esac
done

write_file() {
  local dest="$1"
  mkdir -p "$(dirname "$dest")"
  cat > "$dest"
}

rust_ok() {
  command -v rustc >/dev/null 2>&1 || return 1
  local ver major minor
  ver="$(rustc --version | awk '{print $2}')"
  major="${ver%%.*}"
  minor="${ver#*.}"
  minor="${minor%%.*}"
  [[ "$major" -gt 1 ]] && return 0
  [[ "$major" -eq 1 && "$minor" -ge 75 ]]
}

if [[ "$SKIP_APT" -eq 0 ]]; then
  echo "[1/4] paketler"
  sudo apt-get update
  sudo apt-get install -y clang llvm libbpf-dev libelf-dev zlib1g-dev linux-libc-dev pkg-config build-essential \
    linux-headers-"$(uname -r)" git ca-certificates curl
  if ! command -v bpftool >/dev/null 2>&1; then
    sudo apt-get install -y bpftool || sudo apt-get install -y linux-tools-common "linux-tools-$(uname -r)" || true
  fi
  if ! rust_ok; then
    echo "rustc < 1.75 veya yok; rustup stable kuruluyor"
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
  fi
  if [[ -f "$HOME/.cargo/env" ]]; then
    # shellcheck disable=SC1090
    source "$HOME/.cargo/env"
  fi
fi

SOURCE="$(cd "$(dirname "$0")" && pwd)"
if [[ -f "$SOURCE/Cargo.toml" && -f "$SOURCE/bpf/tcp_rtt.bpf.c" ]]; then
  cd "$SOURCE"
  echo "[2/4] kaynak agaci yerinde: $SOURCE"
else
  echo "[2/4] kaynak agaci yaziliyor"
  DEST="$PWD/ktrace-zero"
  mkdir -p "$DEST"
  cd "$DEST"
write_file "bpf/tcp_rtt.bpf.c" <<'KTRACE_EOF'
// SPDX-License-Identifier: GPL-2.0 OR MIT
#include <linux/bpf.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

struct rtt_event {
	__u64 ts_ns;
	__u32 pid;
	__u32 srtt_us;
	__u32 saddr;
	__u32 daddr;
	__u16 sport;
	__u16 dport;
	__u16 family;
	__u16 op;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

static __always_inline void emit(struct bpf_sock_ops *skops)
{
	struct rtt_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return;

	e->ts_ns = bpf_ktime_get_ns();
	e->pid = bpf_get_current_pid_tgid() >> 32;
	/* tcp_sock.srtt_us is stored << 3 (see tcp_rtt_estimator). */
	e->srtt_us = skops->srtt_us >> 3;
	e->saddr = skops->local_ip4;
	e->daddr = skops->remote_ip4;
	e->sport = (__u16)skops->local_port;
	/* Low 16 bits are a zero-extended __be16. */
	e->dport = bpf_ntohs((__u16)skops->remote_port);
	e->family = (__u16)skops->family;
	e->op = (__u16)skops->op;
	bpf_ringbuf_submit(e, 0);
}

SEC("sockops")
int handle_sockops(struct bpf_sock_ops *skops)
{
	switch (skops->op) {
	case BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB:
	case BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB:
		/* RTT_CB is silent until this flag is armed. */
		bpf_sock_ops_cb_flags_set(skops, BPF_SOCK_OPS_RTT_CB_FLAG);
		emit(skops);
		break;
	case BPF_SOCK_OPS_RTT_CB:
		emit(skops);
		break;
	default:
		break;
	}
	return 1;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
KTRACE_EOF

write_file "src/ring.rs" <<'KTRACE_EOF'
use io_uring::{opcode, types, IoUring};
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};

/// One counter per cache line so a writer thread and the poll thread
/// do not false-share when they touch different buckets.
#[repr(align(64))]
struct AlignedBucket(AtomicU64);

pub struct RttHistogram {
    buckets: [AlignedBucket; 4],
}

impl RttHistogram {
    pub const fn new() -> Self {
        Self {
            buckets: [
                AlignedBucket(AtomicU64::new(0)),
                AlignedBucket(AtomicU64::new(0)),
                AlignedBucket(AtomicU64::new(0)),
                AlignedBucket(AtomicU64::new(0)),
            ],
        }
    }

    pub fn record(&self, srtt_us: u32) {
        let idx = if srtt_us < 100 {
            0
        } else if srtt_us < 1_000 {
            1
        } else if srtt_us < 10_000 {
            2
        } else {
            3
        };
        self.buckets[idx].0.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> [u64; 4] {
        [
            self.buckets[0].0.load(Ordering::Relaxed),
            self.buckets[1].0.load(Ordering::Relaxed),
            self.buckets[2].0.load(Ordering::Relaxed),
            self.buckets[3].0.load(Ordering::Relaxed),
        ]
    }
}

pub struct AsyncSink {
    ring: IoUring,
    file: File,
}

impl AsyncSink {
    pub fn new(path: &str) -> std::io::Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .read(true)
            .open(path)?;
        let ring = IoUring::new(64)?;
        Ok(Self { ring, file })
    }

    /// Offset is explicit. The file is not opened O_APPEND, which would ignore it.
    /// The completion is reaped before return so `buf` can live on the stack.
    pub fn submit_write(&mut self, buf: &[u8], offset: u64) -> std::io::Result<()> {
        let fd = types::Fd(self.file.as_raw_fd());
        let entry = opcode::Write::new(fd, buf.as_ptr(), buf.len() as u32)
            .offset(offset)
            .build()
            .user_data(1);

        unsafe {
            self.ring.submission().push(&entry).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::WouldBlock, "submission queue full")
            })?;
        }
        self.ring.submit_and_wait(1)?;
        let cqe = self
            .ring
            .completion()
            .next()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::Other, "missing completion"))?;
        let wrote = cqe.result();
        if wrote < 0 {
            return Err(std::io::Error::from_raw_os_error(-wrote));
        }
        if wrote as usize != buf.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                format!("short write {wrote}"),
            ));
        }
        Ok(())
    }
}
KTRACE_EOF

write_file "src/main.rs" <<'KTRACE_EOF'
mod ring;

use ring::{AsyncSink, RttHistogram};
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::flag;
use std::env;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[repr(C)]
#[derive(Clone, Copy)]
struct RttEvent {
    ts_ns: u64,
    pid: u32,
    srtt_us: u32,
    saddr: u32,
    daddr: u32,
    sport: u16,
    dport: u16,
    family: u16,
    op: u16,
}

fn name_is(name: impl AsRef<OsStr>, expected: &str) -> bool {
    name.as_ref() == OsStr::new(expected)
}

fn cgroup2_mount() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let mounts = fs::read_to_string("/proc/mounts")?;
    for line in mounts.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 && parts[2] == "cgroup2" {
            return Ok(PathBuf::from(parts[1]));
        }
    }
    Ok(PathBuf::from("/sys/fs/cgroup"))
}

/// Default attach target is this process's cgroup, not the whole machine.
/// Set KTRACE_CGROUP=/sys/fs/cgroup to widen it.
fn own_cgroup() -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Ok(path) = env::var("KTRACE_CGROUP") {
        return Ok(PathBuf::from(path));
    }
    let mount = cgroup2_mount()?;
    let self_cg = fs::read_to_string("/proc/self/cgroup")?;
    for line in self_cg.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            if rest.is_empty() || rest == "/" {
                return Ok(mount);
            }
            return Ok(mount.join(rest.trim_start_matches('/')));
        }
    }
    Err("cgroup v2 satiri yok (/proc/self/cgroup)".into())
}

fn find_object() -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Ok(path) = env::var("KTRACE_OBJ") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!("KTRACE_OBJ yok: {}", path.display()).into());
    }
    let mut candidates = vec![PathBuf::from("bpf/tcp_rtt.bpf.o")];
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("../../bpf/tcp_rtt.bpf.o"));
            candidates.push(dir.join("../bpf/tcp_rtt.bpf.o"));
        }
    }
    for candidate in &candidates {
        if candidate.is_file() {
            return Ok(candidate.clone());
        }
    }
    Err("bpf/tcp_rtt.bpf.o bulunamadi. clang kurulu iken cargo build calistirin.".into())
}

fn writer_loop(hist: Arc<RttHistogram>, stop: Arc<AtomicBool>) {
    let mut sink = match AsyncSink::new("/tmp/ktrace_rtt.log") {
        Ok(sink) => sink,
        Err(err) => {
            eprintln!("io_uring sink acilamadi: {err}");
            return;
        }
    };
    let mut offset = fs::metadata("/tmp/ktrace_rtt.log")
        .map(|meta| meta.len())
        .unwrap_or(0);
    while !stop.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(200));
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let [b0, b1, b2, b3] = hist.snapshot();
        let line = format!("<100us={b0} 100us-1ms={b1} 1ms-10ms={b2} >10ms={b3}\n");
        if let Err(err) = sink.submit_write(line.as_bytes(), offset) {
            eprintln!("io_uring write: {err}");
            break;
        }
        offset += line.len() as u64;
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // signal-hook flips the flag to true. Starting at true would never stop.
    let stop = Arc::new(AtomicBool::new(false));
    flag::register(SIGINT, Arc::clone(&stop))?;
    flag::register(SIGTERM, Arc::clone(&stop))?;

    let cgroup_path = own_cgroup()?;
    let obj_path = find_object()?;
    let mut object = libbpf_rs::ObjectBuilder::default()
        .open_file(&obj_path)?
        .load()?;

    let cgroup = File::open(&cgroup_path)?;
    let pin_path = Path::new("/sys/fs/bpf/ktrace_tcp_rtt");
    if let Some(mut prog) = object
        .progs_mut()
        .find(|prog| name_is(prog.name(), "handle_sockops"))
    {
        if let Err(err) = prog.pin(pin_path) {
            eprintln!("pin atlandi ({}): {err}", pin_path.display());
        }
    } else {
        return Err("handle_sockops programi yok".into());
    }

    let link = {
        let prog = object
            .progs()
            .find(|prog| name_is(prog.name(), "handle_sockops"))
            .ok_or("handle_sockops programi yok")?;
        prog.attach_cgroup(cgroup.as_raw_fd())?
    };

    let hist = Arc::new(RttHistogram::new());
    let hist_cb = Arc::clone(&hist);
    let map = object
        .maps()
        .find(|map| name_is(map.name(), "events"))
        .ok_or("events ringbuf yok")?;

    let mut builder = libbpf_rs::RingBufferBuilder::new();
    builder.add(&map, move |data: &[u8]| {
        if data.len() < std::mem::size_of::<RttEvent>() {
            return 0;
        }
        let event = unsafe { std::ptr::read_unaligned(data.as_ptr().cast::<RttEvent>()) };
        if event.srtt_us > 0 {
            hist_cb.record(event.srtt_us);
        }
        0
    })?;
    let rb = builder.build()?;

    let writer = {
        let hist_w = Arc::clone(&hist);
        let stop_w = Arc::clone(&stop);
        thread::spawn(move || writer_loop(hist_w, stop_w))
    };

    eprintln!(
        "ktrace-zero cgroup={} obj={}",
        cgroup_path.display(),
        obj_path.display()
    );

    while !stop.load(Ordering::Relaxed) {
        if let Err(err) = rb.poll(Duration::from_millis(200)) {
            let text = err.to_string();
            if stop.load(Ordering::Relaxed) || text.contains("Interrupted") || text.contains("EINTR")
            {
                break;
            }
            return Err(err.into());
        }
    }

    let _ = writer.join();
    drop(link);
    if pin_path.exists() {
        match fs::remove_file(pin_path) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => eprintln!("unpin: {err}"),
        }
    }
    eprintln!("ktrace-zero temiz sekilde kapatildi.");
    Ok(())
}
KTRACE_EOF

write_file "build.rs" <<'KTRACE_EOF'
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=bpf/tcp_rtt.bpf.c");

    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_else(|_| "x86_64".into());
    let target = match arch.as_str() {
        "aarch64" => "arm64",
        "x86_64" => "x86",
        other => other,
    };

    let status = Command::new("clang")
        .args([
            "-O2",
            "-g",
            "-Wall",
            "-target",
            "bpf",
            &format!("-D__TARGET_ARCH_{target}"),
            "-c",
            "bpf/tcp_rtt.bpf.c",
            "-o",
            "bpf/tcp_rtt.bpf.o",
        ])
        .status();

    match status {
        Ok(code) if code.success() => {}
        Ok(code) => {
            println!("cargo:warning=clang bpf derlemesi basarisiz (exit {code})");
        }
        Err(err) => {
            println!("cargo:warning=clang calismadi: {err}");
        }
    }
}
KTRACE_EOF

write_file "Cargo.toml" <<'KTRACE_EOF'
[package]
name = "ktrace-zero"
version = "0.1.0"
edition = "2021"
license = "MIT"
description = "eBPF sock_ops ring buffer, cache-line RTT histogram, io_uring writer"
publish = false

[dependencies]
io-uring = "0.7"
libbpf-rs = "0.24"
signal-hook = "0.3"

[profile.release]
lto = "thin"
codegen-units = 1
KTRACE_EOF

write_file "LICENSE" <<'KTRACE_EOF'
MIT License

Copyright (c) 2026 eerrgin

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
KTRACE_EOF

write_file "README.md" <<'KTRACE_EOF'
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
KTRACE_EOF

write_file ".gitignore" <<'KTRACE_EOF'
/target
*.bpf.o
KTRACE_EOF

fi

echo "[3/4] bpf + release derleme"
if ! command -v clang >/dev/null 2>&1; then
  echo "clang yok" >&2
  exit 1
fi
if ! rust_ok; then
  echo "rustc 1.75+ gerekli" >&2
  exit 1
fi
cargo build --release

echo "[4/4] bitti: $PWD/target/release/ktrace-zero"

if [[ "$PUSH" -eq 1 ]]; then
  git init
  git add .
  git diff --cached --quiet || git commit -m "feat: eBPF sockops ringbuf and io_uring RTT profiler"
  gh repo create ktrace-zero --public --source=. --remote=origin --push
fi

if [[ "$RUN" -eq 1 ]]; then
  echo "profiler basliyor. SIGINT temiz detach yapar. log: /tmp/ktrace_rtt.log"
  exec sudo -E "$PWD/target/release/ktrace-zero"
fi
