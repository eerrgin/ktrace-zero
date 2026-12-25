mod ring;

use ring::{AsyncSink, RttHistogram};
use libbpf_rs::MapCore;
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
            .progs_mut()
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
