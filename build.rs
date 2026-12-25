use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=bpf/tcp_rtt.bpf.c");

    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_else(|_| "x86_64".into());
    let target = match arch.as_str() {
        "aarch64" => "arm64",
        "x86_64" => "x86",
        other => other,
    };

    let output = Command::new("clang")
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
        .output()
        .unwrap_or_else(|err| panic!("failed to execute clang for the BPF object: {err}"));

    if !output.status.success() {
        panic!(
            "BPF compilation failed ({}):\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
