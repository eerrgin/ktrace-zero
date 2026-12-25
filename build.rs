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
