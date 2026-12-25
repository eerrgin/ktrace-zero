# Third-party notices

The project directly declares these Rust dependencies in Cargo.toml:

- io-uring
- libbpf-rs
- signal-hook

Their source code and license terms remain those of their respective upstream maintainers. Consult the resolved dependency versions and their bundled license files when redistributing a built artifact. This repository does not relicense those dependencies.

The BPF program includes Linux kernel UAPI headers and libbpf helper headers supplied by the target system's development packages. Those system components retain their upstream licenses.

No Grok/xAI SDK, API client, or hosted AI runtime is declared in the current Cargo.toml or referenced by the inspected application source.
