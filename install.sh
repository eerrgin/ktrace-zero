#!/usr/bin/env bash
set -euo pipefail

# ktrace-zero installer
#   bash install.sh            install dependencies and build
#   bash install.sh --run      build and run collector (requires privileges)
#   bash install.sh --skip-apt skip system package installation

RUN=0
SKIP_APT=0
for arg in "$@"; do
  case "$arg" in
    --run) RUN=1 ;;
    --skip-apt) SKIP_APT=1 ;;
    -h|--help)
      echo "Usage: bash install.sh [--run] [--skip-apt]"
      exit 0
      ;;
    *) echo "Unknown argument: $arg" >&2; exit 2 ;;
  esac
done

rust_ok() {
  command -v rustc >/dev/null 2>&1 || return 1
  local ver major minor
  ver="$(rustc --version | awk '{print $2}')"
  major="\${ver%%.*}"
  minor="\${ver#*.}"
  minor="\${minor%%.*}"
  [[ "$major" -gt 1 ]] && return 0
  [[ "$major" -eq 1 && "$minor" -ge 75 ]]
}

if [[ "$SKIP_APT" -eq 0 ]]; then
  echo "[1/4] Installing Linux build dependencies"
  sudo apt-get update
  sudo apt-get install -y clang llvm libbpf-dev libelf-dev zlib1g-dev linux-libc-dev \
    pkg-config build-essential linux-headers-"$(uname -r)" git ca-certificates curl
  if ! rust_ok; then
    echo "Installing Rust stable (1.75 or newer required)"
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
  fi
  if [[ -f "$HOME/.cargo/env" ]]; then
    # shellcheck disable=SC1090
    source "$HOME/.cargo/env"
  fi
fi

SOURCE="$(cd "$(dirname "$0")" && pwd)"
if [[ ! -f "$SOURCE/Cargo.toml" || ! -f "$SOURCE/bpf/tcp_rtt.bpf.c" ]]; then
  echo "[2/4] This script is outside the source checkout; cloning the maintained repository"
  DEST="$PWD/ktrace-zero"
  if [[ -e "$DEST" ]]; then
    echo "Destination already exists: $DEST" >&2
    exit 1
  fi
  git clone https://github.com/eerrgin/ktrace-zero.git "$DEST"
  SOURCE="$DEST"
fi

cd "$SOURCE"
if [[ "$SKIP_APT" -eq 1 ]] && ! rust_ok; then
  echo "Rust 1.75+ is required. Install rustup or rerun without --skip-apt." >&2
  exit 1
fi

echo "[3/4] Building BPF object and Rust release binary"
cargo build --release

echo "[4/4] Build complete: $SOURCE/target/release/ktrace-zero"
echo "Metrics default to /tmp/ktrace_rtt.jsonl; override with KTRACE_METRICS."

if [[ "$RUN" -eq 1 ]]; then
  echo "Starting collector. Ctrl-C requests a clean detach."
  exec sudo -E "$SOURCE/target/release/ktrace-zero"
fi
