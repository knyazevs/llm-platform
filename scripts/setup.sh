#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
command -v cargo >/dev/null || { echo 'Install Rust: https://rustup.rs/'; exit 1; }
[ -f .env ] || cp .env.example .env
cargo build --release --bins
printf '%s\n' 'Built. Start: ./target/release/llm-gateway serve'
