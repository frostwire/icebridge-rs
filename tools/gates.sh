#!/usr/bin/env bash
# The gates every commit on icebridge-rs must pass. Run from anywhere.
# COVERAGE_FLOOR is a ratchet: raise it when coverage rises, never lower it.
set -euo pipefail
cd "$(dirname "$0")/.."
COVERAGE_FLOOR="${COVERAGE_FLOOR:-95}"

cargo fmt --check
# Audit before Clippy can update either lockfile. CI always runs the audit.
if command -v cargo-deny >/dev/null 2>&1; then
  make deny
else
  echo "gates: cargo-deny not installed, skipping (cargo install cargo-deny)"
fi
cargo clippy --all-targets -- -D warnings
# the fuzz harnesses are test code and live in their own workspace
if [ -f fuzz/Cargo.toml ]; then
  cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings
fi
cargo test
# the DHT is on by default: the crate and the relay must build and run without it too
cargo clippy --all-targets --no-default-features -- -D warnings
cargo test --no-default-features --test test_miner_and_binary
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
python3 -m unittest discover -s tests/tools
# Coverage is measured once there is code to measure (more than the crate root).
if [ "$(find src -name '*.rs' | wc -l | tr -d ' ')" -gt 1 ]; then
  python3 tools/check_doc_examples.py src
  cargo llvm-cov --summary-only --ignore-filename-regex 'src/testing.rs' --fail-under-lines "$COVERAGE_FLOOR"
else
  echo "gates: no modules yet, coverage floor ($COVERAGE_FLOOR) starts with the first one"
fi
