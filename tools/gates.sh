#!/usr/bin/env bash
# The gates every commit on icebridge-rs must pass. Run from anywhere.
# COVERAGE_FLOOR is a ratchet: raise it when coverage rises, never lower it.
set -euo pipefail
cd "$(dirname "$0")/.."
COVERAGE_FLOOR="${COVERAGE_FLOOR:-95}"

cargo fmt --check
cargo clippy --all-targets -- -D warnings
# the fuzz harnesses are test code and live in their own workspace
if [ -f fuzz/Cargo.toml ]; then
  cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings
fi
cargo test
# dependency policy (deny.toml); skipped when cargo-deny is not installed (CI always runs it)
if command -v cargo-deny >/dev/null 2>&1; then cargo deny --locked check; else echo "gates: cargo-deny not installed, skipping (cargo install cargo-deny)"; fi
# the DHT rendezvous is an optional feature: lint it, run its network test and its examples
cargo clippy --all-targets --features dht -- -D warnings
cargo test --features dht --test test_dht
cargo test --features dht --doc dht
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
python3 -m unittest discover -s tests/tools
# Coverage is measured once there is code to measure (more than the crate root).
if [ "$(find src -name '*.rs' | wc -l | tr -d ' ')" -gt 1 ]; then
  python3 tools/check_doc_examples.py src
  cargo llvm-cov --summary-only --ignore-filename-regex 'src/testing.rs' --fail-under-lines "$COVERAGE_FLOOR"
else
  echo "gates: no modules yet, coverage floor ($COVERAGE_FLOOR) starts with the first one"
fi
