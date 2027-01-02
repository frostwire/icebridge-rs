# Makefile for icebridge-rs. The commit gates live in tools/gates.sh; this adds formal verification.
.PHONY: help gates deny msrv release verify

default: help
CARGO_CMD=/usr/bin/env cargo
# Formal verification of src/kernels.rs (docs/verification.md): the pinned Anneal release, and where
# the receipt and the captured MIR/Lean artifacts go.
ANNEAL_VERSION?=0.2.0-alpha.17
ANNEAL_OUT=target/anneal
# The oldest Rust that Cargo.toml promises to build with.
MSRV=$(shell sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)

help: ## List the targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-8s %s\n", $$1, $$2}'

gates: ## The commit gates (tools/gates.sh: fmt, clippy, tests, deny, docs, coverage)
	./tools/gates.sh

# libfuzzer-sys also requires NCSA and never ships, so skip fuzz license checks
# without widening the license allowlist for the root workspace.
deny: ## Audit the library and the Android one, and check fuzz advisories and sources
	cargo deny --locked check
	cargo deny --manifest-path jni/Cargo.toml --locked check
	cargo deny --manifest-path fuzz/Cargo.toml --locked check advisories sources

msrv: ## Type-check with the oldest Rust that Cargo.toml promises (needs that toolchain)
	${CARGO_CMD} +$(MSRV) check --all-targets --all-features --locked

release: ## Plan the release of VERSION on every channel; GO=1 does the steps that are left
	@test -n "$(VERSION)" || (echo "usage: make release VERSION=0.0.5 [GO=1]"; exit 2)
	python3 tools/release.py --version $(VERSION) $(if $(GO),--go) $(if $(CARD),--card)

# Anneal checks the Lean proofs in verify/ against the MIR of src/kernels.rs. It runs on x86-64 Linux
# only; cargo-anneal and its pinned toolchain (rustc capture, Lean 4) install on first use.
verify: ## Formally verify src/kernels.rs with Anneal (x86-64 Linux; docs/verification.md)
	@if [ "$$(uname -s)-$$(uname -m)" != "Linux-x86_64" ]; then \
		echo "make verify: Anneal $(ANNEAL_VERSION) runs on x86-64 Linux only (CI runs verify.yml); see docs/verification.md"; \
		exit 2; fi
	@${CARGO_CMD} anneal --version 2>/dev/null | grep -qF "$(ANNEAL_VERSION)" || \
		${CARGO_CMD} install --locked cargo-anneal@$(ANNEAL_VERSION)
	${CARGO_CMD} anneal setup --clear-old </dev/null
	mkdir -p $(ANNEAL_OUT)
	${CARGO_CMD} anneal verify --request verify/request.json --receipt-out $(ANNEAL_OUT)/receipt.json \
		--artifacts $(ANNEAL_OUT)/artifacts --overwrite-artifacts

.PHONY: jni jni-clippy jni-test jni-android
jni: ## Build the native library for the host
	cargo build --release --locked --manifest-path jni/Cargo.toml

jni-clippy: ## Check JNI formatting and lints
	cargo fmt --manifest-path jni/Cargo.toml --check
	cargo clippy --locked --manifest-path jni/Cargo.toml --all-targets -- -D warnings

jni-test: jni ## Exercise the native library in a JVM with a saved identity
	cargo test --locked --manifest-path jni/Cargo.toml
	python3 -c 'import json,sys; sys.stdout.buffer.write(bytes.fromhex(next(f["file"] for f in json.load(open("spec/vectors/identity_record.json"))["files"] if f["name"].startswith("saved by Java"))))' | \
	java -ea -Djava.library.path="$${CARGO_TARGET_DIR:-jni/target}/release" jni/tests/com/frostwire/android/core/IceBridgeNative.java $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml)

jni-android: ## Link both 64-bit Android libraries with cargo-ndk (API 26)
	cd jni && cargo ndk -t arm64-v8a -t x86_64 -P 26 -o target/jniLibs build --release --locked
