#!/usr/bin/env bash
# Run the Rust-against-Java interop scenarios (tests/interop_java.rs).
#
# usage: tools/interop/run.sh <frostwire-checkout>
#
# Builds FrostWire's runtime classpath with a Gradle init script (the checkout is not modified),
# compiles tools/interop/java/JavaPeer.java against it, and runs the scenarios with
# ICEBRIDGE_REQUIRE_JAVA=1 so a missing Java side is a failure, not a skip.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <frostwire-checkout>" >&2
  exit 2
fi
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
frostwire="$(cd "$1" && pwd)"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cd "$frostwire/desktop"
for attempt in 1 2 3; do
  ICEBRIDGE_CP_OUT="$work/cp.txt" ./gradlew -q -I "$here/classpath.init.gradle" printRuntimeClasspath && break
  [ "$attempt" = 3 ] && exit 1
  echo "classpath build failed (attempt $attempt), retrying in 60 s"; sleep 60
done
mkdir -p "$work/peer"
javac -proc:none -cp "$(cat "$work/cp.txt")" -d "$work/peer" "$here/java/JavaPeer.java" "$here/java/ControlClient.java"

cd "$repo"
ICEBRIDGE_JAVA_CP="$work/peer:$(cat "$work/cp.txt")" ICEBRIDGE_REQUIRE_JAVA=1 \
  cargo test --test interop_java -- --nocapture --test-threads=1
