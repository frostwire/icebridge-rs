#!/usr/bin/env bash
# Regenerate the wire test vectors from the Java reference implementation.
#
# usage: tools/interop/regenerate_vectors.sh <frostwire-checkout> <output-dir>
#
# Two generators, both running the production classes:
#   1. FrostWire's own IceBridgeVectorsTest in write mode (codecs: packet, relay, IBP1, NODE_META,
#      fragments). Every decode vector is asserted on the Java side while it is written.
#   2. tools/interop/java/AuthVectorGen.java and AppVectorGen.java from this repository (identity,
#      handshake, per-packet protection; the application protocols), compiled against the FrostWire build with a Gradle init script, so the
#      FrostWire checkout itself is never modified.
# CI diffs the output against spec/vectors; locally, point <output-dir> at spec/vectors to refresh.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <frostwire-checkout> <output-dir>" >&2
  exit 2
fi
here="$(cd "$(dirname "$0")" && pwd)"
frostwire="$(cd "$1" && pwd)"
mkdir -p "$2"
out="$(cd "$2" && pwd)"

cd "$frostwire/desktop"
ICEBRIDGE_VECTORS_WRITE_DIR="$out" ./gradlew test --tests '*IceBridgeVectorsTest' --rerun-tasks

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
ICEBRIDGE_CP_OUT="$work/cp.txt" ./gradlew -q -I "$here/classpath.init.gradle" printRuntimeClasspath
mkdir -p "$work/classes"
javac -proc:none -cp "$(cat "$work/cp.txt")" -d "$work/classes" \
  "$here/java/AuthVectorGen.java" "$here/java/AppVectorGen.java" "$here"/java/*Vectors.java
java --enable-native-access=ALL-UNNAMED -cp "$work/classes:$(cat "$work/cp.txt")" \
  com.frostwire.search.relay.icebridge.udp.AuthVectorGen "$out"
java --enable-native-access=ALL-UNNAMED -cp "$work/classes:$(cat "$work/cp.txt")" \
  com.frostwire.search.relay.AppVectorGen "$out"
ls -1 "$out"
