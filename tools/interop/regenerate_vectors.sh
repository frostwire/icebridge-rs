#!/usr/bin/env bash
# Regenerate the wire test vectors from the Java reference implementation.
#
# usage: tools/interop/regenerate_vectors.sh <frostwire-checkout> <output-dir>
#
# Runs FrostWire's IceBridgeVectorsTest in write mode, so the JSON is produced by the production
# classes (and every decode vector is asserted on them while it is written). CI diffs the output
# against spec/vectors; locally, point <output-dir> at spec/vectors to refresh them.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <frostwire-checkout> <output-dir>" >&2
  exit 2
fi
frostwire="$(cd "$1" && pwd)"
mkdir -p "$2"
out="$(cd "$2" && pwd)"

cd "$frostwire/desktop"
ICEBRIDGE_VECTORS_WRITE_DIR="$out" ./gradlew test --tests '*IceBridgeVectorsTest' --rerun-tasks
ls -1 "$out"
