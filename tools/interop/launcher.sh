#!/usr/bin/env bash
# Run from FrostWire's desktop directory.
set -euo pipefail

suite=com.frostwire.search.relay.icebridge.client.RustRelayLaunchTest
methods=(theRealRustProgramStartsRespawnsAndStops)
if [[ "${RUNNER_OS:-}" == Windows ]]; then
  python=python
else
  python=python3
  methods+=(aStaleRealRustChildIsStoppedWhenOnlyTheJarRuns)
fi
filters=()
for method in "${methods[@]}"; do
  filters+=(--tests "$suite.$method")
done

# Gradle does not track changes to the external binary.
./gradlew test --rerun "${filters[@]}" >&2

# JUnit assumptions can skip every selected test and still give Gradle a green build.
"$python" - "build/test-results/test/TEST-$suite.xml" "${methods[@]}" <<'PY'
import sys
import xml.etree.ElementTree as ET

report, *expected = sys.argv[1:]
passed = {case.attrib["name"] for case in ET.parse(report).findall("testcase") if len(case) == 0}
for method in expected:
    if method + "()" not in passed:
        sys.exit(f"{method} missing, skipped or failed in {report}")
    print(f"- Passed `{method}`")
PY
