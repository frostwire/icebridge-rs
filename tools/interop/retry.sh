#!/usr/bin/env bash
# Gradle downloads can hit Maven Central's rate limit even with the mirror.
set -eu
for attempt in 1 2 3; do
  "$@" && exit 0
  [ "$attempt" = 3 ] && exit 1
  echo "$1 failed (attempt $attempt), retrying in 60 s"
  sleep 60
done
