#!/bin/sh
# Runs the Android tests. Maven Central sometimes limits downloads, so that error is retried.
cd "$(dirname "$0")"
LOG=$(mktemp)
for n in 1 2 3 4 5 6 7 8; do
  "${GRADLE9:-gradle}" -q :app:testDebugUnitTest > "$LOG" 2>&1 && { echo "ok   Android tests"; exit 0; }
  grep -q "status code 429" "$LOG" || break
  sleep 40
done
cat "$LOG"
exit 1
