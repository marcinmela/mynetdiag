#!/usr/bin/env bash
# Runs the fault lab's integration tests on Linux, as a user with passwordless sudo:
# crates/lagtrail-lab/tests/scenarios.rs (the scenarios themselves, S09),
# crates/lagtrail-lab/tests/dns.rs (the DNS scenarios, S21),
# crates/lagtrail-lab/tests/network.rs (the network scenarios, S21 part 2) and
# crates/lagtrail-lab/tests/diagnosis.rs (the diagnosis engine on each scenario, S10). Without
# arguments it fails unless every lab test of both files ran and passed, so a test that silently
# stops running is noticed. Arguments go to the test binaries (e.g. a test name filter); then
# the count is not checked.
#
# LAGTRAIL_LAB_KEEP=1 keeps the last test's lab for `sudo lab/lab.sh status`.
# LAGTRAIL_LAB_DUMP=<dir> keeps each diagnosis test's report and findings as JSON.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

sudo -n lab/lab.sh preflight
files=(crates/lagtrail-lab/tests/scenarios.rs crates/lagtrail-lab/tests/dns.rs
  crates/lagtrail-lab/tests/network.rs crates/lagtrail-lab/tests/diagnosis.rs)
expected=$(cat "${files[@]}" | grep -c '^#\[ignore = "needs the Linux fault lab')
log=$(mktemp)
trap 'rm -f "$log"' EXIT

cargo test -p lagtrail-lab --locked --test scenarios --test dns --test network --test diagnosis -- --ignored --test-threads=1 "$@" 2>&1 |
  tee "$log"

if [[ $# -eq 0 ]]; then
  # One "test result" line per test binary.
  passed=$(sed -n 's/^test result: ok\. \([0-9]*\) passed.*/\1/p' "$log" | awk '{ n += $1 } END { print n + 0 }')
  if [[ $passed != "$expected" ]]; then
    echo "run-tests.sh: expected $expected lab tests to pass, ${passed:-none} did" >&2
    exit 1
  fi
  echo "run-tests.sh: all $expected lab tests passed"
fi
