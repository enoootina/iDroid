#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Runs the guest tests that check themselves (each prints "done" when everything held) on
# the device, one ikernel per test, and the host-side tests. Needs scripts/build.sh and
# scripts/build-guest.sh to have run. Stops a system booted with scripts/boot.sh; with
# IDROID_TARGET=app the tests run on the app's firmware beside the app's system, which goes
# on (scripts/run.sh); with IDROID_TARGET=local they run on this machine (arm64 Linux), no
# device and no adb.
#   scripts/test-guest.sh [test...]
cd "$(dirname "$0")/.."
TESTS="${*:-foundation installtxn spawn fork xpcreply xpcburst manyports portsets surfacetiles bigdir volattr pwritev setattrlist clone mementry mainpanel panelpower workloops workloop_sync bootfixes killed mincore persona settid isa portchurn devid workgroup remapshare vmcopy sendonce machnotify rwlock condtarget semshare surfaceport network aio hidmotion timebase once torch quickactions}"
# Android SELinux can deny the shell user pathname Unix sockets. The app and
# local targets run this by default. A shell with permission can request it explicitly.
if [ -z "$*" ] && [ "${IDROID_TARGET:-shell}" != shell ]; then TESTS="$TESTS loopdgram"; fi
logs=$(mktemp -d "${TMPDIR:-/tmp}/idroid-guest-tests.XXXXXX") || exit 1
trap 'rm -rf "$logs"' 0
trap 'exit 130' 2
trap 'exit 143' 15

run_logged() {
  test_name=$1; shift
  test_log=$(mktemp "$logs/test.XXXXXX") || return 1
  test_status=0
  echo "run     $test_name"
  "$@" >"$test_log" 2>&1 || test_status=$?
  test_done=0
  # read succeeds only for a complete line, not a trailing partial "done".
  while IFS= read -r line; do
    if [ "$line" = done ]; then test_done=1; break; fi
  done <"$test_log"
  if [ "$test_status" -eq 0 ] && [ "$test_done" -eq 1 ]; then
    echo "ok      $test_name"
    return 0
  fi
  echo "FAILED  $test_name (exit=$test_status, done=$test_done)"
  echo "--- $test_name: last 80 lines, at most 16384 bytes ---"
  tail -n 80 "$test_log" | tail -c 16384
  echo
  return 1
}

run_guest() (
  # CI assertions need their stderr, not multi-GB core files. Keep this limit
  # inside the local guest runner; device runs and manual debugging are unchanged.
  if [ "${CI:-}" = true ] && [ "${IDROID_TARGET:-shell}" = local ]; then ulimit -c 0 || :; fi
  exec scripts/run.sh "$@"
)

failed=0
for t in $TESTS; do
  run_logged "$t" run_guest "/usr/local/bin/$t" || failed=1
done
if [ -z "$*" ]; then
  run_logged "locktest (host)" scripts/test-host.sh || failed=1
fi
exit $failed
