#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Run upstream's tests/hostport and tests/conv, plus the known-answer self test built by mayhem/build.sh (websocket handshake + BasicAuth, the RFB server handshake and message reader,
# .kasmpasswd round trip, TURN/STUN/WebRTC policy parsers). Each check prints PASS/FAIL.
runner="$SRC/mayhem/build-test/selftest"
if [ ! -x "$runner" ]; then
  echo "missing $runner (mayhem/build.sh should have built it)" >&2
  emit_ctrf "kasmvnc-selftest" 0 1 0
  exit 1
fi
out="$("$runner" 2>/dev/null)"; rc=$?
echo "$out"
passed=$(grep -c '^PASS ' <<<"$out" || true)
failed=$(grep -c '^FAIL ' <<<"$out" || true)
expected=29
# A runner that prints fewer checks than expected (or exits non-zero) is a failure too.
if [ "$rc" -ne 0 ] || [ $((passed + failed)) -lt "$expected" ]; then
  failed=$(( failed + (expected - passed - failed > 0 ? expected - passed - failed : 1) ))
fi

# Upstream's own correctness tests from tests/ (built by mayhem/build.sh): each case prints a
# line ending in ": OK" or ": FAILED ...". <binary> <minimum number of cases>
run_upstream() {
  local bin="$SRC/mayhem/build-test/$1" min="$2" o r p f
  if [ ! -x "$bin" ]; then
    echo "missing $bin (mayhem/build.sh should have built it)" >&2
    failed=$(( failed + min )); return
  fi
  o="$("$bin" 2>/dev/null)"; r=$?
  echo "$o"
  p=$(grep -c ': OK$' <<<"$o" || true)
  f=$(grep -c ': FAILED' <<<"$o" || true)
  # A binary that exits non-zero or stops before its last case fails too.
  if [ "$r" -ne 0 ] || [ $((p + f)) -lt "$min" ]; then
    f=$(( f + (min - p - f > 0 ? min - p - f : 1) ))
  fi
  echo "tests/$1: $p passed, $f failed"
  passed=$(( passed + p )); failed=$(( failed + f ))
}
run_upstream hostport 22
run_upstream conv 64

emit_ctrf "kasmvnc-tests" "$passed" "$failed" 0
