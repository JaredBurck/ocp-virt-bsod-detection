#!/usr/bin/env bash
# Tests scripts/lib/prom-query.sh and Gate 26 with stub `oc` and `curl`
# commands: the token stays out of process arguments, no temp file is left
# behind, and one stalled disk is reported even when other disks are healthy.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin" "$WORK/tmp"
export WORK TMPDIR="$WORK/tmp"
PASSED=0 FAILED=0
check() {  # check <description> <command...>
  local desc="$1"; shift
  if "$@"; then echo "PASS: $desc"; PASSED=$((PASSED + 1))
  else echo "FAIL: $desc"; FAILED=$((FAILED + 1)); fi
}

cat > "$WORK/bin/oc" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  "whoami -t") echo "sha256~stub-token" ;;
  *"get route"*) echo "thanos.example.test" ;;
  *"get configmap"*) echo "stub CA" ;;
  *) exec bash "$REAL_MOCK_OC" "$@" ;;
esac
STUB
# Answers from $WORK/{count,stalled}.json; records its arguments and headers.
cat > "$WORK/bin/curl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$WORK/curl-args"
query=""
while [ $# -gt 0 ]; do
  case "$1" in
    -H|--header) case "$2" in @*) cat "${2#@}" >> "$WORK/curl-headers" ;; esac; shift ;;
    --data-urlencode) query="$2"; shift ;;
  esac
  shift
done
case "$query" in *"count("*) cat "$WORK/count.json" ;; *) cat "$WORK/stalled.json" ;; esac
STUB
chmod +x "$WORK/bin/oc" "$WORK/bin/curl"
export PATH="$WORK/bin:$PATH" REAL_MOCK_OC="$PWD/tests/mock-oc.sh"

EMPTY='{"status":"success","data":{"result":[]}}'
vector() { printf '{"status":"success","data":{"result":[%s]}}' "$1"; }

gate26() {  # runs Gate 26 on a running VM; prints its verdict line
  : > "$WORK/curl-args"; : > "$WORK/curl-headers"
  MOCK_OC_FIXTURE_DIR="$PWD/tests/fixtures/gates/vmi-running" BSOD_SKIP_MICROCODE_PROBE=1 \
    BSOD_OC_RETRIES=0 bash scripts/cnv-win-bsod-audit.sh --verbose --per-vm-only --only-gate 26 \
    bsod-test 2>&1 | grep -iE 'stall' | grep -E '\[(WARN|FAIL|UNKN| OK )\]' | head -1
}

vector '{"metric":{},"value":[0,"3"]}' > "$WORK/count.json"
vector '{"metric":{"device":"sdb"},"value":[0,"1"]}' > "$WORK/stalled.json"
out=$(gate26)
check "one stalled disk among three is a WARN" grep -q '\[WARN\]' <<<"$out"
check "the stalled disk is named" grep -q 'sdb' <<<"$out"
check "the token reached curl" grep -q 'Bearer sha256~stub-token' "$WORK/curl-headers"
check "the token is not in curl's arguments" test "$(grep -c stub-token "$WORK/curl-args")" = 0
check "no temp file is left behind" test -z "$(ls -A "$WORK/tmp")"

echo "$EMPTY" > "$WORK/stalled.json"
check "no stalled disk is OK" grep -q '\[ OK \]' <<<"$(gate26)"

echo "$EMPTY" > "$WORK/count.json"
out=$(gate26)
check "no data is UNKNOWN" grep -q '\[UNKN\]' <<<"$out"
check "no data says so" grep -qi 'no disk data' <<<"$out"

: > "$WORK/count.json"
out=$(gate26)
check "a failed query is UNKNOWN" grep -q '\[UNKN\]' <<<"$out"
check "a failed query is not called missing data" grep -qi 'query failed' <<<"$out"

# The first query works and the second fails: never report this as healthy.
vector '{"metric":{},"value":[0,"3"]}' > "$WORK/count.json"
: > "$WORK/stalled.json"
check "a half-failed check is UNKNOWN" grep -q '\[UNKN\]' <<<"$(gate26)"

echo "test_prom_query.sh: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
