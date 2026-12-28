#!/usr/bin/env bash
# Cross-layer bash verdict test harness (CR-1).
# Sources evaluate_driver_version_stream() from scripts/lib/driver-verdict.sh
# and validates each shared test vector produces the expected verdict.
#
# Requirements: bash, jq
# Usage: bash tests/test_bash_verdict.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

VECTORS_FILE="$REPO_ROOT/shared/driver-verdict-test-vectors.json"
THRESHOLDS_FILE="$REPO_ROOT/shared/virtio-win-thresholds.json"

if ! command -v jq >/dev/null 2>&1; then
  echo "SKIP: jq is required but not installed"
  exit 0
fi

if [ ! -f "$VECTORS_FILE" ]; then
  echo "SKIP: $VECTORS_FILE not found"
  exit 0
fi

if [ ! -f "$THRESHOLDS_FILE" ]; then
  echo "SKIP: $THRESHOLDS_FILE not found"
  exit 0
fi

DRIVER_BASELINE=$(jq -r '.remediation_baseline' "$THRESHOLDS_FILE")
TOOLING_FLOOR=$(jq -r '.tooling_floor' "$THRESHOLDS_FILE")

# Source the production verdict functions (single source of truth).
# source-path=SCRIPTDIR makes the source= path resolve relative to THIS
# file rather than the caller's cwd. Without it shellcheck could not
# follow the library, so every variable this harness sets for the library
# to read (DRIVER_BASELINE, TOOLING_FLOOR, STREAM_*) looked unused and
# raised SC2034 -- six warnings that made `shellcheck -x tests/*.sh` exit
# non-zero for anyone following CLAUDE.md, while CI stayed green because
# its matrix never linted this file.
# shellcheck source-path=SCRIPTDIR
# shellcheck source=../scripts/lib/driver-verdict.sh
source "$REPO_ROOT/scripts/lib/driver-verdict.sh"

PASS_COUNT=0
FAIL_COUNT=0
TOTAL=0
FAILURES=""

NUM_VECTORS=$(jq '.vectors | length' "$VECTORS_FILE")

for i in $(seq 0 $((NUM_VECTORS - 1))); do
  VERSION=$(jq -r ".vectors[$i].version" "$VECTORS_FILE")
  STREAM=$(jq -r ".vectors[$i].stream" "$VECTORS_FILE")
  EXPECTED=$(jq -r ".vectors[$i].expected" "$VECTORS_FILE")
  NOTE=$(jq -r ".vectors[$i].note" "$VECTORS_FILE")

  STREAM_FAIL=$(jq -r --arg s "$STREAM" '.streams[$s].fail // empty' "$THRESHOLDS_FILE")
  STREAM_WARN=$(jq -r --arg s "$STREAM" '.streams[$s].warn // empty' "$THRESHOLDS_FILE")
  STREAM_MAX=$(jq -r --arg s "$STREAM" '.streams[$s].max // empty' "$THRESHOLDS_FILE")

  # Required, empty for PASS. A verdict that matches for another reason can change the score.
  EXPECTED_REASON=$(jq -r ".vectors[$i] | if has(\"expected_reason\") then .expected_reason else \"MISSING\" end" "$VECTORS_FILE")

  DRIVER_VERDICT=""
  DRIVER_VERDICT_REASON=""
  evaluate_driver_version_stream "$VERSION"

  TOTAL=$((TOTAL + 1))
  if [ "${DRIVER_VERDICT_REASON:-}" != "$EXPECTED_REASON" ]; then
    FAIL_COUNT=$((FAIL_COUNT + 1))
    FAILURES="${FAILURES}  FAIL: version=$VERSION stream=$STREAM -> reason '${DRIVER_VERDICT_REASON:-<none>}', expected '$EXPECTED_REASON' ($NOTE)\n"
    echo "  FAIL: version=$VERSION stream=$STREAM -> reason '${DRIVER_VERDICT_REASON:-<none>}', expected '$EXPECTED_REASON' ($NOTE)"
  elif [ "$DRIVER_VERDICT" = "$EXPECTED" ]; then
    PASS_COUNT=$((PASS_COUNT + 1))
    echo "  PASS: version=$VERSION stream=$STREAM -> $DRIVER_VERDICT${EXPECTED_REASON:+ ($EXPECTED_REASON)} ($NOTE)"
  else
    FAIL_COUNT=$((FAIL_COUNT + 1))
    FAILURES="${FAILURES}  FAIL: version=$VERSION stream=$STREAM -> got $DRIVER_VERDICT, expected $EXPECTED ($NOTE)\n"
    echo "  FAIL: version=$VERSION stream=$STREAM -> got $DRIVER_VERDICT, expected $EXPECTED ($NOTE)"
  fi
done

echo ""
echo "Bash verdict test results: $PASS_COUNT/$TOTAL passed, $FAIL_COUNT failed"

# N-06 (Wave 7, R-47): os_compat_vectors -- guest-OS-support axis, a SEPARATE
# function (evaluate_guest_os_driver_compatibility) from the stream-version
# axis tested above.
OS_SUPPORT_FILE="$REPO_ROOT/shared/virtio-win-guest-os-support.json"
if [ ! -f "$OS_SUPPORT_FILE" ]; then
  echo "SKIP: $OS_SUPPORT_FILE not found -- skipping os_compat_vectors"
else
  NUM_OS_VECTORS=$(jq '.os_compat_vectors | length' "$VECTORS_FILE")
  for i in $(seq 0 $((NUM_OS_VECTORS - 1))); do
    OS_HINT=$(jq -r ".os_compat_vectors[$i].os_hint" "$VECTORS_FILE")
    OS_VERSION=$(jq -r ".os_compat_vectors[$i].version" "$VECTORS_FILE")
    OS_EXPECTED=$(jq -r ".os_compat_vectors[$i].expected" "$VECTORS_FILE")
    OS_NOTE=$(jq -r ".os_compat_vectors[$i].note" "$VECTORS_FILE")

    OS_COMPAT_VERDICT=""
    evaluate_guest_os_driver_compatibility "$OS_HINT" "$OS_VERSION"

    TOTAL=$((TOTAL + 1))
    if [ "${OS_COMPAT_VERDICT:-}" = "$OS_EXPECTED" ]; then
      PASS_COUNT=$((PASS_COUNT + 1))
      echo "  PASS: os_hint=$OS_HINT version=$OS_VERSION -> '${OS_COMPAT_VERDICT:-}' ($OS_NOTE)"
    else
      FAIL_COUNT=$((FAIL_COUNT + 1))
      FAILURES="${FAILURES}  FAIL: os_hint=$OS_HINT version=$OS_VERSION -> got '${OS_COMPAT_VERDICT:-}', expected '$OS_EXPECTED' ($OS_NOTE)\n"
      echo "  FAIL: os_hint=$OS_HINT version=$OS_VERSION -> got '${OS_COMPAT_VERDICT:-}', expected '$OS_EXPECTED' ($OS_NOTE)"
    fi
  done
fi

# Gate 10: does the driver have the multiqueue fix, and does the machine type use it?
# insights-rules/tests/test_storage_checks.py tests the same machine types.
expect() { # expect <wanted> <got> <what>
  TOTAL=$((TOTAL + 1))
  if [ "$1" = "$2" ]; then
    PASS_COUNT=$((PASS_COUNT + 1)); echo "  PASS: $3 -> $2"
  else
    FAIL_COUNT=$((FAIL_COUNT + 1)); echo "  FAIL: $3 -> got '$2', expected '$1'"
    FAILURES="${FAILURES}  FAIL: $3 -> got '$2', expected '$1'\n"
  fi
}
# shellcheck disable=SC2034 # read by multiqueue_fix_verdict
MULTIQUEUE_FIX_BASELINE=1.9.53
while read -r want ver; do
  expect "$want" "$(multiqueue_fix_verdict "$ver")" "multiqueue fix in '$ver'"
done <<'END'
fixed 1.9.53
fixed 1.9.57-2.el9
fixed 1.10.0
old 1.9.52
old 1.9.46-0.el9_4
unknown
unknown N/A
unknown 2
unknown 100.85.104.20700
END
THRESHOLDS_JSON=$(cat "$THRESHOLDS_FILE")
csv=$(mktemp)
trap 'rm -f "$csv"' EXIT
while IFS= read -r vector; do
  # A BOM and Windows line ends, as PowerShell can write them.
  { printf '\xef\xbb\xbf"DeviceName","DriverVersion"\r\n'; jq -r '.drivers[] | "\"\(.DeviceName)\",\"\(.DriverVersion)\"\r"' <<<"$vector"; } > "$csv"
  expect "$(jq -r .package <<<"$vector")" "$(package_from_builds "$csv")" "$(jq -r .name <<<"$vector")"
done < <(jq -c '.vectors[]' "$REPO_ROOT/tests/fixtures/driver-build-vectors.json")
while read -r want machine; do
  expect "$want" "$(single_queue_machine "$machine" && echo single || echo per-cpu)" "queues of $machine"
done <<'END'
single pc-q35-rhel7.6.0
single pc-q35-rhel8.2.0
per-cpu pc-q35-rhel8.4.0
per-cpu pc-q35-rhel8.6.0
per-cpu pc-q35-rhel9.4.0
per-cpu pc-q35-rhel10.0.0
single pc-q35-5.1
per-cpu pc-q35-5.2
per-cpu q35
per-cpu default(q35)
END

while IFS=$'\x1f' read -r version stream release; do
  TOTAL=$((TOTAL + 1))
  got=$(stream_for_ocp "$(cut -d. -f1-2 <<<"$version")" "$THRESHOLDS_FILE") || got=""
  if [ "$got" = "$stream${release:+ $release}" ]; then PASS_COUNT=$((PASS_COUNT + 1))
  else FAIL_COUNT=$((FAIL_COUNT + 1)); FAILURES="${FAILURES}  FAIL: OCP '$version' -> '$got', expected '$stream $release'\n"; fi
done < <(jq -r '.ocp_vectors[] | [.ocp_version, .stream, .listed_release] | join("\u001f")' "$VECTORS_FILE")

echo ""
echo "Combined bash verdict test results: $PASS_COUNT/$TOTAL passed, $FAIL_COUNT failed"

if [ "$FAIL_COUNT" -gt 0 ]; then
  echo ""
  echo "Failures:"
  printf "%b" "$FAILURES"
  exit 1
fi
