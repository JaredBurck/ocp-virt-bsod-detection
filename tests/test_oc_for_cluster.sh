#!/usr/bin/env bash
# The "oc" of the container images picks the client that fits the cluster. No cluster needed.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
export BSOD_OC_CLIENTS_DIR="$WORK/clients" TMPDIR="$WORK/tmp" FAKE_SERVER="" LOG="$WORK/log"
mkdir -p "$TMPDIR"
bad=0
check() { if [ "$2" = "$3" ]; then echo "PASS: $1"; else echo "FAIL: $1: expected '$3', got '$2'"; bad=1; fi; }

mapfile -t minors < <(jq -r '.clients[].kubernetes_minor' "$ROOT/shared/oc-clients.json")
for m in "${minors[@]}"; do
  mkdir -p "$BSOD_OC_CLIENTS_DIR/$m"
  cat > "$BSOD_OC_CLIENTS_DIR/$m/oc" <<'STUB'
#!/bin/bash
me=$(basename "$(dirname "$0")")
if [ "$1" = version ]; then
  echo asked >> "$LOG"
  [ -n "$FAKE_SERVER" ] || { echo '{"clientVersion":{"minor":"99"}}'; exit 1; }
  echo "{\"clientVersion\":{\"minor\":\"99\"},\"serverVersion\":{\"minor\":\"$FAKE_SERVER\"}}"
else
  printf '%s' "$me:"; printf '[%s]' "$@"; exit 7
fi
STUB
  chmod +x "$BSOD_OC_CLIENTS_DIR/$m/oc"
done
oc() { bash "$ROOT/scripts/lib/oc-for-cluster.sh" "$@"; }
pick() { rm -f "$TMPDIR/.bsod-oc-client"; FAKE_SERVER="$1"; oc get x | cut -d: -f1; }

# Kubernetes 1.25 to 1.36 are OCP 4.12 to 5.0. Every one needs a client at most one minor version away.
for m in $(seq 25 36); do
  got=$(pick "$m")
  check "Kubernetes 1.$m: client 1.$got is close enough" "$(( got - m >= -1 && got - m <= 1 ))" 1
done
for m in "${minors[@]}"; do check "Kubernetes 1.$m uses its own client" "$(pick "$m")" "$m"; done
check "OCP 4.19 has two that fit and uses the newer one, 4.20" "$(pick 32)" 33
check "a version with a plus sign" "$(pick 33+)" 33
check "a newer cluster uses the newest client" "$(pick 60)" "${minors[-1]}"
check "an older cluster uses the oldest client" "$(pick 20)" "${minors[0]}"

rm -f "$TMPDIR/.bsod-oc-client"; : > "$LOG"; FAKE_SERVER=33
out=$(oc get vm "a b" ''); rc=$?
check "options and exit code are passed on" "$out/$rc" "33:[get][vm][a b][]/7"
oc get x >/dev/null; oc get y >/dev/null
check "the cluster is asked only once" "$(grep -c . "$LOG")" 1
: > "$LOG"; check "without an answer: the newest client" "$(pick "")" "${minors[-1]}"
FAKE_SERVER=31; check "and it asks again on the next call" "$(oc get x | cut -d: -f1)" 31

# The range above must include the releases that we test. OCP 4.x has Kubernetes 1.(x+13), 5.0 has 1.36.
newest=$(jq -r '.tested_ocp_versions | last' "$ROOT/shared/virtio-win-thresholds.json")
check "this test covers the newest tested release" "$newest" "5.0"

# The download of the clients, with a curl that answers like a server behind a redirect.
export WORK
mkdir -p "$WORK/bin" "$WORK/pack"
# It writes its second line late, as a slow oc does.
printf '#!/bin/sh\necho Client Version: test\nsleep 0.2\necho Kustomize Version: test\nexit $?\n' > "$WORK/pack/oc"; chmod +x "$WORK/pack/oc"
tar -czf "$WORK/good.tgz" -C "$WORK/pack" oc
cat > "$WORK/bin/curl" <<'STUB'
#!/bin/bash
out="" follow=0
while [ $# -gt 0 ]; do
  case "$1" in -o) out="$2"; shift ;; -[a-zA-Z]*L*) follow=1 ;; esac
  shift
done
if [ "$follow" = 1 ] && [ "$ANSWER" = good ]; then cp "$WORK/good.tgz" "$out"; else echo "<html>Moved</html>" > "$out"; fi
echo -n "HTTP 200, 5 bytes from https://other.example"
STUB
chmod +x "$WORK/bin/curl"
jq -n --arg sum "$(sha256sum < "$WORK/good.tgz" | cut -d' ' -f1)" \
  '{mirror: "https://m.example", clients: [{kubernetes_minor: 30, version: "1", file: "f.tgz", sha256: $sum}]}' > "$WORK/list.json"
install_clients() {
  ANSWER="$1" PATH="$WORK/bin:$PATH" bash "$ROOT/scripts/lib/install-oc-clients.sh" "$WORK/list.json" "$WORK/new" 2>&1
}
install_clients good >/dev/null; check "a client behind a redirect is installed" "$?:$(test -x "$WORK/new/30/oc" && echo yes)" "0:yes"
rm -rf "$WORK/new"; text=$(install_clients page)
check "a wrong file ends the build" "$?:$(test -e "$WORK/new/30/oc" && echo yes)" "1:"
check "and the message shows what came" "$(grep -c "other.example\|<html>Moved" <<<"$text")" 2
[ "$bad" -eq 0 ] && echo "test_oc_for_cluster.sh: all passed"
exit "$bad"
