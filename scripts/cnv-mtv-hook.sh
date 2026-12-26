#!/usr/bin/env bash
#
# cnv-mtv-hook.sh -- entry point of the gate image. MTV runs it as a hook.
#
# MTV gives a hook two files, /tmp/hook/workload.yml (the source VM) and
# /tmp/hook/plan.yml, and no way to pass options. Its Hook resource has only a
# "playbook" field, which arrives as /tmp/hook/playbook.yml. This hook does not
# run Ansible: it reads its settings from that field, one "key: value" per line:
#
#   step: PreHook                   PreHook (default) or PostHook
#   strict: true                    default true
#   require-guest-evidence: false   default false
#
# PreHook checks the source VM and exits 1 to stop its migration.
# PostHook checks the imported VM. It only reports: the VM has already moved.
#
# Without a workload.yml this runs cnv-win-bsod-audit.sh with the given options.
set -uo pipefail

HOOK_DIR="${BSOD_HOOK_DIR:-/tmp/hook}"
SCRIPTS="${BSOD_SCRIPTS_DIR:-/scripts}"

[ -e "$HOOK_DIR/workload.yml" ] || exec "$SCRIPTS/cnv-win-bsod-audit.sh" "$@"
export HOME="${BSOD_HOOK_HOME:-/tmp}"   # oc writes a cache there

# MTV only shows that a hook failed. The reason is in the pod's log, and in its
# termination message for "oc describe pod".
stop() { { echo "$1" > /dev/termination-log; } 2>/dev/null; exit 1; }
fail() { echo "ERROR: $1"; stop "$1"; }

step="PreHook" strict="true" guest="false"
if [ -s "$HOOK_DIR/playbook.yml" ]; then
  while IFS= read -r line || [ -n "$line" ]; do   # the last line may have no newline
    line=$(sed -E 's/[[:space:]]*(#.*)?$//' <<<"$line")
    case "$line" in ""|---) continue ;; esac
    case "$line" in
      "step: PreHook"|"step: PostHook") step="${line#*: }" ;;
      "strict: true"|"strict: false") strict="${line#*: }" ;;
      "require-guest-evidence: true"|"require-guest-evidence: false") guest="${line#*: }" ;;
      *) fail "unknown setting in the Hook's playbook field: '$line'" ;;
    esac
  done < "$HOOK_DIR/playbook.yml"
fi
ARGS=()
[ "$strict" = "true" ] && ARGS+=(--strict)
[ "$guest" = "true" ] && ARGS+=(--require-guest-evidence)

source_json=$(python3 "$SCRIPTS/lib/mtv-source.py" --workload "$HOOK_DIR/workload.yml" --plan "$HOOK_DIR/plan.yml" 2>&1) \
  || fail "$source_json"

# Is the target this cluster? MTV's own cluster has a provider without a URL.
IFS=$'\x1f' read -r id target_name target_ns < <(
  jq -r '[.id, .target_name, .target_namespace] | join("\u001f")' <<<"$source_json")
IFS=$'\x1f' read -r dest dest_ns < <(python3 - "$HOOK_DIR/plan.yml" <<'PY'
import sys
import yaml
dest = (yaml.safe_load(open(sys.argv[1])).get("provider") or {}).get("destination") or {}
print(dest.get("name") or "", dest.get("namespace") or "", sep="\x1f")
PY
)
if [ -n "$dest" ]; then
  url=$(oc get provider.forklift.konveyor.io "$dest" -n "$dest_ns" -o jsonpath='{.spec.url}' 2>&1) \
    || fail "cannot read the target provider $dest: $url"
  [ -n "$url" ] && ARGS+=(--remote-target)
fi

if [ "$step" = "PreHook" ]; then
  out=$("$SCRIPTS/cnv-mtv-source-check.sh" --workload "$HOOK_DIR/workload.yml" --plan "$HOOK_DIR/plan.yml" "${ARGS[@]}")
  rc=$?
  echo "$out"
  [ "$rc" -eq 0 ] || stop "$(grep -m1 -E '^ *\[FAIL\]|^ERROR' <<<"$out" || grep -m1 -F '[NOT CHECKED]' <<<"$out" || echo "the check failed")"
  exit 0
fi

# --- PostHook ---
# Up to MTV 2.11 this runs seconds after MTV creates the VM, before the guest agent reports.
# From 2.12, MTV first waits for the restarts of a Windows VM from VMware. The VM has no OS
# label either way, so the OS of the source is passed on.
if jq -e '.guest_class == "other"' <<<"$source_json" >/dev/null; then
  jq -r '"NOT_APPLICABLE: guest is not Windows (\(.guest_os))"' <<<"$source_json"
  exit 0
fi
if [[ " ${ARGS[*]} " == *" --remote-target "* ]]; then
  echo "The VM moved to a different cluster. Run cnv-win-bsod-audit.sh there."
  exit 0
fi
# MTV labels the VM with the source ID. The name can differ from the source.
found=$(oc get vm -n "$target_ns" -l "vmID=$id" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null)
os=$(jq -r '.vm.spec.template.metadata.annotations["vm.kubevirt.io/os"] // ""' <<<"$source_json")
BSOD_SOURCE_GUEST_OS="$os" "$SCRIPTS/cnv-win-bsod-audit.sh" --no-color --per-vm-only "${ARGS[@]}" "$target_ns" "${found:-$target_name}"
echo "PostHook result: exit $?. This step only reports; it does not change the migration."
echo "Windows can restart several times after a migration, also after MTV has finished. Collect the guest files when it no longer restarts. Run cnv-win-bsod-audit.sh again after that: this step has no guest files, and up to MTV 2.11 it runs before Windows has started."
exit 0
