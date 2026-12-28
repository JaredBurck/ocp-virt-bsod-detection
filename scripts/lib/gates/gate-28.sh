#!/usr/bin/env bash
# gate-28.sh -- Gate 28 (per-VM scope): Ceph RBD without krbd:rxbounce.
#
# Windows can change a memory page while it is being written to the disk. The kernel's RBD client
# then calculates a checksum that no longer matches, so Ceph rejects the data and it is sent again:
# more network load and higher latency. The map option krbd:rxbounce prevents this. See KubeVirt's
# runbook VMStorageClassWarning and KCS-7081070.
#
# GENERAL-KNOWLEDGE, warning only: neither source links this directly to a crash. So there is no stop
# code, no weight in the risk level (domain `platform`), and nothing here blocks a migration, not even
# an unreadable list (unknown_info).
#
# The option is copied from the storage class into the volume when the volume is created. So the
# volume decides, not the storage class as it is now.
#
# The caller owns `v`, `current_ns`, `_F[]`, VM_FILE and the CACHED_* fetches.
# shellcheck disable=SC2154
#
# Sourced by scripts/cnv-win-bsod-audit.sh; not executable on its own.

# Volumes with the problem. Same rule as lacks_rxbounce in insights-rules/parsers/ceph_volumes.py,
# both tested with tests/fixtures/rxbounce-vectors.json. Only the kernel client has the option
# (the mounter rbd-nbd does not need it), and only VMs on a block volume write to it directly.
# shellcheck disable=SC2016  # jq variables, not shell ones
_G28_JQ='def lacks_rxbounce: (.spec.csi // {}) as $csi | ($csi.volumeAttributes // {}) as $a
  | ($csi.driver // "" | endswith("rbd.csi.ceph.com")) and .spec.volumeMode == "Block"
    and ($a.mounter // "") != "rbd-nbd" and ($a.mapOptions // "" | contains("rxbounce") | not);'

# Prints <claims without a volume>, <affected claims>, <their storage classes>, separated by \u001f.
_g28_volumes() { # _g28_volumes <namespace> <claims, comma-separated> <JSON list of volumes>
  jq -r --arg ns "$1" --arg claims "$2" "$_G28_JQ"'
    ($claims | split(", ")) as $want
    | [.items[] | select(.spec.claimRef.namespace == $ns and (.spec.claimRef.name | IN($want[])))] as $found
    | [$found[] | select(lacks_rxbounce)] as $bad
    | [($want - [$found[].spec.claimRef.name] | join(", ")),
       ([$bad[].spec.claimRef.name] | unique | join(", ")),
       ([$bad[].spec.storageClassName // empty] | unique | join(", "))] | join("\u001f")' <<<"$3"
}

# Storage classes of Ceph RBD that set the option.
_g28_good_classes() {
  jq -r '[.items[] | select((.provisioner // "" | endswith("rbd.csi.ceph.com"))
    and (.parameters.mapOptions // "" | contains("rxbounce"))) | .metadata.name] | join(", ")' <<<"$1" 2>/dev/null
}

gate_28_evaluate_vm() {
  gate_enabled 28 || return 0
  set_gate 28
  info "-- Gate 28: Ceph RBD and krbd:rxbounce --"
  local claims="${_F[14]:-}" missing affected classes good
  if [ -n "${VM_FILE:-}" ]; then
    defer_note 28 "Ceph volumes: not checked, because MTV creates the new volumes during the migration"
    return
  fi
  if [ -z "$claims" ]; then
    ok "no disk on a persistent volume"
    return
  fi
  if [ "${CACHED_PV_JSON_ERR:-0}" -ne 0 ]; then
    unknown_info "the list of persistent volumes could not be read, so Ceph volumes were not checked"
    return
  fi
  IFS=$'\x1f' read -r missing affected classes < <(_g28_volumes "$current_ns" "$claims" "$CACHED_PV_JSON")
  if [ -n "$affected" ]; then
    good=$(_g28_good_classes "${CACHED_STORAGECLASSES_JSON:-}")
    warn "Ceph RBD without krbd:rxbounce: $affected (storage class ${classes:-not known}) -- Windows can cause checksum errors, so data is sent again and the storage gets slower. Fix: move the disk to ${good:+the storage class }${good:-a storage class with mapOptions krbd:rxbounce}"
  elif [ -n "$missing" ]; then
    defer_note 28 "Ceph volumes: $missing has no volume yet"
  else
    ok "no Ceph RBD block volume without krbd:rxbounce"
  fi
}
