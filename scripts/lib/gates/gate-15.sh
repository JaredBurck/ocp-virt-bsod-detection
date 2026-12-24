#!/usr/bin/env bash
# gate-15.sh -- Gate 15 (per-VM scope).
#
# Extracted verbatim from scripts/cnv-win-bsod-audit.sh in v0.29.0. That script
# had grown to 3,313 lines with almost every gate inline in one per-VM loop, and
# several of this project's own recorded defects (Gate 4's host-model gap, Gate
# 12's TSC lookup, Gate 15/16's evidence parsing) were single-branch errors
# buried in exactly that kind of block -- each found by live-cluster observation
# rather than by reading.
#
# PURE MOVE: the body below is byte-identical to what it replaced, including
# the absence of `local` declarations. Gate bodies read and write variables the
# audit script's per-VM loop owns (_F[], v, current_ns, os, vmi_exists, the
# CACHED_* fetches and their O(1) index directories) and bash's dynamic scoping
# makes that work unchanged from a sourced function. Adding `local` would be a
# behaviour change, not a cleanup, because nothing currently proves gates do not
# read each other's leftovers -- so it is deliberately NOT done in the same
# commit as the move.
#
# LINT CONTRACT (SC2154): the caller owns `v`, `current_ns`, `os`,
# `_vmi_guest_os`, the `_F[]` field array and the CACHED_* fetches, setting them
# before dispatching here. This file is linted standalone, so that loop is
# invisible to the linter and it reports them unassigned. That is the documented
# interface, not an oversight.
# shellcheck disable=SC2154
#
# Sourced by scripts/cnv-win-bsod-audit.sh; not executable on its own.

gate_15_evaluate_vm() {
  # ---- GATE 15: guest virtio-win version (stream-aware; KCS-7141291) ----
  if gate_enabled 15; then
    set_gate 15 "7141291"
    info "-- Gate 15: guest virtio-win version (stream-aware) --"
    guest_root="${BSOD_GUEST_EVIDENCE_DIR:-./bsod-qga-collect}"
    guest_dir=""
    for candidate in \
        "$guest_root/pre-flight/vms/$current_ns/$v/guest" \
        "$guest_root/vms/$current_ns/$v/guest" \
        "$guest_root/$current_ns/$v/guest"; do
      if [ -d "$candidate" ]; then
        guest_dir="$candidate"
        break
      fi
    done
    guest_ver=""
    if [ -n "$guest_dir" ]; then
      if [ -f "$guest_dir/virtio_version.txt" ]; then
        # collect-windows-guest-info.ps1 writes this file via PowerShell
        # 5.1's `Out-File -Encoding utf8`, which ALWAYS prepends a 3-byte
        # UTF-8 BOM (0xEF 0xBB 0xBF) -- PS 5.1 has no `-Encoding
        # utf8NoBOM` (CLAUDE.md's "PowerShell scripts must target PS 5.1"
        # pitfall). Confirmed live 2026-08-13: a real registry-sourced
        # "1.9.57" collected from a live Windows guest came through as
        # "\xef\xbb\xbf""1.9.57" and graded [WARN] unparseable_version
        # instead of its real stream verdict -- the single highest-value
        # evidence this framework collects (per the "Guest-side evidence"
        # peer-review issue) had never once been successfully parsed on
        # any real PS-5.1 collection before this fix, on either AMD review
        # cluster or this repo's own first live QGA run. `tr -d
        # '[:space:]'` does not strip a BOM (not whitespace), so strip it
        # explicitly first. `insights-rules/plugins/common.py::parse_version`
        # has the matching fix on the Python side.
        guest_ver=$(sed '1s/^\xef\xbb\xbf//' "$guest_dir/virtio_version.txt" | tr -d '[:space:]' | head -c 32)
      fi
      if [ -z "$guest_ver" ] && [ -f "$guest_dir/drv_list.csv" ]; then
        guest_ver=$(awk -F',' '
          NR==1 {
            for (i=1;i<=NF;i++) {
              h=tolower($i); gsub(/"/,"",h)
              if (h ~ /devicename|device name/) dn=i
              if (h ~ /driverversion|driver version|version/) dv=i
            }
            next
          }
          {
            name=tolower($dn); gsub(/"/,"",name)
            ver=$dv; gsub(/"/,"",ver); gsub(/[^0-9.]/,"",ver)
            if (name ~ /virtio|red hat/ && ver ~ /^[0-9]+\.[0-9]+/) {
              print ver; exit
            }
          }' "$guest_dir/drv_list.csv" 2>/dev/null || true)
      fi
    fi
    if [ -n "$guest_ver" ]; then
      evaluate_driver_version_stream "$guest_ver"
      case "$DRIVER_VERDICT" in
        FAIL)
          if [ "${DRIVER_VERDICT_REASON:-}" = "below_tooling_floor" ]; then
            # F-06: cite the COLLECTION utility article, not the BSOD-trigger
            # one. See the WARN arm below for the full rationale -- the same
            # divergence existed on both severities.
            set_gate 15 "7128506"
            flag "guest virtio-win $guest_ver is below the ${TOOLING_FLOOR:-1.9.41} floor this framework's own collection tooling requires -- driver-inventory and remediation steps may fail or return incomplete data. Update virtio-win before relying on guest-side evidence (KCS-7128506)"
            set_gate 15 "7141291"
          else
            flag "guest virtio-win $guest_ver -- stream $STREAM FAIL (threshold < ${STREAM_FAIL:-n/a}) (KCS-7141291)"
          fi
          ;;
        WARN)
          if [ "${DRIVER_VERDICT_REASON:-}" = "binary_format_version" ]; then
            warn "guest virtio-win '$guest_ver' looks like a Windows binary DriverVersion (Win32_PnPSignedDriver build number), not the virtio-win package version -- cannot evaluate stream threshold. Re-run with a registry-sourced package version (bsod-textfile-collector.ps1 / collect-windows-guest-info.ps1)."
          elif [ "${DRIVER_VERDICT_REASON:-}" = "at_stream_max" ]; then
            # F-03: scored as gate 22 (`platform`, weight 0), not gate 15
            # (`driver`, 1.5). On a capped stream this is the ONLY reachable
            # verdict at any driver version -- the ceiling sits below the fix
            # baselines -- so as a driver finding it put an identical 4.50 on
            # every VM in the fleet for something only an OCP upgrade can
            # clear. Still a visible WARN; it just stops inflating the tier.
            #
            # set_gate is restored to 15 immediately below and that restore is
            # LOAD-BEARING: the OS-compatibility WARN that follows this block
            # would otherwise inherit gate 22 and silently score 0 too.
            set_gate 22 "7141291" ""
            warn "guest virtio-win $guest_ver is at the ceiling available for stream $STREAM (max ${STREAM_MAX:-n/a}) -- the BSOD fixes above it are not shippable on this OCP release, so this is a platform coverage limit rather than a VM-level defect. Remediation is an OCP upgrade, not a driver update (KCS-7141291)"
            set_gate 15 "7141291"
          elif [ "${DRIVER_VERDICT_REASON:-}" = "below_tooling_floor" ]; then
            # F-06 (v0.25.0 peer review follow-up). Emitted under KCS-7128506
            # rather than Gate 15's default KCS-7141291, because 7128506
            # ("Windows guest data collection") is a UTILITY article that
            # shared/risk-scoring.json deliberately excludes from
            # kcs_trigger_articles -- "how to collect data" is not "this
            # causes a BSOD". This finding says the driver is too old for the
            # COLLECTION TOOLING, which is a tooling-capability statement.
            #
            # That distinction is worth real score. Python has always cited
            # 7128506 here and scored 3.15 (WARN 3 x driver 1.5 x
            # GENERAL-KNOWLEDGE 0.7); bash cited 7141291 and scored 4.50
            # (KCS-VALIDATED). Same finding, two numbers -- and the
            # (severity, gate, kcs)-keyed contract vectors could never catch
            # it, because they never see which kcs the audit script passes.
            # Reachable in production on el8_6 (OCP 4.12) and el9_2
            # (OCP 4.13-4.15) for any version below the stream ceiling.
            #
            # As elsewhere, the restore to 7141291 is load-bearing for the
            # OS-compatibility WARN emitted after this block.
            set_gate 15 "7128506"
            warn "guest virtio-win $guest_ver is below the ${TOOLING_FLOOR:-1.9.41} floor this framework's own collection tooling requires, and stream $STREAM caps at ${STREAM_MAX:-n/a} so no newer driver is available -- guest-side evidence may be incomplete until OCP is upgraded (KCS-7128506)"
            set_gate 15 "7141291"
          elif [ "${DRIVER_VERDICT_REASON:-}" = "unparseable_version" ]; then
            warn "guest virtio-win version '$guest_ver' is not a parseable package version -- cannot evaluate stream threshold. This is NOT a pass. Re-collect with a registry-sourced package version (bsod-textfile-collector.ps1 / collect-windows-guest-info.ps1); KCS-7141291."
          else
            warn "guest virtio-win $guest_ver -- stream $STREAM WARN (confirm against thresholds; KCS-7141291)"
          fi
          ;;
        PASS)
          ok "guest virtio-win $guest_ver -- stream $STREAM PASS"
          ;;
        *)
          # R-01: never let an unrecognized verdict string fall through to
          # ok(). The previous `*)` catch-all mapped EVERYTHING that was not
          # FAIL/WARN to a green PASS line, so any future verdict value (or a
          # library that failed before setting DRIVER_VERDICT) would print
          # `[ OK ] guest virtio-win <value> -- stream <s> PASS` on the
          # framework's most important guest check. Fail safe instead.
          unknown "guest virtio-win verdict for $v could not be interpreted (verdict='${DRIVER_VERDICT:-unset}', version='$guest_ver') -- treat as unassessed, not as a pass (KCS-7141291)"
          ;;
      esac
    else
      unknown "guest virtio-win version not available for $v -- run cnv-qga-fleet-collect.sh or collect-windows-guest-info.ps1 (cluster API cannot read in-guest drivers; KCS-7141291)"
    fi
    # N-06 (Wave 7, R-47): guest-OS-support axis -- distinct from the
    # stream-version verdict above and evaluated unconditionally (even
    # when guest_ver is empty), because for the legacy OSes this can flag
    # no virtio-win '1.9.x' package this framework tracks ever claimed to
    # support the OS at all, independent of what driver version (if any)
    # is actually installed.
    evaluate_guest_os_driver_compatibility "$os" "$guest_ver"
    if [ "${OS_COMPAT_VERDICT:-}" = "INCOMPATIBLE" ]; then
      warn "guest OS '$os' (${OS_COMPAT_OS_NAME:-legacy Windows}) is not a Red Hat Certified OpenShift Virtualization guest OS (KCS 4234591 -- https://access.redhat.com/articles/4234591) and has no supported virtio-win driver in the '1.9.x' family this framework tracks${OS_COMPAT_CEILING:+ (last known-supported package: $OS_COMPAT_CEILING)} -- a driver-version bump alone cannot fix BSODs here; this is a platform-migration conversation, not a driver-update one (KCS-7141291, shared/virtio-win-guest-os-support.json)"
    fi

    # wave-b-win2k8: KCS-7149435 -- Windows Server 2008 (NT 6.0 kernel ONLY,
    # never 2008 R2/NT 6.1, which already has SHA-2 code-signing support)
    # cannot validate SHA-2 code-signed VirtIO drivers (vioscsi/viostor)
    # without KB4474419, causing an INACCESSIBLE_BOOT_DEVICE (0x7B) BSOD loop
    # after migration. The generic top-10 InstalledKBs.json collection is NOT
    # sufficient evidence of absence, and collect-windows-guest-info.ps1
    # (PowerShell 5.1, Get-PnpDevice) cannot even run on this guest OS -- a
    # dedicated downlevel cmd.exe probe (scripts/collect-win2k8-kb-probe.cmd)
    # writing KB4474419Status.txt is required. Mirrors
    # check_win2k8_sha2_signing() in insights-rules/plugins/bsod_driver_checks.py:
    # this can only ever WARN (confirmed absent) or be UNKNOWN (probe never
    # run) -- it never OKs from any evidence other than the dedicated probe's
    # own PRESENT marker. Scored under gate 15/driver via set_gate's KCS
    # override, same pattern as the at_stream_max/below_tooling_floor
    # branches above; restored to 7141291 afterward since nothing else in
    # this function currently follows it, matching their own defensive style.
    if echo "$os" | grep -Eqi '(win2k8|windows.{0,12}server.{0,4}2008)' \
       && ! echo "$os" | grep -Eqi '(win2k8r2|2008[[:space:]]*r2)'; then
      set_gate 15 "7149435" "0x7B"
      _kb2k8_status=""
      if [ -n "$guest_dir" ] && [ -f "$guest_dir/KB4474419Status.txt" ]; then
        _kb2k8_status=$(cat "$guest_dir/KB4474419Status.txt" 2>/dev/null)
      fi
      if echo "$_kb2k8_status" | grep -q 'PROBE_RAN=1'; then
        if echo "$_kb2k8_status" | grep -q 'KB4474419=ABSENT'; then
          warn "KB4474419 confirmed ABSENT via the dedicated downlevel probe on this Windows Server 2008 (NT 6.0) guest -- SHA-2 code-signed VirtIO drivers (vioscsi/viostor) cannot be validated or loaded, causing an INACCESSIBLE_BOOT_DEVICE (0x7B) BSOD loop after migration. Fix on the SOURCE VM before migration: install KB4474419, set msahci Start=0 and pciide Start=3, download the legacy virtio-win-1.9.12 ISO (last release supporting NT 6.0), stage the nine 2k8 INFs via pnputil, reboot and shut down cleanly -- then migrate. The post-migration first boot still needs a temporary SATA boot interface before reverting to VirtIO (KCS-7149435)"
        else
          ok "KB4474419 (SHA-2 code-signing support) confirmed present via the dedicated downlevel probe on this Windows Server 2008 (NT 6.0) guest (KCS-7149435)"
        fi
      else
        unknown "guest OS '$os' is Windows Server 2008 (NT 6.0) but the dedicated KB4474419 probe (scripts/collect-win2k8-kb-probe.cmd) has not been run -- a top-10 InstalledKBs.json hotfix list does not confirm absence, so this cannot pass from that data alone. collect-windows-guest-info.ps1 requires PowerShell 5.1, which is unavailable on this guest OS (KCS-7149435)"
      fi
      set_gate 15 "7141291"
    fi
  fi
}
