#!/usr/bin/env bash
# audit-report.sh -- the text summary of cnv-win-bsod-audit.sh, and the parts of
# it that cnv-mtv-plan-gate.sh and cnv-mtv-fleet-readiness.sh share.
#
# Findings are grouped by problem, so the same problem on 40 VMs is one entry
# that lists the VMs. Text is wrapped, never cut.
#
# Uses the variables of the script that sources it.
# shellcheck disable=SC2154

# Like red/amber/green, but also printed with --summary-only.
_say() {
  [ "$JSON_MODE" != "" ] && return
  if [ "$USE_COLOR" -eq 1 ]; then printf '\033[%sm%s\033[0m\n' "$1" "$2"; else printf '%s\n' "$2"; fi
}
say_red()   { _say 31 "$*"; }
say_amber() { _say 33 "$*"; }
say_green() { _say 32 "$*"; }

# One entry per distinct problem, in the order found.
declare -a REPORT_KEYS=()
declare -A REPORT_VMS=() REPORT_COUNT=()

# report_add <severity> <gate> <kcs> <stop_code> -- text comes from finding_text
report_add() {
  local key where
  key="$1"$'\x1f'"$2"$'\x1f'"$FT_TITLE"$'\x1f'"$FT_WHY"$'\x1f'"$FT_FIX"$'\x1f'"$3"$'\x1f'"$4"
  if [ "$CURRENT_VM_NS" = "__cluster__" ]; then
    where="(cluster)"
  elif [ "$_IN_VM_LOOP" -eq 1 ]; then
    where="$CURRENT_VM_NAME"   # as _vm_label, without its subshell
    [ "${#NAMESPACES[@]}" -le 1 ] || where="$CURRENT_VM_NS/$where"
  else
    where="$CURRENT_VM_NS${VM:+/$VM}"
  fi
  [ -z "${REPORT_VMS[$key]:-}" ] && REPORT_KEYS+=("$key")
  # One VM can hit the same problem twice; name it once.
  [[ $'\n'"${REPORT_VMS[$key]:-}" == *$'\n'"$where"$'\n'* ]] && return
  REPORT_VMS[$key]="${REPORT_VMS[$key]:-}$where"$'\n'
  REPORT_COUNT[$key]=$(( ${REPORT_COUNT[$key]:-0} + 1 ))
}

# The VM name, with its namespace when more than one is audited.
_vm_label() { if [ "${#NAMESPACES[@]}" -gt 1 ]; then printf '%s/%s' "$1" "$2"; else printf '%s' "$2"; fi; }

# _wrap <first line prefix> <text>: wraps at 88 columns, indented under the text.
_wrap() {
  local line="$1" pad word empty=1
  printf -v pad '%*s' "${#1}" ''
  local -a words; read -ra words <<<"$2"
  for word in "${words[@]}"; do
    if [ "$empty" -eq 0 ] && [ $(( ${#line} + ${#word} + 1 )) -gt 88 ]; then
      printf '%s\n' "$line"; line="$pad"; empty=1
    fi
    if [ "$empty" -eq 1 ]; then line="$line$word"; empty=0; else line="$line $word"; fi
  done
  printf '%s\n' "$line"
}

# _vms <count>: "1 VM", "2 VMs".
_vms() { if [ "$1" -eq 1 ]; then printf '1 VM'; else printf '%s VMs' "$1"; fi; }
_need() { if [ "$1" -eq 1 ]; then printf '1 needs %s' "$2"; else printf '%s need %s' "$1" "$2"; fi; }

# _result_line <BLOCKED|REVIEW|CLEAR> <text>: in the color of the result.
_result_line() {
  case "$1" in
    BLOCKED) say_red " RESULT: $1. $2" ;;
    REVIEW)  say_amber " RESULT: $1. $2" ;;
    *)       say_green " RESULT: $1. $2" ;;
  esac
}

# _names <newline list>: the first 10 names, then how many are left.
_names() {
  local -a list=(); local out="" i
  mapfile -t list < <(grep . <<<"$1")
  for ((i = 0; i < ${#list[@]} && i < 10; i++)); do out="$out${out:+, }${list[$i]}"; done
  [ "${#list[@]}" -gt 10 ] && out="$out and $(( ${#list[@]} - 10 )) more (--json lists all)"
  printf '%s' "$out"
}

# _problems <severity> <color> <heading>
_problems() {
  local key sev gate title why fix kcs stop shown=0 ref
  while IFS= read -r -d '' key; do
    IFS=$'\x1f' read -r sev gate title why fix kcs stop <<<"$key"
    [ "$sev" = "$1" ] || continue
    if [ "$shown" -eq 0 ]; then echo; _say "$2" " $3"; shown=1; fi
    echo
    if [ "$gate" -eq 0 ]; then _wrap "   " "$title"; else _wrap "   Gate $gate: " "$title"; fi
    if [ "${REPORT_VMS[$key]}" = $'(cluster)\n' ]; then
      echo "     Where:  cluster settings"
    else
      _wrap "     VMs:    " "${REPORT_COUNT[$key]} of $(( TOTAL_VMS > REPORT_COUNT[$key] ? TOTAL_VMS : REPORT_COUNT[$key] )): $(_names "${REPORT_VMS[$key]}")"
    fi
    [ -n "$why" ] && _wrap "     Why:    " "$why"
    if [[ "$fix" == *": oc "* ]]; then
      # A command stays on one line, so it can be copied.
      _wrap "     Fix:    " "${fix%%: oc *}:"; echo "               oc ${fix#*: oc }"
    elif [ -n "$fix" ]; then
      _wrap "     Fix:    " "$fix"
    fi
    if [ "$sev" != "UNKNOWN" ]; then
      ref="general guidance, no KCS article"
      [ -n "$kcs" ] && ref="KCS-${kcs//,/, KCS-}"
      [ -n "$stop" ] && ref="$ref, stop code ${stop//,/, }"
      _wrap "     Ref:    " "$ref"
    fi
  done < <([ "${#REPORT_KEYS[@]}" -gt 0 ] && printf '%s\0' "${REPORT_KEYS[@]}" | sort -z -s -t $'\x1f' -k2,2n)
}

print_problems() {
  _problems FAIL 31 "ACTION REQUIRED -- fix before migrating"
  _problems WARN 33 "REVIEW"
  _problems UNKNOWN 36 "COULD NOT BE CHECKED -- not the same as passed"
}

# One entry per suggestion, with its VMs.
print_suggestions() {
  local entry title why fix key
  local -A affected=()
  [ "${#SUGGESTIONS[@]}" -gt 0 ] || return 0
  for entry in "${SUGGESTIONS[@]}"; do affected["${entry%$'\x1f'*}"]+="${entry##*$'\x1f'}"$'\n'; done
  echo; echo " SUGGESTIONS -- not a problem, and not counted in the result"
  while IFS= read -r key; do
    IFS=$'\x1f' read -r title why fix <<<"$key"
    echo; _wrap "   " "$title"
    _wrap "     VMs:    " "$(grep -c . <<<"${affected[$key]}") of $TOTAL_VMS: $(_names "${affected[$key]}")"
    _wrap "     Why:    " "$why"; _wrap "     Fix:    " "$fix"
  done < <(printf '%s\n' "${!affected[@]}" | LC_ALL=C sort)
}

# VMs that were started but have no running guest, grouped by reason.
_waiting_vms() {
  local i reason fix
  local -A by_reason=() count=()
  for i in "${!EXEC_VM_NAMES[@]}"; do
    reason="${EXEC_VM_WAIT[$i]}"
    [ -n "$reason" ] || continue
    by_reason[$reason]="${by_reason[$reason]:-}$(_vm_label "${EXEC_VM_NS[$i]}" "${EXEC_VM_NAMES[$i]}")"$'\n'
    count[$reason]=$(( ${count[$reason]:-0} + 1 ))
  done
  [ "${#by_reason[@]}" -gt 0 ] || return
  echo; say_amber " NOT RUNNING -- these VMs were started but are still waiting"
  for reason in "${!by_reason[@]}"; do
    case "$reason" in
      *"Insufficient memory"*) fix="Free up memory on the nodes or add a node, then run this again." ;;
      *"Insufficient cpu"*)    fix="Free up CPU on the nodes or add a node, then run this again." ;;
      *) fix="Find the cause with 'oc describe vmi <vm>', then run this again." ;;
    esac
    echo
    _wrap "     VMs:    " "${count[$reason]} of $TOTAL_VMS: $(_names "${by_reason[$reason]}")"
    _wrap "     Why:    " "$reason."
    _wrap "     Fix:    " "$fix"
  done
}

_vm_table() {
  local i key sev gate rest w=2 name gates
  local -A vm_gates=()
  local -a labels=()
  for key in "${REPORT_KEYS[@]}"; do
    IFS=$'\x1f' read -r sev gate rest <<<"$key"
    [ "$sev" = "UNKNOWN" ] && continue
    while IFS= read -r name; do
      [ -n "$name" ] && vm_gates[$name]="${vm_gates[$name]:-}$gate"$'\n'
    done <<<"${REPORT_VMS[$key]}"
  done
  for i in "${!EXEC_VM_NAMES[@]}"; do
    labels[i]=$(_vm_label "${EXEC_VM_NS[$i]}" "${EXEC_VM_NAMES[$i]}")
    [ "${#labels[$i]}" -gt "$w" ] && w=${#labels[$i]}
  done
  echo
  printf " %-${w}s  %-8s  %-4s  %-4s  %-11s  %s\n" "VM" "RISK" "FAIL" "WARN" "NOT CHECKED" "GATES TO REVIEW"
  for i in "${!EXEC_VM_NAMES[@]}"; do
    gates=$(printf '%s' "${vm_gates[${labels[$i]}]:-}" | sort -nu | paste -sd, | sed 's/,/, /g')
    printf " %-${w}s  %-8s  %-4s  %-4s  %-11s  %s\n" "${labels[$i]}" "${EXEC_VM_TIER[$i]}" \
      "${EXEC_VM_FAILS[$i]}" "${EXEC_VM_WARNS[$i]}" "${EXEC_VM_UNKNOWNS[$i]:-0}" "${gates:--}"
  done
}

_next_steps() {
  local n=0 key sev gate rest no_agent="" stopped_vms="" i ns cmd shown=0 dir target
  for key in "${REPORT_KEYS[@]}"; do
    IFS=$'\x1f' read -r sev gate rest <<<"$key"
    [ "$gate" = "13" ] && no_agent="$no_agent${REPORT_VMS[$key]}"
  done
  for i in "${!EXEC_VM_NAMES[@]}"; do
    [ "${EXEC_VM_RUNNING[$i]}" = "1" ] || [ -n "${EXEC_VM_WAIT[$i]}" ] || stopped_vms="$stopped_vms$(_vm_label "${EXEC_VM_NS[$i]}" "${EXEC_VM_NAMES[$i]}")"$'\n'
  done
  [ $((FINDINGS + WARNINGS + UNKNOWNS + EVIDENCE_GAP_COUNT)) -eq 0 ] && [ -z "$stopped_vms" ] && return

  echo; echo " NEXT STEPS"
  [ "$FINDINGS" -gt 0 ] && { n=$((n+1)); echo "   $n. Fix the problems under ACTION REQUIRED."; }
  [ "$WARNINGS" -gt 0 ] && { n=$((n+1)); echo "   $n. Go through the problems under REVIEW."; }
  if [ -n "$stopped_vms" ]; then
    n=$((n+1)); _wrap "   $n. " "Start these VMs if you want them fully checked: $(_names "$stopped_vms"). Some checks, and collecting guest files, need a running VM."
  fi
  if [ -n "$no_agent" ]; then
    n=$((n+1)); _wrap "   $n. " "Get the guest agent running on: $(_names "$no_agent"). Guest files cannot be collected without it."
  fi
  if [ "${#EVIDENCE_GAP_NS[@]}" -gt 0 ]; then
    n=$((n+1))
    dir=$(dirname "$0"); [ -f "$dir/cnv-qga-fleet-collect.sh" ] || dir="./scripts"
    if [ -n "$VM" ]; then
      echo "   $n. Collect files from this VM (driver version, leftover devices):"
    elif [ "${#EVIDENCE_GAP_NS[@]}" -eq 1 ]; then
      echo "   $n. Collect files from every Windows VM in the namespace (driver version, leftover devices):"
    else
      echo "   $n. Collect files from every Windows VM in each namespace (driver version, leftover devices):"
    fi
    while IFS= read -r ns; do
      [ "$shown" -eq 10 ] && { echo "      ... and $(( ${#EVIDENCE_GAP_NS[@]} - 10 )) more namespaces"; break; }
      target="--all-windows"; [ -n "$VM" ] && target="--vm $VM"
      printf -v cmd '%q --namespace %s %s --output %q' "$dir/cnv-qga-fleet-collect.sh" "$ns" "$target" \
        "${BSOD_GUEST_EVIDENCE_DIR:-./bsod-qga-collect}"
      echo "      $cmd"; shown=$((shown+1))
    done < <(printf '%s\n' "${!EVIDENCE_GAP_NS[@]}" | sort)
  fi
  n=$((n+1)); echo "   $n. Run this audit again:"
  printf '      %q' "$0"; [ "${#ORIG_ARGS[@]}" -gt 0 ] && printf ' %q' "${ORIG_ARGS[@]}"; echo
}

print_summary() {
  local i review=0 failed=${#EXEC_FAIL_VMS[@]} line ns
  local evidence="${BSOD_GUEST_EVIDENCE_DIR:-./bsod-qga-collect}"
  for i in "${!EXEC_VM_NAMES[@]}"; do
    # A VM with only missing evidence needs review; it is never a pass.
    [ "${EXEC_VM_FAILS[$i]}" -eq 0 ] \
      && [ $(( EXEC_VM_WARNS[i] + ${EXEC_VM_UNKNOWNS[$i]:-0} )) -gt 0 ] && review=$((review+1))
  done

  echo; echo "=============================================================="
  line=" RESULT: $TOTAL_VMS Windows VM(s) checked"
  if [ "$TOTAL_VMS" -eq 0 ]; then
    line=" RESULT: no Windows VMs were checked"
    if [ "$FINDINGS" -gt 0 ]; then say_red "$line"; else say_amber "$line"; fi
  elif [ $((FINDINGS + WARNINGS + UNKNOWNS)) -eq 0 ]; then
    say_green "$line: all checks passed"
  elif [ "$FINDINGS" -eq 0 ]; then
    say_amber "$line: 0 need fixes, $review need review"
  else
    say_red "$line: $failed need fixes, $review need review"
  fi
  if [ $((CLUSTER_SCOPE_FAIL_COUNT + CLUSTER_SCOPE_WARN_COUNT)) -gt 0 ]; then
    echo "         Cluster settings: $CLUSTER_SCOPE_FAIL_COUNT to fix, $CLUSTER_SCOPE_WARN_COUNT to review"
  fi
  [ "$UNKNOWNS" -gt 0 ] && \
    echo "         $UNKNOWNS check(s) could not be completed (not the same as passed)"
  [ "${#JSON_NOT_APPLICABLE[@]}" -gt 0 ] && \
    echo "         ${#JSON_NOT_APPLICABLE[@]} VM(s) run another operating system: not applicable"
  echo "=============================================================="

  if [ -n "$UNIDENTIFIED_VMS" ]; then
    i=$(grep -c . <<<"$UNIDENTIFIED_VMS")
    echo
    echo " NOT CHECKED: $i VM(s), because they have no OS label and no OS annotation."
    echo " Add both to each one (windows or linux), or use --all-vms to check them as possibly Windows:"
    head -20 <<<"$UNIDENTIFIED_VMS" | grep . | while IFS=/ read -r _u_ns _u_vm; do
      echo "   $(os_command "$_u_vm" "$_u_ns")"
    done
    [ "$i" -gt 20 ] && echo "   ... and $((i - 20)) more (--json lists all)"
  fi

  if [ "$TOTAL_VMS" -gt 0 ]; then
    _vm_table
    if gate_enabled 13; then
      echo
      echo " Guest agent (Gate 13): reporting on ${GATE_OK_COUNT[13]:-0} VM(s), not reporting on ${GATE_WARN_COUNT[13]:-0}, not running: ${GATE_DEFERRED_COUNT[13]:-0}"
    fi
  fi

  _waiting_vms
  print_problems
  print_suggestions

  if [ "${#GATE_DEFERRED_COUNT[@]}" -gt 0 ]; then
    echo; echo " SKIPPED -- these checks need a running VM"
    while IFS= read -r i; do
      case "$i" in
        6)  line="Gate 6 (live migration)" ;;
        11) line="Gate 11 (storage latency)" ;;
        13) line="Gate 13 (guest agent)" ;;
        24) line="Gate 24 (host kernel fix)" ;;
        26) line="Gate 26 (storage stalls)" ;;
        *)  line="Gate $i" ;;
      esac
      echo "   $line: ${GATE_DEFERRED_COUNT[$i]} of $TOTAL_VMS VM(s)"
    done < <(printf '%s\n' "${!GATE_DEFERRED_COUNT[@]}" | sort -n)
  fi

  if [ "${#NAMESPACES[@]}" -gt 1 ]; then
    echo; echo " BY NAMESPACE -- each VM is counted once, under its worst result"
    printf ' %-30s %-5s %-5s %-5s %-12s %-5s\n' "NAMESPACE" "VMS" "FAIL" "WARN" "NOT CHECKED" "PASS"
    for ns in "${NAMESPACES[@]}"; do
      [ "${NS_VM_COUNT[$ns]:-0}" -eq 0 ] && continue
      printf ' %-30s %-5s %-5s %-5s %-12s %-5s\n' "$ns" "${NS_VM_COUNT[$ns]:-0}" \
        "${NS_FAIL_COUNT[$ns]:-0}" "${NS_WARN_COUNT[$ns]:-0}" "${NS_UNKNOWN_COUNT[$ns]:-0}" "${NS_PASS_COUNT[$ns]:-0}"
    done
  fi

  _next_steps

  echo; echo " ABOUT THIS REPORT"
  if [ "$EVIDENCE_GAP_COUNT" -lt "$TOTAL_VMS" ] && [ -d "$evidence" ]; then
    _wrap "   " "Checked: cluster settings, and files collected from inside $((TOTAL_VMS - EVIDENCE_GAP_COUNT)) of $TOTAL_VMS guests (Gates 15 and 16, from $evidence)."
  else
    _wrap "   " "Checked: cluster settings only. Gates 15 and 16 also need files from inside the guests, and none were found in $evidence."
  fi
  [ "$STRICT" -eq 1 ] && echo "   --strict is on: warnings that matter for migration count as failures."
  if [ "$FINDINGS" -gt 0 ]; then
    echo "   Exit code 1: at least one check failed."
  elif [ "$(_blocking_unknowns)" -eq 0 ]; then
    _wrap "   " "Exit code 0: no check failed. This does not mean the VMs are safe to migrate: go through every problem above first."
  fi
  [ "$VERBOSE" -eq 0 ] && echo "   To see every check with its full message and commands, add --verbose."
  echo "   For a support case, attach the --json output and the collected guest files."
  echo "=============================================================="
}
