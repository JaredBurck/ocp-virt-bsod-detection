#!/usr/bin/env bash
# risk-scoring.sh -- the risk score of the Bash audit.
#
# Same model and same file (shared/risk-scoring.json) as insights-rules/plugins/risk_scoring.py. Both are
# tested with shared/risk-tier-test-vectors.json.
#
# Bash has no decimals, so all weights are times 100 (*_x100):
#     score = severity_x100 * domain_x100 * confidence_x100 / 10000
# Each further finding of a domain counts half of the one before, which is a shift to the right.
#
# If the file or a weight is missing, the score is rounded up, never down.
#
# Sourced by scripts/cnv-win-bsod-audit.sh. Requires jq.
# shellcheck shell=bash

# --- config load -------------------------------------------------------------
# BSOD_RISK_WEIGHTS_OVERRIDE is another file with weights, for one fleet. shared/risk-scoring.json itself
# is part of the tests. If the file does not exist, the shared one is used.
_RS_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RS_CONFIG=""
for _rs_candidate in \
    "${BSOD_RISK_WEIGHTS_OVERRIDE:-}" \
    "$_RS_LIB_DIR/../../shared/risk-scoring.json" \
    "/usr/share/bsod-detection/shared/risk-scoring.json"; do
  if [ -n "$_rs_candidate" ] && [ -f "$_rs_candidate" ]; then
    RS_CONFIG="$_rs_candidate"
    break
  fi
done
if [ -n "${BSOD_RISK_WEIGHTS_OVERRIDE:-}" ] && [ "$RS_CONFIG" != "$BSOD_RISK_WEIGHTS_OVERRIDE" ]; then
  echo "WARN: BSOD_RISK_WEIGHTS_OVERRIDE=$BSOD_RISK_WEIGHTS_OVERRIDE not found -- falling back to the canonical shared/risk-scoring.json" >&2
fi

declare -A RS_SEVERITY=()
declare -A RS_DOMAIN=()
declare -A RS_CONFIDENCE=()
declare -A RS_GATE_DOMAIN=()
declare -A RS_KCS_TRIGGER=()
RS_TIER_CRITICAL=3000
RS_TIER_HIGH=1500
RS_TIER_MEDIUM=500
RS_DEFAULT_CONFIDENCE="GENERAL-KNOWLEDGE"
# 1 if the weights were loaded. Without them there is no tier, instead of a wrong one.
RS_CONFIG_LOADED=0

rs_load_config() {
  [ -n "$RS_CONFIG" ] || return 1
  command -v jq >/dev/null 2>&1 || return 1

  local kv
  while IFS=$'\t' read -r k v; do [ -n "$k" ] && RS_SEVERITY["$k"]="$v"; done < <(
    jq -r '.severity_weights_x100 | to_entries[] | "\(.key)\t\(.value)"' "$RS_CONFIG" 2>/dev/null)
  while IFS=$'\t' read -r k v; do [ -n "$k" ] && RS_DOMAIN["$k"]="$v"; done < <(
    jq -r '.domain_weights_x100 | to_entries[] | "\(.key)\t\(.value)"' "$RS_CONFIG" 2>/dev/null)
  while IFS=$'\t' read -r k v; do [ -n "$k" ] && RS_CONFIDENCE["$k"]="$v"; done < <(
    jq -r '.confidence_multipliers_x100 | to_entries[] | "\(.key)\t\(.value)"' "$RS_CONFIG" 2>/dev/null)
  while IFS=$'\t' read -r k v; do [ -n "$k" ] && RS_GATE_DOMAIN["$k"]="$v"; done < <(
    jq -r '.gate_domains | to_entries[] | "\(.key)\t\(.value)"' "$RS_CONFIG" 2>/dev/null)
  while IFS= read -r kv; do [ -n "$kv" ] && RS_KCS_TRIGGER["$kv"]=1; done < <(
    jq -r '.kcs_trigger_articles[]' "$RS_CONFIG" 2>/dev/null)

  RS_TIER_CRITICAL=$(jq -r '.tier_thresholds_x100.CRITICAL // 3000' "$RS_CONFIG" 2>/dev/null)
  RS_TIER_HIGH=$(jq -r '.tier_thresholds_x100.HIGH // 1500' "$RS_CONFIG" 2>/dev/null)
  RS_TIER_MEDIUM=$(jq -r '.tier_thresholds_x100.MEDIUM // 500' "$RS_CONFIG" 2>/dev/null)
  RS_DEFAULT_CONFIDENCE=$(jq -r '.default_confidence // "GENERAL-KNOWLEDGE"' "$RS_CONFIG" 2>/dev/null)

  # shellcheck disable=SC2034  # read by sourcing scripts; see declaration above
  [ "${#RS_SEVERITY[@]}" -gt 0 ] && RS_CONFIG_LOADED=1
  return 0
}
rs_load_config || true

# rs_confidence_for <kcs>: KCS-VALIDATED only for articles that confirm a cause of a crash. In a list, one
# such article is enough.
rs_confidence_for() {
  local kcs="${1:-}"
  [ -n "$kcs" ] || { echo "$RS_DEFAULT_CONFIDENCE"; return; }
  local IFS=','
  local part
  for part in $kcs; do
    part="${part// /}"
    if [ -n "${RS_KCS_TRIGGER[$part]:-}" ]; then echo "KCS-VALIDATED"; return; fi
  done
  echo "$RS_DEFAULT_CONFIDENCE"
}

# rs_score_finding <severity> <gate> <kcs> -> centi-points (integer)
rs_score_finding() {
  local severity="$1" gate="${2:-0}" kcs="${3:-}"
  local sev="${RS_SEVERITY[$severity]:-}"
  if [ -z "$sev" ]; then
    # Unknown severity: fail safe UPWARD -- treat as the highest weight rather
    # than silently scoring 0 and under-reporting.
    if [ "$severity" = "OK" ] || [ "$severity" = "PASS" ]; then echo 0; return; fi
    sev="${RS_SEVERITY[FAIL]:-1000}"
  fi
  [ "$sev" -eq 0 ] 2>/dev/null && { echo 0; return; }

  # Unknown gates and weights count as "crash", the highest one, as in risk_scoring.py.
  local domain="${RS_GATE_DOMAIN[$gate]:-crash}"
  local dom="${RS_DOMAIN[$domain]:-${RS_DOMAIN[crash]:-300}}"
  local conf_name; conf_name=$(rs_confidence_for "$kcs")
  # Same fail-upward fix for an unrecognized confidence tier: default to
  # KCS-VALIDATED/100 (1.0x), not GENERAL-KNOWLEDGE/70 (0.7x).
  local conf="${RS_CONFIDENCE[$conf_name]:-${RS_CONFIDENCE[KCS-VALIDATED]:-100}}"

  echo $(( sev * dom * conf / 10000 ))
}

# --- per-VM accumulation with per-domain rank decay --------------------------
declare -A RS_DOMAIN_SCORES=() _RS_SCORES=()

rs_reset() { RS_DOMAIN_SCORES=(); }

# rs_add <severity> <gate> <kcs>
rs_add() {
  local severity="$1" gate="${2:-0}" kcs="${3:-}"
  # The score depends only on these arguments, so it is kept: a large fleet has few different ones.
  local key="$severity|$gate|$kcs"
  [ -n "${_RS_SCORES[$key]:-}" ] || _RS_SCORES[$key]=$(rs_score_finding "$severity" "$gate" "$kcs")
  local score="${_RS_SCORES[$key]}"
  [ "${score:-0}" -gt 0 ] 2>/dev/null || return 0
  # The same default as in rs_score_finding.
  local domain="${RS_GATE_DOMAIN[$gate]:-crash}"
  RS_DOMAIN_SCORES["$domain"]="${RS_DOMAIN_SCORES[$domain]:-} $score"
}

# rs_total -> total centi-points, applying 0.5^rank decay within each domain
rs_total() {
  # All locals are _rs_-prefixed: this library is sourced into the gate script's
  # shell, and an unprefixed name (e.g. `raw`) collides with the caller's own
  # locals -- harmless while both stay `local`, but a latent trap.
  local total=0 domain rank
  local -a _rs_raw=() _rs_scores=()
  local _rs_s
  for domain in "${!RS_DOMAIN_SCORES[@]}"; do
    # The highest score first, as in risk_scoring.py.
    read -ra _rs_raw <<< "${RS_DOMAIN_SCORES[$domain]}"
    _rs_scores=("${_rs_raw[@]}")
    [ "${#_rs_raw[@]}" -le 1 ] || mapfile -t _rs_scores < <(printf '%s\n' "${_rs_raw[@]}" | sort -rn)
    rank=0
    for _rs_s in "${_rs_scores[@]}"; do
      [ -n "$_rs_s" ] || continue
      total=$(( total + (_rs_s >> rank) ))
      rank=$(( rank + 1 ))
      [ "$rank" -gt 30 ] && rank=30   # guard against absurd shift counts
    done
  done
  echo "$total"
}

# rs_tier <total_centi> -> CRITICAL|HIGH|MEDIUM|LOW
rs_tier() {
  local total="${1:-0}"
  if [ "$total" -ge "$RS_TIER_CRITICAL" ]; then echo "CRITICAL"
  elif [ "$total" -ge "$RS_TIER_HIGH" ]; then echo "HIGH"
  elif [ "$total" -ge "$RS_TIER_MEDIUM" ]; then echo "MEDIUM"
  else echo "LOW"; fi
}

# rs_tier_display <total_centi> -> "TIER (score=NN.N)"
rs_tier_display() {
  local total="${1:-0}"
  printf '%s (score=%d.%02d)' "$(rs_tier "$total")" $(( total / 100 )) $(( total % 100 ))
}
