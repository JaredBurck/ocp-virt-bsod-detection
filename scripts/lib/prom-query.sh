#!/usr/bin/env bash
# prom-query.sh -- minimal, fail-closed Thanos/Prometheus query helper.
#
# F-05 (v0.25.0 peer review). Gate 11 emitted UNKNOWN unconditionally for every
# running VM with a PVC-backed disk: "storage latency NOT measured -- the
# cluster API cannot read guest I/O latency". True of the *cluster API*, but the
# framework already ships recording rules that compute exactly this, and the
# monitoring stack that answers them is present on every OCP cluster. The gate
# was declining to look at data sitting one HTTP request away.
#
# Combined with UNKNOWN scoring 0 since R-21, the practical effect was that
# storage latency -- the second-ranked BSOD mechanism in this framework's own
# KCS catalogue (7132512) -- contributed nothing to the customer-facing risk
# tier under any circumstances.
#
# Extracted rather than inlined because scripts/cnv-storage-latency-calibrate.sh
# already carried this exact plumbing (route lookup, bearer token, CA bundle,
# explicit refusal to fall back to -k) as the repo's ONLY HTTP client. Two
# copies of a security-sensitive TLS path is one too many.
#
# CONTRACT: every function fails closed. A missing route, an unavailable token,
# a TLS problem, a non-200, a malformed body -- all return non-zero with no
# output, so a caller that forgets to check gets nothing rather than something
# wrong. Callers are expected to translate that into UNKNOWN, never into a pass.
#
# Consumers: scripts/cnv-win-bsod-audit.sh (Gates 11 and 26). The caller must run
# pq_cleanup on exit.

# pq_available: 0 if a query can be attempted, 1 otherwise.
#
# Sets PQ_HOST / PQ_TOKEN / PQ_CA on success. Idempotent -- the discovery cost
# (two oc calls plus a temp file) is paid once per audit run, not once per VM.
# PQ_UNAVAILABLE_REASON is this library's RETURN VALUE for "why not" -- bash
# functions cannot return strings, so the caller (Gate 11) reads it to put the
# actual cause in its UNKNOWN message instead of a generic "not measured".
# This file is linted standalone, so that consumer is invisible to the linter.
# shellcheck disable=SC2034
PQ_HOST=""
PQ_TOKEN=""
PQ_CA=""
PQ_INIT_DONE=0
PQ_UNAVAILABLE_REASON=""

pq_available() {
  [ "${BSOD_SKIP_PROM_QUERY:-0}" = "1" ] && {
    PQ_UNAVAILABLE_REASON="disabled via BSOD_SKIP_PROM_QUERY=1"
    return 1
  }
  if [ "$PQ_INIT_DONE" -eq 1 ]; then
    [ -n "$PQ_HOST" ] && return 0 || return 1
  fi
  PQ_INIT_DONE=1

  pq_connect thanos-querier.openshift-monitoring.svc:9091 openshift-monitoring thanos-querier
}

# pq_connect <service:port> <namespace> <route> -- find the host, token and CA
# for a cluster service. Also used for the MTV inventory (cnv-mtv-plan-gate.sh).
pq_connect() {
  local service="$1" ns="$2" route="$3"
  command -v curl >/dev/null 2>&1 || {
    PQ_UNAVAILABLE_REASON="curl not installed"
    return 1
  }

  # In a pod, oc uses the service account, which usually cannot read routes.
  # Query the service itself instead. The account needs the
  # cluster-monitoring-view role. Someone logged in as themselves inside a pod
  # has a different token and takes the route.
  local sa="${BSOD_SA_DIR:-/var/run/secrets/kubernetes.io/serviceaccount}" sa_token=""
  [ -s "$sa/token" ] && [ -s "$sa/service-ca.crt" ] && sa_token=$(cat "$sa/token")
  PQ_TOKEN=$(oc whoami -t 2>/dev/null)
  if [ -n "$sa_token" ] && [ "${PQ_TOKEN:-$sa_token}" = "$sa_token" ] && PQ_CA=$(mktemp 2>/dev/null); then
    PQ_TOKEN="$sa_token"
    cat "$sa/service-ca.crt" > "$PQ_CA"   # a copy: pq_cleanup deletes PQ_CA
    PQ_HOST="$service"
    return 0
  fi
  if [ -z "$PQ_TOKEN" ]; then
    PQ_UNAVAILABLE_REASON="no API token (oc whoami -t returned nothing)"
    return 1
  fi

  PQ_HOST=$(oc get route -n "$ns" "$route" \
    -o jsonpath='{.spec.host}' 2>/dev/null)
  [ -n "$PQ_HOST" ] || {
    PQ_UNAVAILABLE_REASON="$route route not found in $ns"
    PQ_HOST=""
    return 1
  }

  # The ingress CA, so certificate verification is real. Deliberately no -k
  # fallback: this call carries a bearer token with the caller's full API
  # privileges, and skipping verification to make a diagnostic convenient is
  # not a trade this framework makes. Same stance as
  # cnv-storage-latency-calibrate.sh.
  PQ_CA=$(mktemp 2>/dev/null) || {
    PQ_UNAVAILABLE_REASON="could not create temp file for the CA bundle"
    PQ_HOST=""
    return 1
  }
  oc get configmap default-ingress-cert -n openshift-config-managed \
    -o jsonpath='{.data.ca-bundle\.crt}' > "$PQ_CA" 2>/dev/null
  if [ ! -s "$PQ_CA" ]; then
    rm -f "$PQ_CA"
    PQ_CA=""
    PQ_HOST=""
    PQ_UNAVAILABLE_REASON="could not read the ingress CA bundle (openshift-config-managed/default-ingress-cert)"
    return 1
  fi
  return 0
}

# pq_unknown_kind -- which unknown function fits a measurement that is missing.
# Not looking (opted out) and no data yet (the VM just started) are not failures.
pq_unknown_kind() {
  if [ "${BSOD_SKIP_PROM_QUERY:-0}" = "1" ] || _pq_query 'vector(1)' >/dev/null; then
    echo unknown_info
  else
    echo unknown
  fi
}

pq_cleanup() { [ -n "$PQ_CA" ] && rm -f "$PQ_CA"; PQ_CA=""; }

# pq_scalar <promql> -- print the first result's value, or nothing.
#
# Returns 1 on any failure INCLUDING an empty result set, so "the query worked
# and matched no series" and "the query failed" are both non-zero. That is
# deliberate for this caller: Gate 11 must not read "no series" as "latency is
# fine" -- absence of data is UNKNOWN, which is exactly the distinction this
# framework exists to preserve.
pq_scalar() {
  local value
  value=$(_pq_query "$1" | jq -r '.data.result[0].value[1] // empty' 2>/dev/null)
  [ -n "$value" ] || return 1
  printf '%s' "$value"
}

# pq_get <path> [curl options] -- GET from the connected host.
# The token goes to curl through a file descriptor. As an argument it would be
# visible to every user on the host in the process list.
pq_get() {
  local path="$1"; shift
  curl -s --max-time "${BSOD_PROM_TIMEOUT:-20}" --cacert "$PQ_CA" \
    -H @<(printf 'Authorization: Bearer %s\n' "$PQ_TOKEN") --get "https://$PQ_HOST/$path" "$@" 2>/dev/null
}

# _pq_query <promql> -- print the response body, or return 1 on any failure.
_pq_query() {
  local body
  pq_available || return 1
  body=$(pq_get api/v1/query --data-urlencode "query=$1") || return 1
  [ "$(jq -r '.status // "error"' <<<"$body" 2>/dev/null)" = "success" ] || return 1
  printf '%s' "$body"
}

# pq_vm_worst_latency <namespace> <vm> -- worst-direction seconds/op, or nothing.
#
# Prefers the shipped recording rule and falls back to computing the same
# quantity from the raw KubeVirt counters.
#
# The fallback is not redundancy for its own sake: the recording rules live in a
# PrometheusRule CR an operator has to deploy, and on a cluster that has not
# deployed it `bsod:vmi_disk_latency:worst_1h` returns nothing while the raw
# counters are right there. Confirmed on the validation cluster, which had 5
# live KubeVirt storage series and 0 recording-rule series. Querying only the
# rule would have made this gate silently useless on exactly the clusters that
# have not adopted the alerting layer yet -- i.e. the ones most likely to be
# running an audit for the first time.
#
# The fallback expression MUST stay equivalent to the recording rule's;
# scripts/ci/validate-shared-thresholds.py binds them.
pq_vm_worst_latency() {
  local ns="$1" vm="$2" value

  value=$(pq_scalar "max(bsod:vmi_disk_latency:worst_1h{namespace=\"$ns\",name=\"$vm\"})") \
    && { printf '%s' "$value"; return 0; }

  # Same worst-direction union as the recording rule: label_replace stamps a
  # distinguishing label so `or` is a genuine union rather than a
  # left-preferring merge (which would DROP a disk doing I/O in only one
  # direction), then max by() collapses it.
  local read_expr write_expr
  read_expr="(sum by (name, namespace, drive) (rate(kubevirt_vmi_storage_read_times_seconds_total{namespace=\"$ns\",name=\"$vm\"}[1h])) / sum by (name, namespace, drive) (rate(kubevirt_vmi_storage_iops_read_total{namespace=\"$ns\",name=\"$vm\"}[1h]))) and sum by (name, namespace, drive) (rate(kubevirt_vmi_storage_iops_read_total{namespace=\"$ns\",name=\"$vm\"}[1h])) > 0"
  write_expr="(sum by (name, namespace, drive) (rate(kubevirt_vmi_storage_write_times_seconds_total{namespace=\"$ns\",name=\"$vm\"}[1h])) / sum by (name, namespace, drive) (rate(kubevirt_vmi_storage_iops_write_total{namespace=\"$ns\",name=\"$vm\"}[1h]))) and sum by (name, namespace, drive) (rate(kubevirt_vmi_storage_iops_write_total{namespace=\"$ns\",name=\"$vm\"}[1h])) > 0"

  pq_scalar "max(max by (name, namespace, drive) (label_replace($read_expr, \"direction\", \"read\", \"\", \"\") or label_replace($write_expr, \"direction\", \"write\", \"\", \"\")))"
}

# pq_node_stalled_disks <node> <busy> <stddev> <window> -- Gate 26 (KCS-7140879).
#
# Prints the stalled disks, space-separated (nothing if none). A disk is stalled
# when its busy ratio stays at or above <busy> with almost no variation. Each
# disk is judged on its own: an average, or the first series returned, lets
# healthy disks hide a stuck one.
#
# Returns 1 when a query failed and 2 when the node has no disk data.
pq_node_stalled_disks() {
  local node="$1" busy="$2" stddev="$3" window="$4" rate body disks
  rate="rate(node_disk_io_time_seconds_total{instance=~\"$node(:.*)?\"}[5m])[$window:1m]"

  body=$(_pq_query "count(avg_over_time($rate))") || return 1
  disks=$(jq -r '.data.result[0].value[1] // 0' <<<"$body" 2>/dev/null) || return 1
  [ "$disks" != "0" ] || return 2

  body=$(_pq_query "avg_over_time($rate) >= $busy and stddev_over_time($rate) <= $stddev") || return 1
  jq -r '[.data.result[] | .metric.device // "unknown"] | unique | join(" ")' <<<"$body" 2>/dev/null
}
