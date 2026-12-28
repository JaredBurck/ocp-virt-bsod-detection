#!/usr/bin/env bash
# prom-query.sh -- asks Thanos or Prometheus.
#
# Every function returns non-zero and prints nothing if there is a problem: no route, no token, a TLS error,
# a bad answer. The caller must turn that into UNKNOWN, never into OK.
#
# Used by scripts/cnv-win-bsod-audit.sh (Gates 11 and 26), scripts/cnv-mtv-plan-gate.sh and the
# must-gather runtime phase. The caller must run pq_cleanup on exit.

# pq_available: 0 if a query is possible. Sets PQ_HOST, PQ_TOKEN and PQ_CA once for each run, and
# PQ_UNAVAILABLE_REASON if it is not possible.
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
  PQ_TOKEN=$(timeout 60 oc whoami -t 2>/dev/null)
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

  PQ_HOST=$(timeout 60 oc get route -n "$ns" "$route" \
    -o jsonpath='{.spec.host}' 2>/dev/null)
  [ -n "$PQ_HOST" ] || {
    PQ_UNAVAILABLE_REASON="$route route not found in $ns"
    PQ_HOST=""
    return 1
  }

  # The CA of the ingress. Never use -k: the request carries the user's token.
  PQ_CA=$(mktemp 2>/dev/null) || {
    PQ_UNAVAILABLE_REASON="could not create temp file for the CA bundle"
    PQ_HOST=""
    return 1
  }
  timeout 60 oc get configmap default-ingress-cert -n openshift-config-managed \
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

# pq_scalar <promql>: the first value. Returns 1 also if the answer is empty, because "no data" does not
# mean "no latency".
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

# pq_vm_worst_latency <namespace> <vm>: seconds for each operation, reading or writing, whichever is worse.
# Uses our recording rule. Many clusters do not have it, so otherwise it calculates the same from KubeVirt's
# counters. scripts/ci/validate-shared-thresholds.py compares both.
pq_vm_worst_latency() {
  local ns="$1" vm="$2" value

  value=$(pq_scalar "max(bsod:vmi_disk_latency:worst_1h{namespace=\"$ns\",name=\"$vm\"})") \
    && { printf '%s' "$value"; return 0; }

  # label_replace keeps reading and writing apart, so that `or` does not drop a disk that only does one.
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

# pq_vm_memory_json [namespace] -- {"namespace/name": {memory_total_bytes, memory_used_bytes, window}}.
#
# "used" is the lowest value of the last 30 minutes, so a short peak does not count, as in the alert
# BSODRisk_MemoryPressure. It is missing for a VM that has run for less than 30 minutes, and for a guest
# without the VirtIO balloon service. File cache is not part of it.
# max by(): during a live migration two nodes report the same VM.
pq_vm_memory_json() {
  local by="max by (namespace, name)" filter="${1:+{namespace=\"$1\"\}}" total used
  total=$(_pq_query "$by (kubevirt_vmi_memory_domain_bytes$filter)") || return 1
  used=$(_pq_query "min_over_time($by (kubevirt_vmi_memory_used_bytes$filter)[30m:1m]) and on (namespace, name) kubevirt_vmi_memory_used_bytes$filter offset 30m") || return 1
  jq -n --slurpfile total <(printf '%s' "$total") --slurpfile used <(printf '%s' "$used") '
    def values($doc; $key): reduce $doc[0].data.result[] as $r ({};
      .["\($r.metric.namespace)/\($r.metric.name)"] = {($key): ($r.value[1] | tonumber | floor)});
    values($total; "memory_total_bytes") as $t
    | values($used; "memory_used_bytes") as $u
    | $t | with_entries(.value += (if $u[.key] then $u[.key] + {window: "30m"} else {} end))'
}

# pq_node_disks_json <window> -- {"node": {"device": {avg, stddev}}}, how busy each disk was. The same
# numbers as in pq_node_stalled_disks, for all nodes. A value that is not a number is null.
pq_node_disks_json() {
  local rate="rate(node_disk_io_time_seconds_total[5m])[$1:1m]" body
  body=$(_pq_query "label_replace(avg_over_time($rate), \"stat\", \"avg\", \"\", \"\") or label_replace(stddev_over_time($rate), \"stat\", \"stddev\", \"\", \"\")") || return 1
  jq 'reduce .data.result[] as $r ({}; .[$r.metric.instance | sub(":[0-9]+$"; "")][$r.metric.device // "unknown"][$r.metric.stat]
        = ($r.value[1] | if test("^[0-9.e+-]+$") then tonumber else null end))' <<<"$body"
}

# pq_node_cpu_wait_json <window> -- {"node": tasks that wait for each CPU, on average}. The lowest value of
# the window, so a short peak does not count: the same condition as in BSODRisk_HostCPUContention.
pq_node_cpu_wait_json() {
  local body
  body=$(_pq_query "min_over_time((avg by (instance) (rate(node_schedstat_waiting_seconds_total[5m])))[$1:1m])") || return 1
  jq 'reduce .data.result[] as $r ({}; .[$r.metric.instance | sub(":[0-9]+$"; "")]
        = ($r.value[1] | if test("^[0-9.e+-]+$") then tonumber else null end))' <<<"$body"
}
