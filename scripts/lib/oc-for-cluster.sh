#!/bin/bash
# oc-for-cluster.sh -- this is "oc" in the container images. It starts the client that fits the cluster.
#
# An oc client supports only clusters that are at most one minor version older or newer, so the images
# have several (shared/oc-clients.json), in folders named by Kubernetes minor version.
# The first call asks the cluster for its version and saves the choice. Without an answer it uses the
# newest client and asks again on the next call.
CLIENTS="${BSOD_OC_CLIENTS_DIR:-/usr/libexec/bsod-oc}"
CHOICE="${TMPDIR:-/tmp}/.bsod-oc-client"

client=""
{ read -r client < "$CHOICE"; } 2>/dev/null
if [ -z "$client" ] || [ ! -x "$CLIENTS/$client/oc" ]; then
  # nearest <minor>: the client whose version is closest, the newer one of two.
  nearest() {
    local dir minor distance best="" best_distance=""
    for dir in "$CLIENTS"/*/; do
      minor=$(basename "$dir")
      distance=$(( minor > $1 ? minor - $1 : $1 - minor ))
      if [ -z "$best" ] || [ "$distance" -lt "$best_distance" ] ||
        { [ "$distance" -eq "$best_distance" ] && [ "$minor" -gt "$best" ]; }; then
        best="$minor" best_distance="$distance"
      fi
    done
    echo "$best"
  }
  client=$(nearest 999)
  server=$(timeout 15 "$CLIENTS/$client/oc" version -o json 2>/dev/null | jq -r '.serverVersion.minor // ""' 2>/dev/null)
  server="${server//[!0-9]/}"   # some clusters report "33+"
  if [ -n "$server" ]; then
    client=$(nearest "$server")
    { echo "$client" > "$CHOICE.$$" && mv -f "$CHOICE.$$" "$CHOICE"; } 2>/dev/null
  fi
fi
exec "$CLIENTS/$client/oc" "$@"
