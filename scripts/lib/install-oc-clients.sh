#!/usr/bin/env bash
# install-oc-clients.sh <oc-clients.json> <folder> -- runs while the container images are built.
#
# Downloads the clients in shared/oc-clients.json, checks their SHA-256 and saves each as
# <folder>/<Kubernetes minor version>/oc. Any problem ends the build.
set -euo pipefail

LIST="$1" DEST="$2"
archive=$(mktemp); trap 'rm -f "$archive"' EXIT
mirror=$(jq -r .mirror "$LIST")
while IFS=$'\x1f' read -r minor version file sha256; do
  mkdir -p "$DEST/$minor"
  # -L: some networks redirect to another server, and without it curl saves the redirect page and reports no error.
  got=$(curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 20 --max-time 600 \
    -o "$archive" -w 'HTTP %{http_code}, %{size_download} bytes from %{url_effective}' "$mirror/$version/$file")
  if ! echo "$sha256  $archive" | sha256sum -c --status; then
    echo "$file does not have the checksum in $LIST. Received: $got. It starts with:" >&2
    head -c 200 "$archive" | tr -cd '[:print:]' >&2; echo >&2
    exit 1
  fi
  tar -xzf "$archive" -C "$DEST/$minor" --no-same-owner oc
  chmod 755 "$DEST/$minor/oc"
  "$DEST/$minor/oc" version --client | sed -n 1p   # not head: it ends early, and oc then fails with 141
done < <(jq -r '.clients[] | [.kubernetes_minor, .version, .file, .sha256] | map(tostring) | join("\u001f")' "$LIST")
