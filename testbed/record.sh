#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p runs
run=$(mktemp -d runs/wo17-XXXXXXXX)
project="ahu-${run##*/}"
compose=(docker compose -p "${project,,}")
cleanup() {
    "${compose[@]}" --profile capture down >&2
}
trap cleanup EXIT
"${compose[@]}" build ahu-a >&2
"${compose[@]}" up -d --wait ahu-a ahu-b ahu-c >&2
# A fresh project isolates concurrent runs. Stream the finished archive
# rather than giving the capture container write access to the host.
"${compose[@]}" run --rm --no-deps -T session > "$run/session.tar"
tar -xf "$run/session.tar" -C "$run"
rm "$run/session.tar"
(cd "$run" && sha256sum -c SHA256SUMS) >&2
printf '%s\n' "$run"
