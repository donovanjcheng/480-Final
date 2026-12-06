#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p runs
case "${1:-demo}" in
    demo) program=session; prefix=wo17 ;;
    evaluation) program=evaluation; prefix=evaluation ;;
    *) echo "usage: $0 [demo|evaluation]" >&2; exit 2 ;;
esac
run=$(mktemp -d "runs/$prefix-XXXXXXXX")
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
"${compose[@]}" run --rm --no-deps -T session python "testbed/$program.py" > "$run/session.tar"
tar -xf "$run/session.tar" -C "$run"
rm "$run/session.tar"
if [[ "$program" == evaluation ]]; then
    for job in "$run"/*/; do
        (cd "$job" && sha256sum -c SHA256SUMS) >&2
    done
else
    (cd "$run" && sha256sum -c SHA256SUMS) >&2
fi
printf '%s\n' "$run"
