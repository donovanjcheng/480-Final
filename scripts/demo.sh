#!/usr/bin/env bash
# Replay the archived partial-3 job using only the three analyzer inputs.
set -euo pipefail
cd "$(dirname "$0")/.."
python=${PYTHON:-.venv/bin/python}
if [[ ! -x "$python" ]] || ! "$python" -m verifier --version >/dev/null; then
    echo 'Set up the verifier in .venv first (see README.md).' >&2
    exit 1
fi
command -v tshark >/dev/null || { echo 'TShark must be on PATH for live replay.' >&2; exit 1; }
mkdir -p reports
run=$(mktemp -d reports/demo-XXXXXXXX)
tar -xzf evaluation/held-out.tar.gz -C "$run" \
    ./partial-3/{traffic.pcap,order.csv,assets.csv,SHA256SUMS}
input="$run/partial-3"
(cd "$input" && sha256sum -c SHA256SUMS)
"$python" -m verifier --pcap "$input/traffic.pcap" --assets "$input/assets.csv" \
    --order "$input/order.csv" --out "$run/closeout"
cat "$run/closeout/assets.csv"
printf '\nCapture: %s\nWrite evidence: %s\n' "$input/traffic.pcap" "$run/closeout/writes.csv"
