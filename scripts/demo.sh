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
"$python" - "$run/closeout" <<'PY'
import csv
from pathlib import Path
import sys

report = Path(sys.argv[1])
with (report / "assets.csv").open(newline="") as stream:
    assets = list(csv.DictReader(stream))
with (report / "writes.csv").open(newline="") as stream:
    writes = list(csv.DictReader(stream))

print(f"Order: {assets[0]['order_id']} | {len(assets)} assets | {len(writes)} write attempts")
for item in assets:
    print(f"\n{item['asset']} ({item['scope']}) | {item['setting']} | "
          f"order: {item['expected_before']} -> {item['target']} s")
    for w in writes:
        if w["asset"] != item["asset"]:
            continue
        before = f"{w['before']} s (frame {w['before_frame']})" if w["before_frame"] else "not observed"
        response = w["response"]
        if w["response_frame"]:
            response += f" (frame {w['response_frame']})"
        print(f"  Before: {before} | Write: {w['requested']} s (frame {w['write_frame']})")
        after = f"{w['after']} s (frame {w['after_frame']})" if w["after_frame"] else "none"
        print(f"  Reply: {response} | Readback: {after}")
    print(f"  Finding: {item['finding']}")
PY
printf '\nCapture: %s\nWrite evidence: %s\n' "$input/traffic.pcap" "$run/closeout/writes.csv"
