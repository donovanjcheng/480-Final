"""Measure decoder coverage on the designated nominal ICS_PCAPS member."""

import argparse
from collections import Counter
import hashlib
from pathlib import Path

from verifier.decoder import correlate, messages


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    args = parser.parse_args()
    expected = "f20331297aa929d95c4d5e323c6fe80e564ef2d846875eb37632e39e3d62afe3"
    if hashlib.sha256(args.pcap.read_bytes()).hexdigest() != expected:
        parser.error("expected captures1_v2/clean/eth2dump-clean-0,5h_1.pcap")
    server = ("172.27.224.250", 502)
    counts, diagnostics = Counter(), Counter()

    def counted():
        for message in messages(args.pcap, {server}, diagnostics):
            counts[(message.function, message.response)] += 1
            yield message

    writes = correlate(counted(), {(*server, 1, 6): "anonymous-point"}, diagnostics)
    for (function, response), count in sorted(counts.items()):
        print(f"FC{function:02} {'responses' if response else 'requests'}: {count}")
    print(f"Mapped write requests: {len(writes)}")
    print(f"Corroborated changes: {sum(w.finding == 'change corroborated' for w in writes)}")
    print("Pairing diagnostics:", dict(diagnostics))


if __name__ == "__main__":
    main()
