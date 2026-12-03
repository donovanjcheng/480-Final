import argparse
import sys
from importlib.metadata import version
from pathlib import Path

from .decoder import decode


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Decode frame-cited holding-register write evidence as CSV."
    )
    parser.add_argument(
        "--version", action="version", version=version("healthcare-ot-verifier")
    )
    parser.add_argument("--pcap", type=Path, help="Saved IPv4 Modbus/TCP capture")
    parser.add_argument("--assets", type=Path, help="Asset-to-register CSV map")
    args = parser.parse_args()
    if not any((args.pcap, args.assets)):
        parser.print_help()
        return
    if not all((args.pcap, args.assets)):
        parser.error("both --pcap and --assets are required")
    try:
        decode(args.pcap, args.assets, sys.stdout)
    except (KeyError, OSError, ValueError) as error:
        parser.exit(1, f"verifier: {error}\n")


if __name__ == "__main__":
    main()
