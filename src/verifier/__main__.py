import argparse
import csv
import sys
from importlib.metadata import version
from pathlib import Path

from .decoder import analyze, write_csv
from .order import closeout


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Decode frame-cited holding-register write evidence as CSV."
    )
    parser.add_argument(
        "--version", action="version", version=version("healthcare-ot-verifier")
    )
    parser.add_argument("--pcap", type=Path, help="Saved IPv4 Modbus/TCP capture")
    parser.add_argument("--assets", type=Path, help="Asset-to-register CSV map")
    parser.add_argument("--order", type=Path, help="Optional work order with UTC window")
    parser.add_argument("--out", type=Path, help="New directory for order and write reports")
    args = parser.parse_args()
    if not any((args.pcap, args.assets, args.order, args.out)):
        parser.print_help()
        return
    if not all((args.pcap, args.assets)):
        parser.error("both --pcap and --assets are required")
    try:
        if args.order and args.out:
            closeout(args.pcap, args.assets, args.order, args.out)
        elif args.order or args.out:
            parser.error("use --order and --out together")
        else:
            write_csv(analyze(args.pcap, args.assets), sys.stdout)
    except (csv.Error, KeyError, OSError, ValueError) as error:
        parser.exit(1, f"verifier: {error}\n")


if __name__ == "__main__":
    main()
