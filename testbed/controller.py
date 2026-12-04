"""A volatile, loopback-only AHU register bank for the maintenance testbed."""

import argparse
import csv
from pathlib import Path

from pymodbus.server import StartTcpServer
from pymodbus.simulator import DataType, SimData, SimDevice


ASSET_MAP = Path(__file__).resolve().parents[1] / "examples" / "assets.csv"


def endpoints():
    with ASSET_MAP.open(newline="") as stream:
        assets = {row["asset_id"]: row for row in csv.DictReader(stream)}
    for row in assets.values():
        if (row["server_ip"], row["unit_id"], row["offset"]) != ("127.0.0.1", "1", "1"):
            raise ValueError("The AHU testbed requires loopback, unit 1 and offset 1")
    return assets


def serve(port, offset=1):
    # Offset 2 is a simulated read-only point for normal exception handling.
    registers = [SimData(offset - 1, values=[47, 60], datatype=DataType.REGISTERS),
                 SimData(offset + 1, values=[60], datatype=DataType.REGISTERS, readonly=True)]
    StartTcpServer(SimDevice(id=1, simdata=registers), address=("127.0.0.1", port))


def main():
    assets = endpoints()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("asset", choices=assets)
    row = assets[parser.parse_args().asset]
    serve(int(row["server_port"]))


if __name__ == "__main__":
    main()
