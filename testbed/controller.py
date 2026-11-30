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


def main():
    assets = endpoints()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("asset", choices=assets)
    row = assets[parser.parse_args().asset]
    # The sentinel makes selecting the wrong word of a block read visible.
    registers = SimData(0, values=[47, 60], datatype=DataType.REGISTERS)
    device = SimDevice(id=1, simdata=registers)
    StartTcpServer(device, address=(row["server_ip"], int(row["server_port"])))


if __name__ == "__main__":
    main()
