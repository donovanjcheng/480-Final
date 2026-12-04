"""Emit a tar archive of one WO-17 session on a freshly started local fleet."""

import csv
import hashlib
import json
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
from contextlib import ExitStack, closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from pymodbus.client import ModbusTcpClient

from controller import ASSET_MAP, endpoints


def utc_now():
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def capture(path, port_range="15020-15022"):
    args = ["tcpdump", "-i", "lo", "-p", "-Z", "root", "-s", "0", "-U",
            "--immediate-mode", "-w", str(path), f"tcp portrange {port_range}"]
    with subprocess.Popen(args, stderr=subprocess.PIPE, text=True) as process:
        startup = []
        for line in process.stderr:
            startup.append(line)
            if "listening on lo" in line:
                break
        else:
            raise RuntimeError("tcpdump failed to start: " + "".join(startup))
        try:
            yield
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
            _, diagnostic = process.communicate(timeout=10)
            if process.returncode or "0 packets dropped by kernel" not in diagnostic:
                raise RuntimeError(f"Capture incomplete: {diagnostic}")


def read_pair(client):
    response = client.read_holding_registers(0, count=2, device_id=1)
    if response.isError():
        raise RuntimeError(f"Block read failed: {response}")
    return response.registers


def record(folder):
    assets = endpoints()
    listed = ["AHU-A", "AHU-B"]
    events = []
    pcap = folder / "traffic.pcap"
    with ExitStack() as connections:
        def client(asset, source):
            row = assets[asset]
            connection = ModbusTcpClient(
                row["server_ip"], port=int(row["server_port"]),
                source_address=(source, 0), retries=0, timeout=2,
            )
            connections.enter_context(closing(connection))
            if not connection.connect():
                raise RuntimeError(f"Connection failed: {asset}")
            return connection

        with capture(pcap):
            start = utc_now()
            pollers = {asset: client(asset, "127.0.0.10") for asset in assets}
            for asset, poller in pollers.items():
                values = read_pair(poller)
                if values != [47, 60]:
                    raise RuntimeError(f"{asset} initial registers {values}; start a fresh fleet")
                events.append(dict(time=utc_now(), asset=asset, action="prior_read", values=values))
            for asset in assets:
                writer = client(asset, "127.0.0.66")
                response = writer.write_register(1, 30, device_id=1)
                if response.isError() or response.address != 1 or response.registers != [30]:
                    raise RuntimeError(f"Unexpected write response from {asset}: {response}")
                events.append(dict(time=utc_now(), asset=asset, action="write_echo", value=30))
            for asset in ["AHU-A", "AHU-C"]:
                values = read_pair(pollers[asset])
                if values != [47, 30]:
                    raise RuntimeError(f"{asset} readback: {values}")
                events.append(dict(time=utc_now(), asset=asset, action="readback", values=values))
            end = utc_now()
        # Deliberately outside the evidence capture. B's actual state is known
        # to the evaluator but its post-write value is not visible in the PCAP.
        final_state = {asset: read_pair(poller) for asset, poller in pollers.items()}

    shutil.copyfile(ASSET_MAP, folder / "assets.csv")
    with (folder / "order.csv").open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["order_id", "start_utc", "end_utc", "asset_id", "setting", "expected_before", "target"])
        for asset in listed:
            writer.writerow(["WO-17", start, end, asset, "report_interval_s", 60, 30])
    truth = {"events": events, "registers_after_capture": final_state,
             "expected_findings": {"AHU-A": "listed_change_corroborated",
                                   "AHU-B": "listed_acknowledged_no_readback",
                                   "AHU-C": "unlisted_change_corroborated"}}
    (folder / "ground-truth.json").write_text(json.dumps(truth, indent=2) + "\n")
    digest = hashlib.sha256(pcap.read_bytes()).hexdigest()
    (folder / "SHA256SUMS").write_text(f"{digest}  traffic.pcap\n")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory)
        record(folder)
        with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as archive:
            for path in sorted(folder.iterdir()):
                archive.add(path, arcname=path.name)
