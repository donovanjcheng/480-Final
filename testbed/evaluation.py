"""Record fresh local jobs. Scenario labels are fixed before running the verifier."""

import csv
import hashlib
import json
from multiprocessing import Process
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory
import time

from pymodbus.client import ModbusTcpClient

from controller import endpoints, serve
from session import capture, utc_now


# A always completes; vary the evidence for B, and add unlisted C in scope jobs.
JOBS = {
    "complete": ["complete"] * 3,
    "partial": ["omitted", "exception", "no_after"],
    "value": ["same", "wrong_target", "no_prior"],
    "scope": ["complete", "no_after", "same"],
    "ambiguous": ["superseded", "neighbor", "prior_only"],
}
# Human-authored expected asset verdict and corroboration per attempted write.
# Corroboration concerns the requested value, even if it differs from the order.
KEY = {
    "complete": ("change corroborated", [True]),
    "omitted": ("no write observed", []),
    "exception": ("exception 2", [False]),
    "no_after": ("acknowledged; no attributable readback", [False]),
    "same": ("same value observed", [False]),
    "wrong_target": ("requested value differs from order", [True]),
    "no_prior": ("requested value observed; prior unknown", [False]),
    "superseded": ("multiple writes; review evidence", [False, False]),
    "neighbor": ("acknowledged; no attributable readback", [False]),
    "prior_only": ("acknowledged; no attributable readback", [False]),
}


def table(path, rows):
    with path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def connection(row, host):
    return ModbusTcpClient("127.0.0.1", port=int(row["server_port"]),
                           source_address=(host, 0), timeout=2, retries=0)


def operate(row, mode, target, events):
    offset = int(row["offset"])
    with connection(row, "127.0.0.10") as poller, connection(row, "127.0.0.66") as writer:
        def poll(start, count):
            result = poller.read_holding_registers(start, count=count, device_id=1)
            if result.isError():
                raise RuntimeError(f"Unexpected read exception: {result}")
            events.append([utc_now(), row["asset_id"], "read", start, result.registers])
            return result.registers

        if mode != "no_prior":
            prior = poll(offset - 1, 2)[-1]
            if prior != (target if mode == "same" else 60):
                raise RuntimeError(f"Unexpected initial state on {row['asset_id']}: {prior}")
        if mode == "omitted":
            return
        if mode == "prior_only":
            poll(offset, 1)
        values = [target + 1] if mode == "wrong_target" else [target]
        if mode == "superseded":
            values.append(target + 1)
        for value in values:
            reply = writer.write_register(offset, value, device_id=1)
            if reply.isError() != (mode == "exception"):
                raise RuntimeError(f"Unexpected write outcome: {reply}")
            events.append([utc_now(), row["asset_id"], "exception" if reply.isError() else "ack",
                           offset, reply.exception_code if reply.isError() else value])
        if mode == "neighbor":
            poll(offset - 1, 1)
        elif mode not in {"exception", "no_after", "prior_only"}:
            if poll(offset - 1, 2)[-1] != values[-1]:
                raise RuntimeError("Controller readback differs from scenario")


def record_job(folder, assets, modes, target):
    folder.mkdir()
    events, key, orders = [], {}, []
    for asset, mode in modes.items():
        row = assets[asset]
        if mode == "exception":
            row["offset"] = "2"
        else:
            with connection(row, "127.0.0.66") as setup:
                initial = target if mode == "same" else 60
                if setup.write_register(int(row["offset"]), initial, device_id=1).isError():
                    raise RuntimeError("Could not initialize simulated register")
        scope = "unlisted" if asset == "AHU-C" else "listed"
        finding, corroborated = KEY[mode]
        key[asset] = dict(scope=scope, finding=finding, corroborated=corroborated)

    with capture(folder / "traffic.pcap", "15020-15023"):
        start = utc_now()
        for asset, mode in modes.items():
            operate(assets[asset], mode, target, events)
        end = utc_now()
    final = {}
    for asset, mode in modes.items():
        row = assets[asset]
        with connection(row, "127.0.0.10") as poller:
            final[asset] = poller.read_holding_registers(int(row["offset"]), count=1, device_id=1).registers
        if key[asset]["scope"] == "listed":
            orders.append(dict(order_id=folder.name, start_utc=start, end_utc=end, asset_id=asset,
                               setting=row["setting"], expected_before=target if mode == "same" else 60,
                               target=target))
    table(folder / "assets.csv", list(assets.values()))
    table(folder / "order.csv", orders)
    (folder / "truth.json").write_text(json.dumps(dict(key=key, events=events, final=final), indent=2))
    digest = hashlib.sha256((folder / "traffic.pcap").read_bytes()).hexdigest()
    (folder / "SHA256SUMS").write_text(f"{digest}  traffic.pcap\n")


def record_all(folder):
    for group, variations in JOBS.items():
        for repetition, mode in enumerate(variations, 1):
            modes = {"AHU-A": "complete", "AHU-B": mode}
            if group == "scope":
                modes.update({"AHU-B": "complete", "AHU-C": mode})
            record_job(folder / f"{group}-{repetition}", endpoints(), modes, 30 + repetition)
    # Separate physical process, endpoint, register layout and asset name.
    support = dict(asset_id="SPD-01", profile="sterile_support", server_ip="127.0.0.1",
                   server_port="15023", unit_id="1", offset="8", setting="status_interval_s", units="s")
    process = Process(target=serve, args=(15023, 8))
    process.start()
    try:
        for _ in range(50):
            client = connection(support, "127.0.0.10")
            if client.connect():
                client.close()
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("Support profile did not start")
        record_job(folder / "transfer", {"SPD-01": support}, {"SPD-01": "complete"}, 45)
    finally:
        process.terminate()
        process.join()


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        record_all(root)
        with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as archive:
            for path in sorted(root.iterdir()):
                archive.add(path, arcname=path.name)
