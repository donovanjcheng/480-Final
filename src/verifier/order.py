"""Reconcile a single work order against the observations in its UTC window."""

import csv
from collections import defaultdict
from datetime import datetime, timezone
from decimal import Decimal
from tempfile import TemporaryDirectory
from pathlib import Path

from .decoder import analyze, write_csv
from .inputs import records


def epoch(text):
    instant = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if instant.utcoffset() is None:
        raise ValueError("work-order timestamps must include a UTC offset")
    delta = instant - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return Decimal(delta.days * 86400 + delta.seconds) + Decimal(delta.microseconds) / 1000000


def closeout(pcap, asset_path, order_path, destination):
    settings = {}
    for row in records(asset_path, ("asset_id", "setting")):
        asset = row["asset_id"]
        if asset in settings:
            raise ValueError(f"multiple monitored points for {asset}")
        settings[asset] = row["setting"]
    rows = list(records(order_path, ("order_id", "start_utc", "end_utc", "asset_id",
                                     "setting", "expected_before", "target")))
    windows = {(r["order_id"], epoch(r["start_utc"]), epoch(r["end_utc"])) for r in rows}
    if len(windows) != 1:
        raise ValueError("expected one work order with a common time window")
    order_id, start, end = windows.pop()
    if end <= start:
        raise ValueError("work-order end must be later than start")
    intended = {}
    for row in rows:
        asset = row["asset_id"]
        if asset in intended or settings.get(asset) != row["setting"]:
            raise ValueError(f"duplicate or unmapped order item: {asset}")
        before, target = int(row["expected_before"]), int(row["target"])
        if not (0 <= before <= 65535 and 0 <= target <= 65535):
            raise ValueError(f"invalid register value for {asset}")
        intended[asset] = (before, target)

    writes = analyze(pcap, asset_path, (start, end))
    by_asset = defaultdict(list)
    for write in writes:
        by_asset[write.asset].append(write)
    if destination.exists():
        raise ValueError(f"report directory already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as tmp:
        report = Path(tmp) / "report"
        report.mkdir()
        with (report / "writes.csv").open("w", newline="") as stream:
            write_csv(writes, stream)
        with (report / "assets.csv").open("w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["order_id", "asset", "setting", "scope", "expected_before", "target",
                             "write_frames", "finding"])
            for asset in sorted(intended.keys() | by_asset.keys()):
                listed = asset in intended
                before, target = intended.get(asset, (None, None))
                attempts = by_asset[asset]
                if not attempts:
                    finding = "no write observed"
                elif len(attempts) > 1:
                    finding = "multiple writes; review evidence"
                else:
                    write = attempts[0]
                    if listed and write.requested != target:
                        finding = "requested value differs from order"
                    elif listed and write.before is not None and write.before != before:
                        finding = "observed prior differs from order; " + write.finding
                    elif write.response != "acknowledged":
                        finding = write.response
                    elif write.after is None:
                        finding = "acknowledged; no attributable readback"
                    else:
                        finding = write.finding
                writer.writerow([order_id, asset, settings[asset], "listed" if listed else "unlisted",
                                 before, target, ";".join(str(w.write_frame) for w in attempts), finding])
        report.rename(destination)
