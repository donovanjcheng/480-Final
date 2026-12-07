"""Offline, frame-cited evidence for monitored Modbus holding registers."""

import csv
import struct
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass, fields
from ipaddress import IPv4Address
from pathlib import Path

from .inputs import records


Point = tuple[str, int, int, int]  # server IP, TCP port, unit, protocol offset


def load_assets(path: Path) -> dict[Point, str]:
    assets = {}
    for row in records(path, ("asset_id", "server_ip", "server_port", "unit_id", "offset")):
        point = (str(IPv4Address(row["server_ip"])), int(row["server_port"]),
                 int(row["unit_id"]), int(row["offset"]))
        _, port, unit, offset = point
        if not (1 <= port <= 65535 and 0 <= unit <= 255 and 0 <= offset <= 65535):
            raise ValueError(f"{path}: invalid port, unit or offset for {row['asset_id']}")
        if point in assets:
            raise ValueError(f"ambiguous asset mapping for {point}")
        assets[point] = row["asset_id"]
    if not assets:
        raise ValueError("empty asset map")
    return assets


@dataclass(frozen=True)
class Message:
    frame: int
    time: str
    stream: int
    server: tuple[str, int]
    client: str
    response: bool
    transaction: int
    unit: int
    function: int
    data: bytes


def messages(path, servers, diagnostics):
    command = ["tshark", "-n", "-r", str(path), "-o", "mbtcp.desegment:TRUE"]
    for port in sorted({port for _, port in servers}):
        command.extend(["-d", f"tcp.port=={port},mbtcp"])
    command.extend(["-Y", "mbtcp && !tcp.analysis.retransmission", "-T", "fields"])
    for name in ("frame.number", "frame.time_epoch", "tcp.stream", "ip.src", "tcp.srcport",
                 "ip.dst", "tcp.dstport", "@mbtcp"):
        command.extend(["-e", name])
    # @mbtcp yields one complete dissector-delimited ADU per occurrence, even
    # when TCP reassembled it or delivered several ADUs in one frame.
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as proc:
        try:
            for line in proc.stdout:
                frame, time, stream, src, sport, dst, dport, payloads = line.rstrip("\n").split("\t")
                sender, receiver = (src, int(sport)), (dst, int(dport))
                if (sender in servers) == (receiver in servers):
                    diagnostics["unmapped or ambiguous direction"] += 1
                    continue
                response = sender in servers
                for payload in payloads.split(","):
                    raw = bytes.fromhex(payload.replace(":", ""))
                    if len(raw) < 8:
                        diagnostics["incomplete header"] += 1
                        continue
                    tid, protocol, length, unit, function = struct.unpack(">HHHBB", raw[:8])
                    if protocol or length != len(raw) - 6:
                        diagnostics["invalid MBAP header"] += 1
                        continue
                    yield Message(int(frame), time, int(stream), sender if response else receiver,
                                  dst if response else src, response, tid, unit, function, raw[8:])
            if proc.wait():
                raise ValueError("TShark could not decode the capture (see stderr)")
        finally:
            proc.stdout.close()


@dataclass
class Write:
    asset: str
    server_ip: str
    server_port: int
    unit: int
    offset: int
    writer_ip: str
    requested: int
    write_frame: int
    write_epoch: str
    response: str = "not observed"
    response_frame: int | None = None
    response_epoch: str = ""
    before: int | None = None
    before_request: int | None = None
    before_frame: int | None = None
    before_epoch: str = ""
    after: int | None = None
    after_request: int | None = None
    after_frame: int | None = None
    after_epoch: str = ""
    finding: str = "unresolved"


def correlate(traffic, assets, diagnostics):
    pending = {}
    ambiguous = Counter()
    prior = {}
    awaiting = {}
    last_write = {}
    writes = []
    for seq, msg in enumerate(traffic):
        base = (*msg.server, msg.unit)
        function = msg.function & 0x7f
        key = (msg.stream, msg.transaction, msg.unit)
        if function not in (3, 6):
            diagnostics["unsupported messages"] += 1
            if not msg.response and function in (16, 22, 23):
                # Unsupported holding-register writes: conservatively fence
                # evidence for this whole unit rather than misattribute reads.
                for point in assets:
                    if point[:3] == base:
                        prior.pop(point, None)
                        awaiting.pop(point, None)
                        last_write[point] = seq
            continue
        if not msg.response:
            if len(msg.data) != 4:
                diagnostics["invalid request length"] += 1
                continue
            offset, argument = struct.unpack(">HH", msg.data)
            point = (*base, offset)
            write = None
            if function == 6 and point in assets:
                write = Write(assets[point], *point, msg.client, argument, msg.frame, msg.time)
                observation = prior.pop(point, None)
                if observation:
                    write.before, write.before_request, write.before_frame, write.before_epoch = observation
                awaiting.pop(point, None)
                last_write[point] = seq
                writes.append(write)
            if key in pending or key in ambiguous:
                if key in pending:
                    del pending[key]
                    ambiguous[key] = 1
                ambiguous[key] += 1
                diagnostics["overlapping transaction ID"] += 1
                continue
            pending[key] = (msg, seq, offset, argument, write)
            continue

        if key in ambiguous:
            ambiguous[key] -= 1
            if not ambiguous[key]:
                del ambiguous[key]
            diagnostics["ambiguous responses discarded"] += 1
            continue
        request = pending.pop(key, None)
        if not request:
            diagnostics["unpaired responses"] += 1
            if msg.function == 6 and len(msg.data) == 4:
                point = (*base, int.from_bytes(msg.data[:2], "big"))
                if point in assets:
                    # An echo alone is not a captured request, but we cannot
                    # attribute a later read across this unexplained write.
                    prior.pop(point, None)
                    awaiting.pop(point, None)
                    last_write[point] = seq
            continue
        query, started, offset, argument, write = request
        if function != query.function:
            diagnostics["function mismatch"] += 1
            continue
        if write:
            write.response_frame, write.response_epoch = msg.frame, msg.time
        if msg.function & 0x80:
            if write and len(msg.data) == 1:
                write.response = f"exception {msg.data[0]}"
            continue
        if function == 6:
            if write:
                point = (*base, offset)
                if msg.data != query.data:
                    write.response = "invalid echo"
                else:
                    write.response = "acknowledged"
                    if last_write[point] == started:
                        awaiting[point] = (seq, write)
            continue
        if not (1 <= argument <= 125 and len(msg.data) == 1 + 2 * argument
                and msg.data[0] == 2 * argument):
            diagnostics["invalid block response"] += 1
            continue
        for index, (value,) in enumerate(struct.iter_unpack(">H", msg.data[1:])):
            point = (*base, offset + index)
            if point not in assets or started <= last_write.get(point, -1):
                continue
            prior[point] = (value, query.frame, msg.frame, msg.time)
            if point not in awaiting or started <= awaiting[point][0]:
                continue
            _, write = awaiting.pop(point)
            write.after, write.after_request = value, query.frame
            write.after_frame, write.after_epoch = msg.frame, msg.time
            if value != write.requested:
                write.finding = "readback differs"
            elif write.before is None:
                write.finding = "requested value observed; prior unknown"
            elif write.before == value:
                write.finding = "same value observed"
            else:
                write.finding = "change corroborated"
    diagnostics["unanswered requests"] += len(pending) + sum(ambiguous.values())
    return writes


def analyze(pcap, asset_map, window=None):
    assets = load_assets(asset_map)
    diagnostics = Counter()
    traffic = messages(pcap, {point[:2] for point in assets}, diagnostics)
    if window:
        from decimal import Decimal

        start, end = window
        traffic = (msg for msg in traffic if start <= Decimal(msg.time) < end)
    writes = correlate(traffic, assets, diagnostics)
    for reason, count in diagnostics.items():
        if count:
            print(f"{reason}: {count}", file=sys.stderr)
    return writes


def write_csv(writes, output):
    writer = csv.DictWriter(output, fieldnames=[field.name for field in fields(Write)])
    writer.writeheader()
    writer.writerows(vars(write) for write in writes)
