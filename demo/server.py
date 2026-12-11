"""File-backed demo dashboard and CLI. No simulator state is used as evidence."""

import argparse
import csv
import hashlib
import json
import mimetypes
import os
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import unquote, urlparse

ROOT = Path(__file__).resolve().parents[1]
WEB = Path(__file__).parent / "web"
INPUTS = ("traffic.pcap", "assets.csv", "order.csv", "SHA256SUMS")
DOWNLOADS = {
    "capture": "inputs/traffic.pcap",
    "map": "inputs/assets.csv",
    "order": "inputs/order.csv",
    "checksum": "inputs/SHA256SUMS",
    "assets": "closeout/assets.csv",
    "writes": "closeout/writes.csv",
}
FRAMES = ("write_frame", "response_frame", "before_request", "before_frame",
          "after_request", "after_frame")
PRESENTATION_SOURCE = "archive:partial-3"
SCENARIOS = [f"{group}-{n}" for group in
             ("complete", "partial", "value", "scope", "ambiguous") for n in range(1, 4)] + ["transfer"]


def table(path):
    with path.open(newline="", encoding="utf-8-sig") as stream:
        return list(csv.DictReader(stream))


class Store:
    def __init__(self, data, incoming, archive=ROOT / "evaluation/held-out.tar.gz",
                 all_sources=False):
        self.data = Path(data).resolve()
        self.incoming = Path(incoming).resolve()
        self.archive = Path(archive)
        self.all_sources = all_sources
        self.data.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self._compatibility = None

    def compatibility(self):
        if self._compatibility is None:
            try:
                with TemporaryDirectory() as temporary:
                    inputs = Path(temporary) / "inputs"
                    self.copy_inputs("archive:partial-3", inputs)
                    result = subprocess.run(
                        ["tshark", "-n", "-r", str(inputs / "traffic.pcap"),
                         "-d", "tcp.port==15020-15021,mbtcp", "-Y", "mbtcp",
                         "-T", "fields", "-e", "@mbtcp"],
                        capture_output=True, text=True, timeout=15)
                    ok = result.returncode == 0 and bool(result.stdout.strip())
                    self._compatibility = {"ok": ok, "service": "maintenance-verifier",
                                           "detail": "Raw Modbus decode available" if ok else result.stderr.strip()}
            except (OSError, subprocess.SubprocessError, tarfile.TarError) as error:
                self._compatibility = {"ok": False, "detail": str(error)}
        return self._compatibility

    def bundle(self, name):
        path = (self.incoming / name).resolve()
        if not path.is_relative_to(self.incoming) or not path.is_dir():
            raise ValueError("Bundle must be a directory inside the configured incoming folder")
        for filename in INPUTS:
            item = path / filename
            if not item.is_file() or not item.resolve().is_relative_to(self.incoming):
                raise ValueError(f"Bundle is missing a regular input: {filename}")
        return path

    def sources(self):
        if not self.all_sources:
            return [{"id": PRESENTATION_SOURCE, "name": "partial-3",
                     "kind": "Presentation capture"}]
        result = [{"id": f"archive:{name}", "name": name, "kind": "Archived evaluation"}
                  for name in SCENARIOS]
        if self.incoming.exists():
            for capture in sorted(self.incoming.rglob("traffic.pcap")):
                name = str(capture.parent.relative_to(self.incoming))
                if any(part.startswith(".") for part in Path(name).parts):
                    continue
                try:
                    self.bundle(name)
                except (ValueError, OSError):
                    continue
                result.append({"id": f"bundle:{name}", "name": name, "kind": "Imported capture"})
        return result

    def copy_inputs(self, source, destination):
        if not self.all_sources and source != PRESENTATION_SOURCE:
            raise ValueError("Only partial-3 is enabled for the presentation; set DEMO_ALL_SOURCES=1 for other captures")
        destination.mkdir()
        kind, _, name = source.partition(":")
        if kind == "archive" and name in SCENARIOS:
            with tarfile.open(self.archive) as archive:
                for filename in INPUTS:
                    member = archive.getmember(f"./{name}/{filename}")
                    if not member.isfile():
                        raise ValueError("Archive input is not a regular file")
                    with archive.extractfile(member) as stream:
                        (destination / filename).write_bytes(stream.read())
        elif kind == "bundle":
            bundle = self.bundle(name)
            for filename in INPUTS:
                shutil.copyfile(bundle / filename, destination / filename)
        else:
            raise ValueError("Unknown source")

    def preview(self, source):
        with TemporaryDirectory() as temporary:
            inputs = Path(temporary) / "inputs"
            self.copy_inputs(source, inputs)
            return {"source": source, "order": table(inputs / "order.csv"),
                    "map": table(inputs / "assets.csv")}

    def run(self, source):
        # Serialize browser submissions. Each process/terminal still gets a unique directory.
        with self.lock, TemporaryDirectory(dir=self.data, prefix=".pending-") as temporary:
            stage = Path(temporary)
            inputs = stage / "inputs"
            self.copy_inputs(source, inputs)
            digest = hashlib.sha256((inputs / "traffic.pcap").read_bytes()).hexdigest()
            checksums = (inputs / "SHA256SUMS").read_text().splitlines()
            expected = [line.split()[0] for line in checksums
                        if len(line.split()) == 2 and line.split()[1].lstrip("*") == "traffic.pcap"]
            if expected != [digest]:
                raise ValueError("Capture checksum mismatch or missing traffic.pcap checksum")
            command = [sys.executable, "-m", "verifier", "--pcap", str(inputs / "traffic.pcap"),
                       "--assets", str(inputs / "assets.csv"), "--order", str(inputs / "order.csv"),
                       "--out", str(stage / "closeout")]
            process = subprocess.run(command, capture_output=True, text=True, timeout=120)
            if process.returncode:
                raise ValueError(process.stderr.strip() or "Verifier failed")
            run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:10]
            report = {
                "id": run_id, "source": source,
                "analyzed_at": datetime.now(timezone.utc).isoformat(),
                "sha256": digest, "checksum_verified": True,
                "order": table(inputs / "order.csv"), "map": table(inputs / "assets.csv"),
                "assets": table(stage / "closeout/assets.csv"),
                "writes": table(stage / "closeout/writes.csv"),
                "diagnostics": process.stderr.strip(),
            }
            (stage / "report.json").write_text(json.dumps(report, indent=2) + "\n")
            stage.rename(self.data / run_id)
            return report

    def stage_bundle(self, source):
        """Copy only allowed inputs to a container-readable inbox, preserving the original."""
        source = Path(source).resolve()
        inbox = self.incoming / "dashboard-inbox"
        inbox.mkdir(parents=True, exist_ok=True)
        inbox.chmod(0o755)
        name = uuid.uuid4().hex[:12]
        with TemporaryDirectory(dir=inbox, prefix=".stage-") as temporary:
            stage = Path(temporary)
            for filename in INPUTS:
                shutil.copyfile(source / filename, stage / filename)
                (stage / filename).chmod(0o644)
            stage.chmod(0o755)
            stage.rename(inbox / name)
        return f"bundle:dashboard-inbox/{name}"

    def directory(self, run_id):
        if not re.fullmatch(r"\d{8}T\d{6}-[a-f0-9]{10}", run_id):
            raise ValueError("Invalid run ID")
        path = self.data / run_id
        if not (path / "report.json").is_file():
            raise ValueError("Run not found")
        if not self.all_sources and json.loads((path / "report.json").read_text())["source"] != PRESENTATION_SOURCE:
            raise ValueError("Run is not available in presentation mode")
        return path

    def report(self, run_id):
        return json.loads((self.directory(run_id) / "report.json").read_text())

    def runs(self):
        visible = [{"id": report["id"], "source": report["source"],
                    "analyzed_at": report["analyzed_at"]}
                   for path in self.data.glob("*/report.json")
                   if not path.parent.name.startswith(".")
                   for report in [json.loads(path.read_text())]
                   if self.all_sources or report["source"] == PRESENTATION_SOURCE]
        visible.sort(key=lambda report: report["analyzed_at"], reverse=True)
        return visible if self.all_sources else visible[:1]

    def frame(self, run_id, number):
        report = self.report(run_id)
        cited = {int(w[key]) for w in report["writes"] for key in FRAMES if w[key]}
        if number not in cited:
            raise ValueError("Frame is not cited by this report")
        path = self.directory(run_id)
        command = ["tshark", "-n", "-r", str(path / "inputs/traffic.pcap")]
        ports = ",".join(str(port) for port in sorted({int(row["server_port"]) for row in report["map"]}))
        # Decode-as alone does not set the dissector's request/response direction
        # on nonstandard ports. The preference enables full register dissection.
        command += ["-o", f"mbtcp.tcp.port:{ports}"]
        command += ["-Y", f"frame.number == {number}", "-V"]
        process = subprocess.run(command, capture_output=True, text=True, timeout=30)
        if process.returncode:
            raise ValueError(process.stderr.strip() or "Packet inspection failed")
        return {"frame": number, "filter": f"frame.number == {number}", "detail": process.stdout}


def handler(store):
    class Handler(BaseHTTPRequestHandler):
        def send(self, value, status=200, content_type="application/json", filename=None):
            body = json.dumps(value).encode() if content_type == "application/json" else value
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            try:
                path = unquote(urlparse(self.path).path)
                parts = path.strip("/").split("/")
                if path == "/api/health":
                    health = store.compatibility()
                    self.send(health, 200 if health["ok"] else 503)
                elif path == "/api/sources":
                    self.send(store.sources())
                elif path == "/api/runs":
                    self.send(store.runs())
                elif len(parts) == 3 and parts[:2] == ["api", "runs"]:
                    self.send(store.report(parts[2]))
                elif len(parts) == 5 and parts[:2] == ["api", "runs"] and parts[3] == "frames":
                    self.send(store.frame(parts[2], int(parts[4])))
                elif len(parts) == 5 and parts[:2] == ["api", "runs"] and parts[3] == "downloads":
                    relative = DOWNLOADS.get(parts[4])
                    if not relative:
                        raise ValueError("Unknown download")
                    file = store.directory(parts[2]) / relative
                    self.send(file.read_bytes(), content_type="application/octet-stream", filename=file.name)
                elif path in ("/", "/app.js", "/style.css"):
                    file = WEB / ("index.html" if path == "/" else path[1:])
                    self.send(file.read_bytes(), content_type=mimetypes.guess_type(file.name)[0] or "text/plain")
                else:
                    self.send({"error": "Not found"}, 404)
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                self.send({"error": str(error)}, 400)

        def do_POST(self):
            try:
                origin = self.headers.get("Origin")
                if origin and urlparse(origin).netloc != self.headers.get("Host"):
                    self.send({"error": "Cross-origin requests are not accepted"}, 403)
                    return
                length = int(self.headers.get("Content-Length", 0))
                if not 0 < length <= 4096:
                    raise ValueError("Expected a small JSON request")
                payload = json.loads(self.rfile.read(length))
                source = payload.get("source")
                if not isinstance(source, str):
                    raise ValueError("source must be a string")
                if self.path == "/api/preview":
                    self.send(store.preview(source))
                elif self.path == "/api/runs":
                    self.send(store.run(source), 201)
                else:
                    self.send({"error": "Not found"}, 404)
            except (ValueError, AttributeError, KeyError, OSError, tarfile.TarError,
                    subprocess.SubprocessError) as error:
                self.send({"error": str(error)}, 400)
    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=Path(os.environ.get("DEMO_DATA", ROOT / "reports/dashboard")))
    parser.add_argument("--incoming", type=Path, default=Path(os.environ.get("DEMO_INCOMING", ROOT / "runs")))
    parser.add_argument("--archive", type=Path, default=ROOT / "evaluation/held-out.tar.gz")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    run = commands.add_parser("run")
    run.add_argument("--source", default="archive:partial-3",
                     help="archive:partial-3 or bundle:path/relative/to/incoming")
    stage = commands.add_parser("stage")
    stage.add_argument("--bundle", type=Path, required=True,
                       help="Copy four evidence inputs into a container-readable inbox")
    args = parser.parse_args()
    store = Store(args.data, args.incoming, args.archive,
                  all_sources=os.environ.get("DEMO_ALL_SOURCES") == "1")
    try:
        if args.command == "stage":
            print(store.stage_bundle(args.bundle))
        elif args.command == "run":
            report = store.run(args.source)
            print(f"SHA-256 verified: {report['sha256']}")
            print(f"Run: {report['id']}\nReports: {store.data / report['id'] / 'closeout'}")
            for row in report["assets"]:
                print(f"{row['asset']} | {row['scope']} | {row['finding']}")
        else:
            print(f"Dashboard: http://{args.host}:{args.port}", flush=True)
            ThreadingHTTPServer((args.host, args.port), handler(store)).serve_forever()
    except (ValueError, KeyError, OSError, tarfile.TarError, subprocess.SubprocessError) as error:
        parser.exit(1, f"dashboard: {error}\n")
