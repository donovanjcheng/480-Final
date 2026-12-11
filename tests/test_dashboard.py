"""Integration checks for the report adapter, provenance boundary and HTTP interface."""

import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import patch

from demo.server import INPUTS, Store, handler


class DashboardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.store = Store(root / "data", root / "incoming", all_sources=True)
        self.store.incoming.mkdir()

    def test_presentation_only_shows_partial_three_without_deleting_other_data(self):
        other = self.store.run("archive:scope-1")
        main = self.store.run("archive:partial-3")
        presentation = Store(self.store.data, self.store.incoming)
        self.assertEqual([source["id"] for source in presentation.sources()],
                         ["archive:partial-3"])
        self.assertEqual([run["id"] for run in presentation.runs()], [main["id"]])
        self.assertEqual(presentation.report(main["id"])["source"], "archive:partial-3")
        with self.assertRaisesRegex(ValueError, "presentation"):
            presentation.preview("archive:scope-1")
        with self.assertRaisesRegex(ValueError, "presentation"):
            presentation.run("archive:scope-1")
        with self.assertRaisesRegex(ValueError, "presentation"):
            presentation.report(other["id"])
        bundle = self.store.incoming / "extra"
        self.store.copy_inputs("archive:scope-1", bundle)
        self.assertEqual([source["id"] for source in presentation.sources()],
                         ["archive:partial-3"])
        with self.assertRaisesRegex(ValueError, "presentation"):
            presentation.run("bundle:extra")
        self.assertEqual(self.store.report(other["id"])["source"], "archive:scope-1")
        latest = self.store.run("archive:partial-3")
        self.assertEqual([run["id"] for run in presentation.runs()], [latest["id"]])

    def test_real_report_frame_and_input_boundary(self):
        report = self.store.run("archive:partial-3")
        self.assertEqual([a["finding"] for a in report["assets"]],
                         ["change corroborated", "acknowledged; no attributable readback"])
        self.assertEqual(report["writes"][1]["after"], "")
        directory = self.store.directory(report["id"])
        self.assertEqual({p.name for p in (directory / "inputs").iterdir()}, set(INPUTS))
        self.assertNotIn("truth.json", str(list(directory.rglob("*"))))
        packet = self.store.frame(report["id"], 16)
        self.assertIn("Modbus", packet["detail"])
        self.assertIn("Register Value (UINT16): 33", packet["detail"])
        self.assertEqual(packet["filter"], "frame.number == 16")
        with self.assertRaises(ValueError):
            self.store.frame(report["id"], 1)
        self.assertEqual(self.store.runs()[0]["id"], report["id"])

    def test_nonhappy_path_outcomes_are_preserved(self):
        omitted = self.store.run("archive:partial-1")
        self.assertEqual(omitted["assets"][1]["finding"], "no write observed")
        multiple = self.store.run("archive:ambiguous-1")
        self.assertEqual(multiple["assets"][1]["finding"], "multiple writes; review evidence")
        self.assertEqual(len([w for w in multiple["writes"] if w["asset"] == "AHU-B"]), 2)
        scope = self.store.run("archive:scope-1")
        self.assertEqual(scope["assets"][2]["scope"], "unlisted")
        self.assertEqual(scope["assets"][2]["finding"], "change corroborated")

    def test_corrupt_bundle_never_publishes(self):
        bundle = self.store.incoming / "broken"
        self.store.copy_inputs("archive:partial-3", bundle)
        (bundle / "traffic.pcap").write_bytes(b"corrupt capture")
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.store.run("bundle:broken")
        self.assertEqual(self.store.runs(), [])
        self.assertEqual(list(self.store.data.iterdir()), [])

    def test_decoder_failure_never_publishes(self):
        with patch("demo.server.subprocess.run") as run:
            run.return_value.returncode = 1
            run.return_value.stderr = "decoder unavailable"
            with self.assertRaisesRegex(ValueError, "decoder unavailable"):
                self.store.run("archive:partial-3")
        self.assertEqual(self.store.runs(), [])
        self.assertEqual(list(self.store.data.iterdir()), [])

    def test_staging_and_source_containment(self):
        bundle = Path(self.tmp.name) / "original"
        self.store.copy_inputs("archive:partial-3", bundle)
        (bundle / "truth.json").write_text('{"private": true}')
        source = self.store.stage_bundle(bundle)
        report = self.store.run(source)
        self.assertTrue(report["checksum_verified"])
        staged = self.store.bundle(source.removeprefix("bundle:"))
        self.assertEqual({p.name for p in staged.iterdir()}, set(INPUTS))
        self.assertEqual(staged.stat().st_mode & 0o777, 0o755)
        self.assertEqual((staged / "traffic.pcap").stat().st_mode & 0o777, 0o644)
        for name in ("../original", str(bundle)):
            with self.assertRaises(ValueError):
                self.store.bundle(name)
        (self.store.incoming / "escape").symlink_to(bundle, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.store.bundle("escape")

    def test_preview_has_no_findings_and_publishes_nothing(self):
        data = self.store.preview("archive:partial-3")
        self.assertEqual(data["order"][0]["target"], "33")
        self.assertNotIn("assets", data)
        self.assertEqual(self.store.runs(), [])

    def test_http_endpoints_downloads_and_errors(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler(self.store))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_port}"
        with urlopen(url + "/api/health") as response:
            self.assertTrue(json.load(response)["ok"])
        request = Request(url + "/api/runs", data=b'{"source":"archive:partial-3"}',
                          headers={"Content-Type": "application/json"})
        with urlopen(request) as response:
            self.assertEqual(response.status, 201)
            report = json.load(response)
        with urlopen(url + f"/api/runs/{report['id']}/downloads/writes") as response:
            self.assertIn(b"change corroborated", response.read())
        for path in ("/truth.json", f"/api/runs/{report['id']}/downloads/truth",
                     f"/api/runs/{report['id']}/frames/999999", "/api/runs/invalid"):
            with self.assertRaises(HTTPError) as error:
                urlopen(url + path)
            error.exception.close()
        wrong_origin = Request(url + "/api/runs", data=b'{"source":"archive:partial-3"}',
                               headers={"Origin": "http://elsewhere.test"})
        with self.assertRaises(HTTPError) as error:
            urlopen(wrong_origin)
        self.assertEqual(error.exception.code, 403)
        error.exception.close()
        invalid = Request(url + "/api/runs", data=b'{"source":[]}')
        with self.assertRaises(HTTPError) as error:
            urlopen(invalid)
        self.assertEqual(error.exception.code, 400)
        error.exception.close()
