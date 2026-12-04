import csv
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from verifier.decoder import Message, analyze, correlate
from verifier.order import closeout


ROOT = Path(__file__).resolve().parents[1]
PCAP = ROOT / "tests/fixtures/wo17.pcap"
ASSETS = ROOT / "examples/assets.csv"


class EvidenceTest(unittest.TestCase):
    def test_recorded_session(self):
        writes = analyze(PCAP, ASSETS)
        self.assertEqual(
            [(w.asset, w.before, w.before_frame, w.response_frame, w.after, w.after_frame)
             for w in writes],
            [("AHU-A", 60, 12, 27, 30, 44), ("AHU-B", 60, 16, 34, None, None),
             ("AHU-C", 60, 20, 41, 30, 46)],
        )

    def test_window_ending_before_b_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            order = Path(tmp) / "order.csv"
            order.write_text(
                "order_id,start_utc,end_utc,asset_id,setting,expected_before,target\n"
                "17,2026-11-30T21:49:08Z,2026-11-30T21:49:08.539500Z,AHU-A,report_interval_s,60,30\n"
                "17,2026-11-30T21:49:08Z,2026-11-30T21:49:08.539500Z,AHU-B,report_interval_s,60,30\n"
            )
            report = Path(tmp) / "report"
            closeout(PCAP, ASSETS, order, report)
            with (report / "assets.csv").open() as stream:
                findings = {r["asset"]: r["finding"] for r in csv.DictReader(stream)}
            self.assertEqual(findings, {"AHU-A": "acknowledged; no attributable readback",
                                        "AHU-B": "no write observed"})

    def test_intervening_write_and_inflight_read(self):
        server = ("127.0.0.1", 15020)
        def msg(frame, stream, tid, response, function, data):
            return Message(frame, str(frame), stream, server, "client", response, tid,
                           1, function, bytes.fromhex(data))
        traffic = [
            msg(1, 0, 1, False, 6, "0001001e"),
            msg(2, 0, 1, True, 6, "0001001e"),
            msg(3, 1, 1, False, 3, "00010001"),
            msg(4, 0, 2, False, 6, "00010020"),
            msg(5, 0, 2, True, 6, "00010020"),
            msg(6, 1, 1, True, 3, "02001e"),
            msg(7, 1, 2, False, 3, "00010001"),
            msg(8, 1, 2, True, 3, "020020"),
        ]
        first, second = correlate(traffic, {(*server, 1, 1): "A"}, Counter())
        self.assertIsNone(first.after)
        self.assertEqual((second.before, second.after_frame, second.after), (None, 8, 32))
