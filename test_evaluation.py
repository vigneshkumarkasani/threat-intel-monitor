"""Confidence output, evidence scope and independent scoring checks."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import evaluate as ev
import monitor as m


class EvidenceTests(unittest.TestCase):
    def test_cue_scope(self):
        for body, score in [
            ("CVE-2099-1001 is actively exploited.", 70),
            ("CVE-2099-1001 was fixed. Active exploitation was observed.", 40),
            ("CVE-2099-1001 and CVE-2099-1002 are actively exploited.", 40),
            ("A zero-day affects CVE-2099-1001.", 40),
            ("CVE-2099-1001 could be actively exploited.", 40),
        ]:
            with self.subTest(body=body):
                state = {"findings": []}
                m.record_item(state, "Test", "research", "Advisory", "https://example.org", body, "run")
                for item in state["findings"]:
                    self.assertEqual(m.confidence(item, {})["score"], score)
                self.assertTrue(state["findings"])

    def test_kev_does_not_confirm_malware(self):
        item = dict(kind="malware", cve="CVE-2099-1001", source_type="social",
                    cvss=10, epss=1.0, direct=True)
        kev = {item["cve"]: {}}
        self.assertEqual(m.confidence(item, kev)["score"], 40)
        self.assertEqual(m.confidence(dict(item, kind="exploited"), kev)["score"], 100)
        self.assertIsNone(m.confidence(dict(item, kind="cve"), kev))
        self.assertEqual(m.confidence({"kind": "kev"}, {})["claim"], "exploited")

    def test_dashboard_legacy_support(self):
        with TemporaryDirectory() as d, patch.object(m, "HERE", Path(d)):
            item = dict(kind="exploited", cve="CVE-2099-1001", source_type="news", source="Example",
                        time=m.now_utc().isoformat(), link="https://example.org")
            m.write_dashboard({"findings": [item]}, {}, 1)
            data = json.loads((Path(d) / "feed.json").read_text(encoding="utf-8"))
            score = data["items"][0]["confidence"]
            self.assertEqual(score["score"], 30)
            self.assertIn("older record", score["reason"])


class MeasurementTests(unittest.TestCase):
    def test_precision_recall_and_missed_targets(self):
        results = [("a", "cve", "cve"), ("b", "cve", "exploited"),
                   ("c", "cve", "missed"), ("d", "exploited", "exploited")]
        matrix, scores, correct = ev.metrics(results)
        self.assertEqual(matrix["cve", "missed"], 1)
        self.assertEqual(correct, 2)
        self.assertEqual(scores["cve"], (3, 1, 1/3, 0.5))
        self.assertEqual(scores["exploited"], (1, 0.5, 1, 2/3))
        self.assertEqual(scores["malware"], (0, 0, 0, 0))
        self.assertIn("Macro F1** 38.9%", ev.report(results))

    def test_review_round_trip_and_snapshot_integrity(self):
        with TemporaryDirectory() as d:
            snap = Path(d) / "feed.json"
            path = Path(d) / "labels.jsonl"
            snap.write_text(json.dumps({"items": [
                {"kind": "malware", "cve": "CVE-2099-1001", "confidence": {"score": 70}},
                {"kind": "exploited", "cve": "CVE-2099-1002"},
                {"kind": "kev", "cve": "CVE-2099-1003"}]}), encoding="utf-8")
            items = ev.snapshot(snap)
            ev.export_review(items, path)
            with self.assertRaises(FileExistsError):
                ev.export_review(items, path)
            rows = list(ev.read_rows(path).values())
            self.assertEqual(len(rows), 2)
            self.assertNotIn("kind", rows[0])
            self.assertNotIn("confidence", rows[0])
            with self.assertRaises(ValueError):
                ev.metrics(ev.reviewed(items, path))
            rows[0]["expected"], rows[1]["expected"] = "cve", "skip"
            path.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
            self.assertEqual(ev.reviewed(items, path), [(rows[0]["id"], "cve", "malware")])
            snap.write_bytes(snap.read_bytes() + b"\n")
            with self.assertRaises(ValueError):
                ev.reviewed(ev.snapshot(snap), path)

    def test_published_report_matches_current_classifier(self):
        expected = (ev.CASES.parent / "RESULTS.md").read_text(encoding="utf-8")
        self.assertEqual(ev.report(ev.benchmark(ev.CASES)), expected)


if __name__ == "__main__":
    unittest.main()
