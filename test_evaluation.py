"""Confidence output, evidence scope and independent scoring checks."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import evaluate as ev
import monitor as m


class EvidenceTests(unittest.TestCase):
    def test_catalog_name_does_not_make_a_singular_claim_plural(self):
        title = "Agency adds one bug to its Known Exploited Vulnerabilities catalog"
        body = ("CVE-2099-1001 entered the Known Exploited Vulnerabilities catalog. "
                "Updates address CVE-2099-1001 and CVE-2099-1002.")
        result = m.analyse_article(title, body)
        self.assertEqual(m.classify(result["CVE-2099-1001"]), "exploited")
        self.assertEqual(m.classify(result["CVE-2099-1002"]), "cve")

    def test_exploitation_scope_in_longer_lists(self):
        for title, body, expected in [
            ("Two bugs actively exploited",
             "CVE-2099-1001 and CVE-2099-1002 are actively exploited. "
             "The vendor fixed CVE-2099-1001, CVE-2099-1002 and CVE-2099-1003.",
             ["exploited", "exploited", "cve"]),
            ("Two flaws patched, one of them exploited",
             "The vendor patched CVE-2099-1001 and CVE-2099-1002, including one "
             "(CVE-2099-1002) that is actively exploited.", ["cve", "exploited"]),
            ("", "CVE-2099-1001 and CVE-2099-1002 were fixed. "
             "Only one was actively exploited.", ["cve", "cve"]),
            ("Two actively exploited flaws", "CVE-2099-1001 and CVE-2099-1002 were fixed.",
             ["exploited", "exploited"]),
        ]:
            with self.subTest(body=body):
                result = m.analyse_article(title, body)
                self.assertEqual([m.classify(item) for item in result.values()], expected)

    def test_demonstrations_and_forecasts(self):
        for title in ["Bugs exploited at a hacking contest",
                      "An attacker using a radio could interrupt service",
                      "Researchers expect widespread exploitation attempts",
                      "Vendors warn that exploitation is expected"]:
            with self.subTest(title=title):
                item = m.analyse_article(title, "The issue is CVE-2099-1001.")["CVE-2099-1001"]
                self.assertEqual(m.classify(item), "cve")
        item = m.analyse_article("Bug exploited at a hacking contest",
                                 "CVE-2099-1001 is now exploited in the wild.")["CVE-2099-1001"]
        self.assertEqual(m.classify(item), "exploited")

    def test_followup_delivery_needs_an_incident(self):
        for text, expected in [
            ("Investigators found that attackers installed backdoors.", "malware"),
            ("Separately, attackers installed backdoors.", "exploited"),
            ("The bug could let attackers install backdoors.", "exploited"),
        ]:
            body = "CVE-2099-1001 is being exploited.\n\n" + text
            item = m.analyse_article("", body)["CVE-2099-1001"]
            self.assertEqual(m.classify(item), expected)
            self.assertNotIn("malware", item["direct"])

    def test_names_and_product_features_do_not_prove_delivery(self):
        for text, expected in [
            ("The RomCom group exploited CVE-2099-1001 in attacks.", "exploited"),
            ("Attackers exploited CVE-2099-1001 to install RomCom.", "malware"),
            ("CVE-2099-1001 is a static credential backdoor.", "cve"),
            ("CVE-2099-1001 was exploited by researchers during the recent hacking contest.", "cve"),
            ("The operation abused a flaw (CVE-2099-1001) in a targeted attack.", "exploited"),
            ("The campaign may have exploited CVE-2099-1001.", "exploited"),
        ]:
            with self.subTest(text=text):
                item = m.analyse_article("", text)["CVE-2099-1001"]
                self.assertEqual(m.classify(item), expected)

    def test_explicit_confirmation_for_pair(self):
        body = "CVE-2099-1001 and CVE-2099-1002 were fixed. Both have been added to KEV."
        result = m.analyse_article("", body)
        for item in result.values():
            self.assertEqual(m.classify(item), "exploited")
            self.assertFalse(item["direct"])

    def test_cue_scope(self):
        for body, score in [
            ("CVE-2099-1001 is actively exploited.", 70),
            ("CVE-2099-1001 was fixed. Active exploitation was observed.", 40),
            ("CVE-2099-1001 and CVE-2099-1002 are actively exploited.", 40),
            ("CVE-2099-1001 may have been exploited.", 40),
            ("CVE-2099-1001 may have come under active exploitation.", 40),
            ("CVE-2099-1001 may be under limited, targeted exploitation.", 40),
            ("Fresh exploitation probes target CVE-2099-1001.", 40),
        ]:
            with self.subTest(body=body):
                state = {"findings": []}
                m.record_item(state, "Test", "research", "Advisory", "https://example.org", body, "run")
                for item in state["findings"]:
                    self.assertEqual(m.confidence(item, {})["score"], score)
                self.assertTrue(state["findings"])

    def test_risk_or_public_code_alone_is_not_observed_use(self):
        for text in ["A zero-day affects CVE-2099-1001.",
                     "CVE-2099-1001 could be actively exploited.",
                     "A public exploit for CVE-2099-1001 exists in the wild.",
                     "CVE-2099-1001 might allow the deployment of LockBit.",
                     "Patch now before attackers exploit CVE-2099-1001.",
                     "We did not observe exploitation of CVE-2099-1001.",
                     "CVE-2099-1001 affects a malware scanner.",
                     "CVE-2099-1001 affects the dynamic loader.",
                     "CVE-2099-1001 lets hackers use a local application.",
                     "Systems are vulnerable to attacks exploiting CVE-2099-1001.",
                     "No in-the-wild exploitation of CVE-2099-1001 is known."]:
            with self.subTest(text=text):
                result = m.analyse_article("", text)["CVE-2099-1001"]
                self.assertEqual(m.classify(result), "cve")
                self.assertFalse(result["direct"])

    def test_activity_before_identification(self):
        for claim in ("Hackers took advantage of a flaw.",
                      "Threat actors are likely using the flaw.",
                      "The issue was exploited hours after disclosure.",
                      "An attacker tried to exploit a flaw."):
            with self.subTest(claim=claim):
                result = m.analyse_article("", claim + "\n\nTracked as CVE-2099-1001, it was patched.")
                item = result["CVE-2099-1001"]
                self.assertEqual(m.classify(item), "exploited")
                self.assertFalse(item["direct"])

    def test_collective_claim_and_scope(self):
        ids = "Both CVE-2099-1001 and CVE-2099-1002 were fixed."
        for lead, expected in [
            ("Two bypasses are under active exploitation.", "exploited"),
            ("Attackers are scanning and exploiting two flaws.", "exploited"),
            ("One of two flaws is being exploited.", "cve"),
            ("An unrelated issue was exploited.", "cve"),
        ]:
            with self.subTest(lead=lead):
                result = m.analyse_article("Devices vulnerable to malware attacks", lead + "\n\n" + ids)
                self.assertEqual(len(result), 2)
                for item in result.values():
                    self.assertEqual(m.classify(item), expected)
                    self.assertFalse(item["direct"])

    def test_list_and_timeline(self):
        for body in [
            ("Attackers tried to exploit two flaws.\n\nThe activity began yesterday. "
             "The flaws are CVE-2099-1001 and CVE-2099-1002."),
            ("Two flaws were exploited. The vulnerabilities are listed below.\n\n"
             "CVE-2099-1001 was patched.\n\nCVE-2099-1002 was patched."),
        ]:
            result = m.analyse_article("", body)
            self.assertEqual([m.classify(v) for v in result.values()], ["exploited"] * 2)

    def test_malware_precedence_and_comparison(self):
        body = "Attackers exploited CVE-2099-1001 to deploy crypto miners."
        self.assertEqual(m.classify(m.analyse_article("", body)["CVE-2099-1001"]), "malware")
        body = "A similar flaw was exploited.\n\nThe new flaw is tracked as CVE-2099-1001."
        self.assertEqual(m.classify(m.analyse_article("", body)["CVE-2099-1001"]), "cve")

    def test_comparisons_and_boundaries(self):
        for text in ["CVE-2099-1001 is actively exploited, while CVE-2099-1002 is under review.",
                     "Attackers used CVE-2099-1001. Separately, CVE-2099-1002 was fixed.",
                     "CVE-2099-1001 is actively exploited and is a variant of CVE-2099-1002."]:
            with self.subTest(text=text):
                result = m.analyse_article("", text)
                self.assertEqual(m.classify(result["CVE-2099-1001"]), "exploited")
                self.assertEqual(m.classify(result["CVE-2099-1002"]), "cve")

    def test_shared_claim_in_list_is_indirect(self):
        body = ("Two flaws are actively exploited. The flaws are listed below.\n\n"
                "CVE-2099-1001 and CVE-2099-1002")
        result = m.analyse_article("", body)
        self.assertEqual(len(result), 2)
        for item in result.values():
            self.assertEqual(m.classify(item), "exploited")
            self.assertFalse(item["direct"])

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

    def test_historical_report_and_baseline(self):
        rows = ev.read_rows(ev.HOLDOUT)
        self.assertEqual(len(rows), 76)
        self.assertEqual(len({item["link"] for item in rows.values()}), 72)
        self.assertEqual(len({(item["link"], item["cve"]) for item in rows.values()}), len(rows))
        results = [(key, item["expected"], item["prediction"]) for key, item in rows.items()]
        self.assertEqual(sum(x["expected"] == x["baseline"] for x in rows.values()), 70)
        expected = ev.HOLDOUT.with_name("REPLAY.md").read_text(encoding="utf-8")
        self.assertEqual(ev.report(results, archive=True), expected)

    def test_multisource_manifests_and_report(self):
        dev = ev.read_rows(ev.DEVELOPMENT)
        test = ev.read_rows(ev.MULTISOURCE)
        seen = {r["link"] for r in ev.read_rows(ev.HOLDOUT).values()}
        for batch, support, counts in [("A", 62, (58, 58, 62)), ("B", 79, (74, 75, 78)),
                                       ("C", 115, (104, 106, 115)), ("D", 106, (105, 105, 105))]:
            rows = {k: v for k, v in (test if batch == "D" else dev).items() if v["batch"] == batch}
            self.assertEqual({v["source"] for v in rows.values()}, set(ev.PUBLISHERS))
            self.assertEqual(len({(v["link"], v["cve"]) for v in rows.values()}), len(rows))
            links = {v["link"] for v in rows.values()}
            self.assertTrue(seen.isdisjoint(links))
            seen.update(links)
            for field, hits in zip(("baseline", "first_pass", "prediction"), counts):
                results = [(k, v["expected"], v[field]) for k, v in rows.items()]
                matrix, scores, _ = ev.metrics(results)
                self.assertEqual(scores["exploited"][0], support)
                self.assertEqual(matrix["exploited", "exploited"], hits)
        saved = [(k, r["expected"], r["prediction"]) for k, r in test.items()]
        report = ev.report(saved, publishers={k: r["source"] for k, r in test.items()})
        self.assertEqual(report, ev.MULTISOURCE.with_name("HOLDOUT.md").read_text(encoding="utf-8"))

    def test_excerpt_preserves_complete_id(self):
        prefix = "x" * 486 + " "
        self.assertEqual(ev.excerpt("<p>" + prefix + "CVE-2099-1234567 trailing</p>"),
                         prefix + "CVE-2099-1234567")
        self.assertEqual(len(ev.excerpt("x" * 550)), 500)

    def test_precision_comparison_requires_complete_matching_labels(self):
        rows = {"a": dict(batch="E", expected="exploited", baseline="cve", source="th"),
                "b": dict(batch="E", expected="cve", baseline="exploited", source="sa")}
        results = [("a", "exploited", "missed"), ("b", "cve", "cve")]
        text = ev.comparison(results, rows)
        self.assertIn("| All | 260c1b9 | 0 | 1 | 1 |", text)
        self.assertIn("| All | Revised | 0 | 0 | 1 |", text)
        for invalid in (results[:1], results + results[:1],
                        [results[0], ("b", "exploited", "exploited")]):
            with self.assertRaises(ValueError):
                ev.comparison(invalid, rows)

    def test_published_precision_comparison(self):
        rows = ev.read_rows(ev.PRECISION)
        earlier = {r["link"] for p in (ev.HOLDOUT, ev.MULTISOURCE, ev.DEVELOPMENT)
                   for r in ev.read_rows(p).values()}
        dev = ev.read_rows(ev.PRECISION_DEV)
        self.assertEqual({r["batch"] for r in rows.values()}, {"G"})
        self.assertEqual({r["batch"] for r in dev.values()}, {"E", "F"})
        for batch, size, hits, false_alarms, misses in [
                ("E", 241, 130, 1, 0), ("F", 241, 109, 0, 1), ("G", 260, 100, 2, 4)]:
            selected = [r for r in (rows if batch == "G" else dev).values() if r["batch"] == batch]
            self.assertEqual(len(selected), size)
            self.assertEqual(len({(r["link"], r["cve"]) for r in selected}), size)
            matrix, rates, _ = ev.metrics([(r["id"], r["expected"], r["prediction"]) for r in selected])
            self.assertEqual(matrix["exploited", "exploited"], hits)
            self.assertEqual(rates["exploited"][:3],
                             (hits + misses, hits / (hits + false_alarms), hits / (hits + misses)))
            links = {r["link"] for r in selected}
            self.assertTrue(earlier.isdisjoint(links))
            self.assertEqual({r["source"] for r in selected}, set(ev.PUBLISHERS))
            earlier.update(links)
        for row in rows.values():
            self.assertRegex(row["sha256"], "^[0-9a-f]{64}$")
            self.assertNotIn("body", row)
        results = [(k, r["expected"], r["prediction"]) for k, r in rows.items()]
        saved = ev.PRECISION.with_name("COMPARISON.md").read_text(encoding="utf-8")
        self.assertEqual(ev.comparison(results, rows), saved)

    def test_replay_scores_the_text_and_rejects_drift(self):
        with TemporaryDirectory() as d:
            page = Path(d) / "feed.xml"
            labels = Path(d) / "labels.jsonl"
            title = "CVE-2099-1001 is actively exploited"
            row = dict(id="one", cve="CVE-2099-1001", link="https://example.org",
                       expected="exploited", prediction="cve", sha256=ev.input_hash(title, ""))
            labels.write_text(json.dumps(row), encoding="utf-8")
            xml = f"<rss><channel><item><title>{title}</title><link>https://example.org</link></item></channel></rss>"
            page.write_text(xml, encoding="utf-8")
            self.assertEqual(ev.archive_results([page], labels), [("one", "exploited", "exploited")])
            page.write_text(xml.replace("actively", "possibly"), encoding="utf-8")
            with self.assertRaises(ValueError):
                ev.archive_results([page], labels)
            with self.assertRaises(ValueError):
                ev.archive_results([], labels)


if __name__ == "__main__":
    unittest.main()
