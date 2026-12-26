"""Offline regression tests. No real credentials, delivery or persistent state."""
import io
import json
import os
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs

import monitor as m


def finding(n=1, kind="cve", title="Example update", **extra):
    cve = None if kind == "malware_news" else f"CVE-2099-{n:04d}"
    return dict(cve=cve, kind=kind, title=title, source="Example", source_type="news",
                run="test", time=m.now_utc().isoformat(), link=f"https://example.org/{n}",
                malware=[], terms=[], **extra)


class AlertTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads(m.SOURCES_FILE.read_text(encoding="utf-8"))
        self.config.update(watchlist={"terms": ["Cisco", "PAN-OS"], "mute_other_new_cves": True},
                           alerts={"new_cve_instant": "watchlist_critical", "critical_cvss": 9},
                           grouping={"min_alerts_per_vendor": 3}, malware_news={"alerts": False})
        self.scores = {}
        self.kev = {}
        self.state = {"findings": []}
        self.mock("nvd_lookup", side_effect=lambda _, c, key: self.scores.get(c, {}))
        self.mock("epss_lookup", return_value={})
        urlopen = patch.object(m.urllib.request, "urlopen", side_effect=AssertionError("network"))
        self.http = urlopen.start()
        self.addCleanup(urlopen.stop)

    def mock(self, name, **kwargs):
        p = patch.object(m, name, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def plan(self, *items):
        self.state["findings"] = list(items)
        return m.instant_alerts(self.state, self.kev, "test", policy=m.AlertPolicy(self.config))

    def digest(self):
        return "\n".join(m.build_digest(self.state, self.kev, m.now_utc() - timedelta(days=1),
                                        "", policy=m.AlertPolicy(self.config)))

    def test_watchlist_and_score_boundary(self):
        item = finding(title="cIsCo bulletin")
        for score, expected in [(None, 0), (8.9, 0), (9.0, 1), (10, 1)]:
            self.scores[item["cve"]] = {"cvss": score}
            self.assertEqual(len(self.plan(item)), expected)
        self.assertFalse(self.plan(finding(title="CiscoSystems")))
        self.assertIn("WATCHLIST", self.plan(finding(summary="pan-os update"))[0]["text"])
        self.scores[item["cve"]]["description"] = "Cisco router"
        self.assertTrue(self.plan(finding()))
        self.config["alerts"]["critical_cvss"] = 9.8
        self.scores[item["cve"]]["cvss"] = 9.7
        self.assertFalse(self.plan(item))

    def test_non_watchlist_digest_and_modes(self):
        items = [finding(), finding(2, title="Cisco update")]
        self.config["alerts"]["new_cve_instant"] = "none"
        self.assertFalse(self.plan(*items))
        digest = self.digest()
        self.assertLess(digest.index("Watchlist"), digest.index("Other new CVEs"))
        self.assertLess(digest.index(items[1]["cve"]), digest.index(items[0]["cve"]))
        self.config["alerts"]["new_cve_instant"] = "all"
        messages = self.plan(*items)
        self.assertTrue(messages[0]["silent"])
        self.assertFalse(messages[1]["silent"])

    def test_urgent_bypasses_filter_with_kev_watchlist_match(self):
        self.config["alerts"]["new_cve_instant"] = "none"
        entry = finding(3, "kev")
        self.kev[entry["cve"]] = {"vendorProject": "Cisco"}
        msgs = self.plan(finding(1, "exploited"), finding(2, "malware"), entry)
        self.assertEqual([x["kind"] for x in msgs], ["kev", "malware", "exploited"])
        self.assertIn("WATCHLIST", msgs[0]["text"])
        self.assertFalse(any(x.get("silent") for x in msgs))

    def test_same_run_escalation_and_shared_article(self):
        self.config["alerts"]["new_cve_instant"] = "all"
        a, b = finding(), finding(2)
        b["link"] = a["link"]
        msgs = self.plan(a, b, finding(kind="exploited"), finding(kind="malware"))
        self.assertEqual([x["kind"] for x in msgs], ["malware", "cve"])
        self.assertNotIn(b["cve"], msgs[0]["text"])
        self.state["outbox"] = msgs
        self.assertFalse(self.plan(a, b, finding(kind="malware")))

    def test_vendor_groups_and_disable(self):
        self.config["alerts"]["new_cve_instant"] = "all"
        items = [finding(i, title=name) for i, name in enumerate(["Windows", "Microsoft", "Azure"])]
        self.assertEqual(len(self.plan(*items[:2])), 2)
        group, = self.plan(*items)
        self.assertIn("Microsoft", group["text"])
        self.assertIn("Microsoft · 3 CVEs", self.digest())
        self.assertEqual(len(group["keys"]), 3)
        self.assertTrue(group["silent"])
        self.assertNotIn("cve", group)
        self.assertEqual(len(self.plan(*items, finding(5, title="Cisco and Windows"))), 2)
        self.config["grouping"]["min_alerts_per_vendor"] = 0
        self.assertEqual(len(self.plan(*items)), 3)
        self.assertNotIn("Microsoft · 3 CVEs", self.digest())

    def test_malware_news_toggle(self):
        item = finding(kind="malware_news", title="Sample story")
        self.assertFalse(self.plan(item))
        self.assertNotIn(item["title"], self.digest())
        self.assertIn(item, self.state["findings"])
        self.config["malware_news"]["alerts"] = True
        self.assertIn(item["title"], self.plan(item)[0]["text"])
        self.assertIn(item["title"], self.digest())

    def test_confidence_matches_reported_claim(self):
        item = finding(kind="malware", direct=True)
        self.kev[item["cve"]] = {"vendorProject": "Example"}
        msg, = self.plan(item)
        self.assertIn("Malware association · Moderate 60/100", msg["text"])
        self.assertNotIn("Confirmed", msg["text"])
        self.state["findings"].append(finding(kind="exploited"))
        digest = self.digest()
        self.assertIn("Exploitation · Confirmed 100/100", digest)
        self.assertIn("Malware association · Moderate 60/100", digest)
        self.assertNotIn("officially confirmed", digest)

    def test_strongest_source_for_same_claim(self):
        article = finding(kind="exploited", direct=True)
        advisory = dict(article, source="Vendor", source_type="vendor")
        msg, = self.plan(article, advisory, article)
        self.assertIn("High 80/100", msg["text"])
        self.assertNotIn("CONFIRMS", msg["text"])
        self.assertEqual(self.digest().count("High 80/100"), 1)

    def test_large_batch_keeps_all_keys_and_splits_cards(self):
        self.config["alerts"]["new_cve_instant"] = "all"
        items = [finding(i, title="Windows update") for i in range(33)]
        groups = self.plan(*items)
        self.assertEqual([len(m["keys"]) for m in groups], [15, 15, 3])
        self.assertTrue(all(len(group["text"]) <= 4096 for group in groups))
        self.assertEqual({key for msg in groups for key, _ in msg["keys"]},
                         {item["cve"] + "|cve" for item in items})

    def test_silent_delivery_and_group_escalation(self):
        self.config["alerts"]["new_cve_instant"] = "all"
        items = [finding(i, title="Windows update") for i in range(3)]
        batch, = self.plan(*items)
        self.http.side_effect = [self.response(42), self.response(43)]
        self.assertTrue(m.deliver(self.state, batch, "bot", "chat"))
        self.assertNotIn("cards", self.state)
        self.state["alerted"] = dict(batch["keys"])
        msg, = self.plan(finding(1, "exploited"))
        self.assertTrue(m.deliver(self.state, msg, "bot", "chat"))
        first, second = [call.args[0] for call in self.http.call_args_list]
        self.assertIn(b"disable_notification=true", first.data)
        self.assertNotIn(b"disable_notification", second.data)
        self.assertTrue(second.full_url.endswith("/sendMessage"))

    def test_ambiguous_vendor_stays_separate(self):
        self.config["alerts"]["new_cve_instant"] = "all"
        items = [finding(i, title="Windows and Android updates") for i in range(3)]
        self.assertEqual(len(self.plan(*items)), 3)
        for item in items:
            self.scores[item["cve"]] = {"description": "Microsoft Windows"}
        self.assertEqual(len(self.plan(*items)), 1)

    def message(self, kind):
        return self.plan(finding(kind=kind, title="Cisco update"))[0]

    def test_edit_then_fresh_kev(self):
        send = self.mock("send_telegram", side_effect=[41, 41, 42])
        for kind, target in [("exploited", None), ("malware", 41), ("kev", None)]:
            self.assertTrue(m.deliver(self.state, self.message(kind), "bot", "chat"))
            self.assertEqual(send.call_args.kwargs["edit_id"], target)
        self.assertIn("Timeline", send.call_args.args[2])
        self.assertIn("Exploitation reported", send.call_args.args[2])
        self.assertEqual(self.state["cards"][finding()["cve"]]["id"], 42)

    def test_failed_edit_retains_original_and_stale_retry_cannot_downgrade(self):
        send = self.mock("send_telegram", side_effect=[7, None, 9])
        m.deliver(self.state, self.message("exploited"), "bot", "chat")
        retry = self.message("malware")
        self.assertFalse(m.deliver(self.state, retry, "bot", "chat"))
        self.assertEqual(self.state["cards"][retry["cve"]]["kind"], "exploited")
        m.deliver(self.state, self.message("kev"), "bot", "chat")
        self.assertTrue(m.deliver(self.state, retry, "bot", "chat"))
        self.assertEqual(send.call_count, 3)

    def test_wrong_chat_or_expired_card_never_edited(self):
        send = self.mock("send_telegram", return_value=42)
        m.deliver(self.state, self.message("exploited"), "bot", "one")
        m.deliver(self.state, self.message("malware"), "bot", "two")
        self.assertIsNone(send.call_args.kwargs["edit_id"])
        card = self.state["cards"][finding()["cve"]]
        card["time"] = (m.now_utc() - timedelta(days=15)).isoformat()
        m.deliver(self.state, self.message("malware"), "bot", "two")
        self.assertIsNone(send.call_args.kwargs["edit_id"])

    @staticmethod
    def response(mid):
        return io.BytesIO(json.dumps({"ok": True, "result": {"message_id": mid}}).encode())

    @staticmethod
    def error(description, code=400):
        return HTTPError("https://example.org", code, "error", {}, io.BytesIO(description.encode()))

    def test_deleted_message_falls_back_to_new(self):
        self.http.side_effect = [self.error("message to edit not found"), self.response(8)]
        self.assertEqual(m.send_telegram("bot", "chat", "test", edit_id=7), 8)
        edit, new = [call.args[0] for call in self.http.call_args_list]
        self.assertTrue(edit.full_url.endswith("/editMessageText"))
        self.assertEqual(parse_qs(edit.data)[b"message_id"], [b"7"])
        self.assertTrue(new.full_url.endswith("/sendMessage"))
        self.assertNotIn(b"message_id", new.data)

    def test_unchanged_edit_is_success_and_server_error_does_not_duplicate(self):
        self.http.side_effect = [self.error("message is not modified"), self.error("busy", 500)]
        self.assertEqual(m.send_telegram("bot", "chat", "test", edit_id=7), 7)
        self.assertIsNone(m.send_telegram("bot", "chat", "test", edit_id=7))
        self.assertEqual(self.http.call_count, 2)

    def test_workflow_reloads_card_and_retries_outbox(self):
        self.mock("check_kev", return_value={})
        for name in ("check_bluesky", "check_x", "check_github"):
            self.mock(name)
        self.mock("digest_due", return_value=False)
        events = iter(["exploited", "malware", None])

        def collect(state, feeds, run):
            kind = next(events)
            if kind:
                state["findings"].append(dict(finding(kind=kind), run=run))
            return len(feeds)

        self.mock("check_feeds", side_effect=collect)
        self.http.side_effect = [self.response(51), self.error("busy", 500), self.response(51)]
        env = {"TELEGRAM_BOT_TOKEN": "dummy", "TELEGRAM_CHAT_ID": "example-chat"}
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, env, clear=True), \
                patch.object(m, "HERE", Path(d)), patch.object(m, "STATE_FILE", Path(d) / "seen.json"), \
                patch.object(m.time, "sleep"):
            m.STATE_FILE.write_text('{"findings":[]}', encoding="utf8")
            m.main()
            m.main()
            self.assertEqual(len(m.load_state()["outbox"]), 1)
            m.main()
            state = m.load_state()
            self.assertEqual(state["outbox"], [])
            self.assertEqual(state["cards"][finding()["cve"]]["kind"], "malware")
            self.assertNotIn("example-chat", m.STATE_FILE.read_text(encoding="utf8"))
            self.assertEqual([c.args[0].full_url.split("/")[-1] for c in self.http.call_args_list],
                             ["sendMessage", "editMessageText", "editMessageText"])


if __name__ == "__main__":
    unittest.main()
