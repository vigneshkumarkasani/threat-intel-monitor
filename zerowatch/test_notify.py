"""All delivery tests use synthetic records and an in-memory sender."""
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import notify


A = "CVE-2026-1000"
B = "CVE-2026-2000"
DATE = "2026-12-31"


def row(patch="", product="Example"):
    return {"vendor":"Test","product":product,"patched":patch}


class DeliveryTests(unittest.TestCase):
    def run_events(self, rows, ledger):
        sent, writes = [], []
        notify.deliver(rows, ledger, sent.append, lambda state:writes.append(state.copy()), lambda _:None)
        return sent,writes

    def test_first_run_baseline_is_silent(self):
        with TemporaryDirectory() as tmp, patch.object(notify, "get_rows", return_value={A:row(), B:row(DATE)}):
            path = Path(tmp)/"delivered.json"
            with patch("sys.argv", ["notify","--baseline",str(path)]):
                notify.main()
                with self.assertRaises(RuntimeError):
                    notify.main()
            saved = notify.load_state(path)
            self.assertEqual(saved,{A:"",B:DATE})
            self.assertEqual(self.run_events({B:row(DATE), A:row()}, saved),([],[]))

    def test_new_then_patch_then_rerun(self):
        ledger = {A:DATE}
        rows = {A:row(DATE), B:row(product="Test <tag> & Other")}
        sent,writes=self.run_events(rows,ledger)
        self.assertEqual(len(sent),1)
        self.assertIn("New zero-day listing",sent[0])
        self.assertIn("Patch date unknown",sent[0])
        self.assertIn("Test &lt;tag&gt; &amp; Other",sent[0])
        self.assertIn(notify.SITE+"#"+B,sent[0])
        self.assertEqual(writes,[{A:DATE,B:""}])
        rows[B]=row(DATE)
        sent,writes=self.run_events(rows,ledger)
        self.assertEqual(len(sent),1)
        self.assertIn("Patch now recorded",sent[0])
        self.assertIn(DATE,sent[0])
        self.assertEqual(self.run_events(rows,ledger),([],[]))

    def test_new_already_patched_and_date_correction(self):
        ledger={A:DATE}
        sent,_=self.run_events({A:row(DATE),B:row(DATE)},ledger)
        self.assertEqual(len(sent),1)
        self.assertIn("New zero-day listing",sent[0])
        self.assertIn(DATE,sent[0])
        self.assertEqual(self.run_events({A:row(),B:row("2026-12-30")},ledger),([],[]))
        self.assertEqual(self.run_events({A:row(DATE),B:row(DATE)},ledger),([],[]))

    def test_failed_delivery_retries_only_unsent_alerts(self):
        writes=[]
        def send(message):
            if B in message:
                raise RuntimeError("Simulated outage")
        rows={A:row(DATE),B:row()}
        with self.assertRaises(RuntimeError):
            notify.deliver(rows,{A:""},send,lambda state:writes.append(state.copy()),lambda _:None)
        self.assertEqual(writes,[{A:DATE}])
        messages,_=self.run_events(rows,writes[0])
        self.assertEqual(len(messages),1)
        self.assertIn(B,messages[0])

    def test_does_not_count_other_feeds_or_replay_without_state(self):
        data={"zero":{"checked":"today","rows":{A:row()}},"kev":{"rows":{B:{}}}}
        self.assertEqual(set(notify.zero_rows(data)),{A})
        data["zero"]["error"]=True
        with self.assertRaises(ValueError):
            notify.zero_rows(data)
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"delivered.json"
            path.write_text("{}")
            with self.assertRaises(ValueError):
                notify.load_state(path)

    def test_redacts_bot_endpoint_and_payload_on_failure(self):
        with patch.object(notify,"build_opener") as opener:
            opener.return_value.open.side_effect=HTTPError("https://example.org/PRIVATE",403,"SECRET",{},io.BytesIO(b"SECRET"))
            with self.assertRaises(RuntimeError) as error:
                notify.request("https://example.org/PRIVATE",{"chat_id":"PRIVATE"})
            self.assertEqual(str(error.exception),"Remote request failed with HTTP 403")

    @patch.dict("os.environ",{"TELEGRAM_BOT_TOKEN":"1234:demo","TELEGRAM_CHAT_ID":"001"})
    def test_verify_is_read_only_and_send_requires_confirmation(self):
        with patch.object(notify,"request") as req:
            req.side_effect=[dict(ok=True,result={"is_bot":True}), dict(ok=True,result={"id":1}),
                             dict(ok=False),dict(ok=True,result={"message_id":1})]
            bot=notify.Telegram()
            bot.verify()
            self.assertEqual([call.args[0].split("/")[-1] for call in req.call_args_list],["getMe","getChat"])
            with self.assertRaises(RuntimeError):
                bot.send("example")
            bot.send("example")
            self.assertEqual(req.call_args.args[1]["chat_id"],"001")


if __name__=="__main__":
    unittest.main()
