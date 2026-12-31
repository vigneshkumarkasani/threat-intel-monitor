"""Offline tests with synthetic data. No Telegram messages or remote reads."""
import json
import os
from datetime import datetime, timedelta, timezone
from unittest import TestCase
from unittest.mock import patch

import bot_commands as commands
import intelligence as intel
import monitor as m

NOW=datetime(2026,12,28,15,20,tzinfo=timezone.utc)
C="CVE-2099-1111"
KEV={C:{"dateAdded":"2026-12-28","vendorProject":"Example","product":"Widget"}}


def report(hours,src="Example",kind="exploited",host="a.test",title="Product report"):
    stamp=(NOW-timedelta(hours=hours)).isoformat()
    return dict(cve=C,kind=kind,time=stamp,run="fresh" if hours==0 else "old",source=src,
                link="https://"+host+"/report",source_type="news",title=title,direct=True,malware=[])


class Trends(TestCase):
    def test_lead_and_duplicate_accounting(self):
        rows=[report(0,"CISA KEV","kev"),report(40),report(26,host="second.test"),report(1,"Same day")]
        s={"findings":rows}
        for _ in range(2):
            intel.check_sample(s,"Example",NOW.isoformat(),True)
            cases=intel.track(s,KEV,NOW)
        intel.check_sample(s,"Example",NOW.isoformat(),False)
        a,b=intel.leaderboard(s,cases)
        self.assertEqual(len(s["signals"]),4)
        self.assertEqual((a["early"],a["hours"],a["duplicates"]),(1,40,1))
        self.assertEqual((a["passed"],a["checks"]),(2,3))
        self.assertFalse(b["early"])
        self.assertIsNone(b["hours"])
        self.assertFalse(intel.track(s,KEV,NOW+timedelta(days=31)))

    def test_corroboration_excludes_reposts_and_social(self):
        a=report(3)
        for b in (report(2,"B",host="b.test"),report(2,"B",title="new"),
                  dict(report(2,"B",host="other.test",title="Another"),source_type="social"),
                  dict(report(2,"B",host="other.test",title="Another"),direct=False)):
            self.assertFalse(intel.summary(C,[a,b],{"other":{}})["corroborated"])
        b=report(1,"B",host="b.test",title="Independent bulletin")
        result=intel.summary(C,[a,b],{"other":{}})
        self.assertEqual(result["stage"],"Corroborated")
        self.assertEqual(result["independent"],2)
        self.assertEqual(intel.summary(C,[a],{})["stage"],"KEV unavailable")

    def test_issue_current_reports_and_weekly_archive(self):
        f=report(1,title="LockBit mentioned in bulletin T1486")
        s={"findings":[f]}
        feed={"totals":dict(new_cves=1,exploited=1,malware_linked=0,kev_added=0),
              "generated":NOW.isoformat(),"weekly_items":[f],"per_day":[]}
        intel.publish(feed,s,[f],{"other":{}},NOW)
        self.assertIn("LockBit",feed["mentions"][0]["mentions"])
        self.assertEqual(feed["mentions"][0]["techniques"],["T1486"])
        self.assertEqual(feed["signals"][0]["stage"],"Early report")
        self.assertIn(C,feed["weekly"])
        self.assertEqual(len(feed["editions"]),1)
        for d in feed["campaigns"]:
            self.assertTrue(d["url"].startswith("https://"))
            self.assertTrue(set(d["techniques"])<=set(feed["techniques"]))

    def test_packages_and_review_sample(self):
        rows=intel.package_info({"vulnerabilities":[{"package":{"name":"lib","ecosystem":"pip"},
                          "vulnerable_version_range":"< 2.1","first_patched_version":"2.1"}]})
        self.assertEqual(rows[0]["fixed"],"2.1")
        self.assertEqual(intel.reviewed()["The Hacker News"],[54,55])

    def plan(self,state,kev):
        with patch.object(m,"nvd_lookup",return_value={"cvss":9.1}),patch.object(m,"epss_lookup",return_value={C:.43}):
            return m.instant_alerts(state,kev,"fresh",policy=m.AlertPolicy({}))

    def test_card_strengthens_once_and_keeps_scope(self):
        state={"findings":[report(2),report(0,"B",host="b.test",title="Other <tag> & text")],
               "alerted":{C+"|exploited":NOW.isoformat()},
               "cards":{C:{"kind":"exploited","level":"Moderate","multi":False}}}
        card,=self.plan(state,{"unrelated":{}})
        self.assertIn("Evidence update",card["text"])
        self.assertIn("Other &lt;tag&gt; &amp; text",card["text"])
        self.assertIn("Recommended action",card["text"])
        self.assertIn("43.0%",card["text"])
        self.assertTrue(card["multi"])
        self.assertTrue(any(url.endswith(C) and name=="Dashboard" for name,url in card["buttons"]))
        state["outbox"]=[card]
        self.assertEqual(self.plan(state,{"unrelated":{}}),[])
        state["outbox"]=[]
        state["cards"][C]["multi"]=True
        self.assertEqual(self.plan(state,{"unrelated":{}}),[])
        state["findings"].append(report(0,"CISA KEV","kev"))
        upgraded,=self.plan(state,KEV)
        self.assertIn("Threat escalation",upgraded["text"])
        self.assertIn("Moderate → Confirmed",upgraded["text"])
        self.assertIn("Example · Widget",upgraded["text"])


class Commands(TestCase):
    def message(self,uid,text,sender=12,room=12,kind="private"):
        return {"update_id":uid,"message":{"chat":{"id":room,"type":kind},"from":{"id":sender},
                                         "date":500,"text":text}}

    def test_private_persistence_limits_and_replay(self):
        state={"findings":[]}
        sent=[]
        def send(token,chat,text):
            sent.append(text)
            return 1
        batch=[self.message(1,"/watch Secret <&>"),self.message(2,"/watch bad",13),
               self.message(3,"/watch bad",12,13)]
        with patch.object(commands,"updates",return_value=batch),patch.object(commands.time,"time",return_value=502):
            for _ in range(2):
                commands.poll(state,{},"abc","12",send,"fresh")
        self.assertEqual(len(sent),1)
        self.assertIn("&lt;&amp;&gt;",sent[0])
        self.assertNotIn("secret",json.dumps(state).lower())
        prefs=commands.read_private(state,"abc","12")
        self.assertEqual(prefs,{"watch":["secret <&>"],"offset":4})
        self.assertIn("secret",commands.answer("/list",prefs,{}))
        commands.answer("/unwatch secret <&>",prefs,{})
        self.assertEqual(prefs["watch"],[])

    def test_group_requires_named_admin(self):
        msg=self.message(1,"/weekly",12,-10,"supergroup")["message"]
        self.assertFalse(commands.allowed(msg,"-10",""))
        self.assertFalse(commands.allowed(msg,"-10","15"))
        self.assertTrue(commands.allowed(msg,"-10","12"))
        msg["from"]["is_bot"]=True
        self.assertFalse(commands.allowed(msg,"-10","12"))

    def test_unknown_cve_and_command(self):
        self.assertIsNone(commands.answer("/other",{"watch":[]},{}))
        self.assertIn("No recent",commands.answer("/cve "+C,{"watch":[]},{"signals":[],"review":[]}))
        self.assertIn("APT41",commands.answer("/actor apt41",{"watch":[]},{}))
        self.assertIn("Use /cve",commands.answer("/cve <script>",{"watch":[]},{}))
