"""Mimir on a fictional case: users, sessions, noise, inference and the stitched stories."""

import tempfile
import unittest
from pathlib import Path

from dfir_processor.core import mimir
from dfir_processor.core.mimir import kb
from dfir_processor.core.mimir.util import parse_ts, path_key, user_from_path, user_writable

from mimir_fixture import MOJO_SID, build_case


class Helpers(unittest.TestCase):
    def test_path_key_and_user(self):
        for p in ("C:\\Users\\Mojo\\Downloads\\a.exe", "\\VOLUME{01d8}\\USERS\\MOJO\\DOWNLOADS\\A.EXE",
                  "\\Device\\HarddiskVolume3\\Users\\mojo\\Downloads\\a.exe", "c:/users/mojo/downloads/a.exe",
                  "file:_C:\\Users\\mojo\\Downloads\\a.exe"):
            self.assertEqual(path_key(p), "\\users\\mojo\\downloads\\a.exe", p)
            self.assertEqual(user_from_path(p), "mojo")
            self.assertTrue(user_writable(p))
        self.assertEqual(user_from_path("C:\\Users\\Public\\x.exe"), "")
        self.assertFalse(user_writable("C:\\Windows\\System32\\svchost.exe"))

    def test_xp_profiles(self):
        p = "C:\\Documents and Settings\\Mr. Evil\\Desktop\\tool.exe"
        self.assertEqual(user_from_path(p), "mr. evil")
        self.assertTrue(user_writable(p))
        self.assertEqual(user_from_path("C:\\Documents and Settings\\Mr. Evil\\NTUSER.DAT"), "mr. evil")
        for p in ("C:\\Documents and Settings\\All Users\\x.exe", "C:\\Documents and Settings\\LocalService\\NTUSER.DAT"):
            self.assertEqual(user_from_path(p), "", p)

    def test_sam_last_logon(self):
        from dfir_processor.core.mimir.extract import registry_events

        class Fake:
            def execute(self, sql, params=()):
                rows = [(1, "User Accounts (SAM)", "C:\\WINDOWS\\system32\\config\\SAM", "SAM\\SAM\\Domains\\Account\\Users",
                         "V", "Username: Mr. Evil Id: 1003 ValidUserId: True",
                         "Created: 2004-08-19 23:03:54.66 Last login: 2004-08-27 15:08:23.4744736 Last password change: ",
                         "", "2004-08-19 23:03:54"),
                        (2, "User Accounts (SAM)", "C:\\WINDOWS\\system32\\config\\SAM", "SAM\\SAM\\Domains\\Account\\Users",
                         "V", "Username: Guest Id: 501 ValidUserId: True", "Created: 2004-08-19 Last login:  Last password",
                         "", "2004-08-19 23:03:54")]
                return type("C", (), {"fetchall": lambda self: rows})()

        cols = ["Description", "HivePath", "KeyPath", "ValueName", "ValueData", "ValueData2", "ValueData3",
                "LastWriteTimestamp"]
        out = list(registry_events(Fake(), {"columns": cols, "table_name": "t", "title": "Kroll"}))
        self.assertEqual(len(out), 1)                                  # Guest never logged on
        self.assertEqual((out[0].user, out[0].kb, out[0].ts), ("mr. evil", "registry.sam.lastlogon",
                                                                parse_ts("2004-08-27 15:08:23.4744736")))

    def test_timestamps(self):
        self.assertAlmostEqual(parse_ts("2026-11-20 10:04:02.5000000") % 60, 2.5, places=3)
        self.assertIsNone(parse_ts("1601-01-01 00:00:00"))
        self.assertIsNone(parse_ts(""))


class Scenario(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.case = build_case(Path(cls.tmp.name) / "case")
        cls.stats = mimir.build(cls.case)
        cls.mojo = mimir.events(cls.case, "mojo")
        cls.mojo_sessions = mimir.sessions(cls.case, "mojo")
        cls.chains = mimir.chains(cls.mojo, cls.mojo_sessions)

    @classmethod
    def tearDownClass(cls):
        cls.case.close()
        cls.tmp.cleanup()

    def test_users_and_sids(self):
        users = {u["user"]: u for u in mimir.users(self.case)}
        self.assertIn("mojo", users)
        self.assertIn("alice", users)
        self.assertNotIn("system", users)
        self.assertEqual(users["mojo"]["sids"], [MOJO_SID])          # SYSTEM's SID is not mojo's
        self.assertFalse(mimir.needs_build(self.case))

    def test_rdp_session(self):
        rdp = [s for s in self.mojo_sessions if s["kind"] == "RDP"]
        self.assertEqual(len(rdp), 1)
        self.assertEqual(rdp[0]["ip"], "10.20.30.44")
        self.assertTrue(rdp[0]["end_known"])
        self.assertAlmostEqual(rdp[0]["end"] - rdp[0]["start"], 41 * 60 - 5, delta=1)   # 10:00:05 -> 10:41:00

    def test_console_sign_ins_are_not_rdp(self):
        alice = mimir.events(self.case, "alice")
        self.assertFalse(any("RDP" in e["summary"] for e in alice), [e["summary"] for e in alice])
        by_action = {e["action"]: e for e in alice}
        self.assertEqual(by_action["console_logon"]["summary"], "Console logon (session 1)")
        self.assertEqual(by_action["console_logon"]["kb"], "evtx.lsm.21")
        self.assertEqual(by_action["console_logoff"]["summary"], "Console logoff (session 1)")   # 23: no address
        self.assertIn("console_reconnect", by_action)                                          # 4778 Console / LOCAL
        kinds = [s["kind"] for s in mimir.sessions(self.case, "alice")]
        self.assertNotIn("RDP", kinds)
        self.assertEqual(kinds, ["Interactive"])            # the 4624 and the session-manager logon are one session
        rdp_sessions = [s for u in mimir.users(self.case) for s in mimir.sessions(self.case, u["user"])
                        if s["kind"] == "RDP"]
        self.assertEqual(len(rdp_sessions), 1)              # mojo's; the 1149 alone does not make a session
        mojo_logoff = next(e for e in self.mojo if e["kb"] == "evtx.lsm.23")
        self.assertEqual(mojo_logoff["action"], "rdp_logoff")
        connect = [e for u in mimir.users(self.case) for e in mimir.events(self.case, u["user"])
                   if e["action"] == "rdp_connect" and e["ip"] == "185.220.101.7"]
        self.assertTrue(connect and "login screen" in connect[0]["summary"])

    def test_outgoing_rdp(self):
        out = [e for e in self.mojo if e["kb"].startswith("evtx.rdpclient.")]
        first = next(e for e in out if e["kb"] == "evtx.rdpclient.1024")
        self.assertEqual(first["summary"], "Outgoing RDP to FILESRV01")
        self.assertEqual(first["group"], "network")
        self.assertEqual(first["attribution"], "direct")                       # from the user's SID
        self.assertTrue(any(e["ip"] == "10.20.30.50" for e in out))           # 1102: the address behind the name
        self.assertIn("Outgoing RDP to FILESRV01 disconnected (User-initiated", next(e["summary"] for e in out if e["kb"] == "evtx.rdpclient.1026"))
        self.assertIn("Connected to the console of Hyper-V VM 3F6BA750", [e["summary"] for e in mimir.events(self.case, "alice")])
        alice = mimir.events(self.case, "alice")
        vm = next(e for e in alice if e["kb"] == "evtx.rdpclient.1024")
        self.assertEqual(vm["summary"], "Opened the console of Hyper-V VM 3F6BA750")
        self.assertEqual(vm["ip"], "")
        self.assertNotIn("RDP", [s["kind"] for s in mimir.sessions(self.case, "alice")])   # outgoing: no session here
        cov = {c["label"]: c for c in mimir.coverage(self.case)}["Remote desktop"]
        self.assertIn("1 outgoing RDP connection to other computers", cov["detail"])
        self.assertIn("1 Hyper-V VM console opened", cov["detail"])

    def test_one_name_per_sid(self):
        users = {u["user"] for u in mimir.users(self.case)}
        self.assertNotIn("mojo@example.com", users)            # Microsoft-account name of mojo's SID
        self.assertNotIn("localsystem", users)
        ms = next(e for e in self.mojo if e["account"].startswith("MicrosoftAccount"))
        self.assertEqual(ms["user"], "mojo")
        svc = next(e for e in self.mojo if e["kb"] == "evtx.system.7045")
        self.assertEqual(svc["attribution"], "direct")         # the installer's SID, not the run-as account
        self.assertEqual(svc["account"], "")

    def test_remote_address(self):
        from dfir_processor.core.mimir.extract import remote_address
        for local in ("LOCAL", "local", "::1", "127.0.0.1", "Unknown", "-", "", None):
            self.assertEqual(remote_address(local), "", local)
        self.assertEqual(remote_address(" 10.20.30.44 "), "10.20.30.44")

    def test_noise_filtered_and_inferred(self):
        shown = [e for e in self.mojo if not e["noise"]]
        self.assertFalse(any("svchost" in e["summary"].lower() for e in shown))
        usb = [e for e in self.mojo if e["action"] == "usb"]
        self.assertEqual(len(usb), 1)
        self.assertEqual(usb[0]["attribution"], "session")              # nobody named: inferred from the RDP session
        alice = mimir.events(self.case, "alice")
        self.assertFalse(any("updater" in e["summary"].lower() for e in alice))
        self.assertEqual(mimir.chains(alice, mimir.sessions(self.case, "alice")), [])

    def test_member_sid_resolved(self):
        added = [e for e in self.mojo if e["action"] == "account_change" and "group" in e["summary"]]
        self.assertEqual(added[0]["summary"], "Added support to group Administrators")

    def test_remote_payload_story(self):
        c = next(c for c in self.chains if c["rule"] == "remote_payload")
        labels = [s["label"] for s in c["steps"]]
        self.assertTrue(labels[0].startswith("RDP logon from 10.20.30.44"))
        self.assertTrue(labels[1].startswith("Downloaded updater.exe"))
        self.assertEqual(labels[2], "Executed updater.exe")
        for src in ("Prefetch", "Amcache", "BAM", "UserAssist"):
            self.assertIn(src, c["steps"][2]["sources"])
        self.assertTrue(any("Service installed: UpdaterSvc" in x for x in labels))
        self.assertTrue(any("Autostart entry Updater" in x for x in labels))
        tasks = [s for s in c["steps"] if "Scheduled task" in s["label"]]
        self.assertEqual(len(tasks), 1)                                   # 4698 + 106 in one step
        self.assertEqual(len(tasks[0]["ids"]), 2)
        self.assertEqual(c["steps"][1]["reason"].split(",")[0], "same path")
        self.assertEqual(c["severity"], "high")

    def test_other_stories(self):
        rules = {c["rule"]: c for c in self.chains}
        ps = rules["powershell"]
        self.assertIn("Defender detected", ps["steps"][1]["label"])
        self.assertTrue(ps["steps"][1]["reason"].startswith("named in the earlier step"))
        self.assertEqual(rules["accounts"]["confidence"], "high")
        self.assertIn("security event log cleared", rules["anti_forensics"]["title"].lower())
        self.assertIn("clients.xlsx", " ".join(s["label"] for s in rules["usb"]["steps"]))
        self.assertFalse(any(c["rule"] == "persistence" for c in self.chains))   # already told in the RDP story

    # -- facts and the knowledge base ---------------------------------------------------
    def test_every_fact_has_a_knowledge_base_entry(self):
        keys = {k for (k,) in self.case.execute("SELECT DISTINCT kb FROM mimir_facts").fetchall()}
        self.assertTrue(keys)
        self.assertEqual(keys - set(kb.artifacts()), set())
        for k in keys:                                  # group and lane follow from the entry
            a = kb.artifact(k)
            self.assertIn(a.group, kb.groups())
            self.assertIn(a.lane, mimir.LANES)

    def test_event_log_ids_are_all_described(self):
        from dfir_processor.core.mimir.extract import EVTX_KEEP, channel_key
        dropped = {("microsoft-windows-terminalservices-localsessionmanager/operational", 22),
                   ("microsoft-windows-taskscheduler/operational", 140),
                   ("microsoft-windows-taskscheduler/operational", 141)}   # read but not turned into facts
        for ch, ids in EVTX_KEEP.items():
            for eid in ids:
                if (ch, eid) not in dropped:
                    self.assertIn(f"evtx.{channel_key(ch)}.{eid}", kb.artifacts(), (ch, eid))

    def test_time_intervals_and_labels(self):
        by_kb = {}
        for e in self.mojo:
            by_kb.setdefault(e["kb"], e)
        pf, am, logon = by_kb["prefetch.run"], by_kb["amcache.entry"], by_kb["evtx.security.4624"]
        self.assertAlmostEqual(pf["t0"], pf["ts"] - 10)                     # about: a window
        self.assertAlmostEqual(pf["t1"], pf["ts"] + 10)
        self.assertIsNone(am["t0"])                                         # at or before: no start
        self.assertEqual(am["t1"], am["ts"])
        self.assertEqual(logon["t0"], logon["t1"])                          # exact
        self.assertTrue(kb.time_label("prefetch.run", pf["ts"]).endswith("(±10 s)"))
        self.assertTrue(kb.time_label("amcache.entry", am["ts"]).endswith("or earlier"))
        self.assertTrue(kb.time_label("shimcache.entry", am["ts"]).endswith("(file time)"))
        self.assertIn("Which user ran it", kb.caveat("prefetch.run"))

    def test_groups(self):
        groups = {e["group"] for e in self.mojo if not e["noise"]}
        for g in ("logons", "execution", "files", "browser", "usb", "persistence", "defences", "alerts"):
            self.assertIn(g, groups)
        usb = next(e for e in self.mojo if e["action"] == "usb")
        self.assertEqual(usb["group"], "usb")
        self.assertEqual(usb["lane"], "Devices")

    def test_coverage(self):
        cov = {c["label"]: c for c in mimir.coverage(self.case)}
        self.assertTrue(cov["Logons"]["ok"])
        self.assertTrue(cov["Execution"]["ok"])
        self.assertIn("Prefetch", cov["Execution"]["detail"])
        self.assertFalse(cov["Process creation"]["ok"])                    # no 4688 / Sysmon in the case
        self.assertIn("not audited", cov["Process creation"]["detail"])
        self.assertTrue(cov["Remote desktop"]["ok"])
        self.assertEqual(cov["Remote desktop"]["short"], "1 session")
        self.assertIn("1 console sign-in", cov["Remote desktop"]["detail"])

    def test_every_step_points_to_source_rows(self):
        known = {e["id"] for e in self.mojo}
        for c in self.chains:
            for s in c["steps"]:
                self.assertTrue(s["ids"])
                self.assertTrue(set(s["ids"]) <= known)


if __name__ == "__main__":
    unittest.main()
