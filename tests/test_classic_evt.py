"""Classic .evt event logs (Windows XP / 2003): parsing, import, and Mimir logons from XP Security events."""

import struct
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from dfir_processor.core import mimir
from dfir_processor.core.case import Case, CaseInfo
from dfir_processor.core.classic_evt import CSV_NAME, carve, field_names, log_name, records, sid_string, write_csv
from dfir_processor.core.importer import import_module_output
from dfir_processor.core.mimir.extract import logon_id

EVIL_SID = "S-1-5-21-2000478354-688789844-1708537768-1003"


def _sid_bytes(sid: str) -> bytes:
    parts = sid.split("-")
    subs = [int(x) for x in parts[3:]]
    return bytes([int(parts[1]), len(subs)]) + int(parts[2]).to_bytes(6, "big") + struct.pack(f"<{len(subs)}I", *subs)


def _record(number: int, when: str, event_id: int, strings: list[str], sid: str = "", source="Security",
            computer="N-1A9ODN6ZXK4LQ", event_type=8) -> bytes:
    """One EVENTLOGRECORD in the layout Windows XP writes."""
    t = int(datetime.fromisoformat(when).replace(tzinfo=timezone.utc).timestamp())
    names = (source + "\0").encode("utf-16-le") + (computer + "\0").encode("utf-16-le")
    names += b"\0" * (-(56 + len(names)) % 4)
    sid_raw = _sid_bytes(sid) if sid else b""
    sid_off = 56 + len(names)
    str_off = sid_off + len(sid_raw)
    body = b"".join((s + "\0").encode("utf-16-le") for s in strings)
    data_off = str_off + len(body)
    pad = b"\0" * (-(data_off + 4) % 4)
    length = data_off + len(pad) + 4
    head = struct.pack("<IIIIIIHHHHIIIIII", length, 0x654C664C, number, t, t, event_id, event_type, len(strings),
                       0, 0, 0, str_off, len(sid_raw), sid_off, 0, data_off)
    return head + names + sid_raw + body + pad + struct.pack("<I", length)


def _evt_file(records_: list[bytes], size: int = 0x10000, dirty: bool = False) -> bytes:
    body = b"".join(records_)
    end = 48 + len(body)
    n = len(records_)
    flags = 1 if dirty else 0
    # a dirty header still says "empty": the reader must find the end-of-file record itself
    start_end = (48, 48) if dirty else (48, end)
    header = struct.pack("<I4s10I", 48, b"LfLe", 1, 1, start_end[0], start_end[1], n + 1, 1, size, flags, 0, 48)
    eof = struct.pack("<10I", 0x28, 0x11111111, 0x22222222, 0x33333333, 0x44444444, 48, end, n + 1, 1, 0x28)
    out = header + body + eof
    return out + b"\0" * (size - len(out))


def _xp_logon(n, when, user, lid, ltype="2", ip=""):
    strings = [user, "N-1A9ODN6ZXK4LQ", lid, ltype, "User32  ", "Negotiate", "N-1A9ODN6ZXK4LQ"]
    if ip:      # XP SP2 and later add caller, process, transited services, address and port
        strings += ["{00000000-0000-0000-0000-000000000000}", "N-1A9ODN6ZXK4LQ$", "WORKGROUP", "(0x0,0x3E7)",
                    "500", "-", ip, "1042"]
    return _record(n, when, 528, strings, "S-1-5-18")


def _security_log() -> bytes:
    return _evt_file([
        _record(1, "2004-08-20 15:00:00", 528, ["SYSTEM", "NT AUTHORITY", "(0x0,0x3E7)", "5", "Advapi  ", "Negotiate",
                                                 ""], "S-1-5-18"),                    # service logon: noise
        _xp_logon(2, "2004-08-27 15:08:00", "Mr. Evil", "(0x0,0x1A2B3)"),
        _record(3, "2004-08-27 15:09:00", 592, ["3420", r"C:\Program Files\Network Stumbler\NetStumbler.exe",
                                                 "1268", "Mr. Evil", "N-1A9ODN6ZXK4LQ", "(0x0,0x1A2B3)"], EVIL_SID),
        _record(4, "2004-08-27 15:10:00", 624, ["support", "N-1A9ODN6ZXK4LQ", "S-1-5-21-1-2-3-1006", "Mr. Evil",
                                                 "N-1A9ODN6ZXK4LQ", "(0x0,0x1A2B3)", "-"], EVIL_SID),
        _record(5, "2004-08-27 15:12:00", 529, ["%%2313", "Administrator", "N-1A9ODN6ZXK4LQ", "3", "NtLmSsp ", "NTLM",
                                                 "ATTACKER", "-", "-", "-", "-", "-", "192.168.1.66", "1050"],
                "S-1-5-18", event_type=16),
        _record(6, "2004-08-27 15:30:00", 551, ["Mr. Evil", "N-1A9ODN6ZXK4LQ", "(0x0,0x1A2B3)"], EVIL_SID),
        _record(7, "2004-08-27 15:30:01", 538, ["Mr. Evil", "N-1A9ODN6ZXK4LQ", "(0x0,0x1A2B3)", "2"], EVIL_SID),
        _xp_logon(8, "2004-08-27 16:00:00", "Mr. Evil", "(0x0,0x2C000)", ltype="10", ip="10.0.0.9"),
        _record(9, "2004-08-27 16:20:00", 517, ["SYSTEM", "NT AUTHORITY", "(0x0,0x3E7)", "Mr. Evil",
                                                 "N-1A9ODN6ZXK4LQ", "(0x0,0x2C000)"], "S-1-5-18"),
    ])


class Parsing(unittest.TestCase):
    def test_log_names(self):
        self.assertEqual(log_name(Path("SecEvent.Evt")), "Security")
        self.assertEqual(log_name(Path("SYSEVENT.EVT")), "System")
        self.assertEqual(log_name(Path("AppEvent.Evt")), "Application")
        self.assertEqual(log_name(Path("Internet Explorer.evt")), "Internet Explorer")

    def test_field_names(self):
        self.assertEqual(field_names("Security", 528, 7)[:4], ["TargetUserName", "TargetDomainName", "TargetLogonId",
                                                              "LogonType"])
        self.assertEqual(field_names("Security", 528, 15)[13], "IpAddress")
        self.assertEqual(field_names("System", 7036, 2), ["String1", "String2"])
        self.assertEqual(field_names("Security", 551, 4)[3], "String4")      # more strings than names

    def test_sid_and_logon_id(self):
        self.assertEqual(sid_string(_sid_bytes(EVIL_SID)), EVIL_SID)
        self.assertEqual(sid_string(_sid_bytes("S-1-5-18")), "S-1-5-18")
        self.assertEqual(sid_string(b"\x01"), "")
        self.assertEqual(logon_id("(0x0,0x1A2B3)"), "0x1a2b3")
        self.assertEqual(logon_id("(0x1,0x0)"), "0x100000000")
        self.assertEqual(logon_id("0x3e7"), "0x3e7")

    def test_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "SecEvent.Evt"
            f.write_bytes(_security_log())
            recs = list(records(f))
        self.assertEqual([r.EventCode for r in recs], [528, 528, 592, 624, 529, 551, 538, 528, 517])
        self.assertEqual(recs[2].UserSid, EVIL_SID)
        self.assertEqual(recs[1].Strings[0], "Mr. Evil")
        self.assertEqual(recs[1].TimeGenerated, datetime(2004, 8, 27, 15, 8, tzinfo=timezone.utc))

    def test_empty_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "SecEvent.Evt"
            f.write_bytes(_evt_file([]))
            self.assertEqual(list(records(f)), [])

    def test_carving(self):
        data = b"\xAA" * 100 + _record(7, "2004-08-27 15:08:00", 551, ["x", "y", "(0x0,0x1)"]) + b"\0" * 50
        self.assertEqual([r.RecordNumber for r in carve(data)], [7])

    def test_dirty_log_without_eof_record_is_carved(self):
        recs = [_xp_logon(1, "2004-08-27 15:08:00", "Mr. Evil", "(0x0,0x1)")]
        data = bytearray(_evt_file(recs, dirty=True))
        eof = bytes(data).find(struct.pack("<5I", 0x28, 0x11111111, 0x22222222, 0x33333333, 0x44444444))
        data[eof:eof + 40] = b"\0" * 40                       # no end-of-file record: header cannot be trusted
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "SecEvent.Evt"
            f.write_bytes(bytes(data))
            got = list(records(f))
        self.assertEqual([r.EventCode for r in got], [528])


class XPCase(unittest.TestCase):
    """Security .evt -> CSV in EvtxECmd's layout -> case.db -> Mimir sessions for an XP user."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        cls.case = Case.create(root / "case", CaseInfo(case_number="XP", evidence_number="CPi",
                                                       image_path=str(root / "x.E01")))
        logs = root / "extracted"
        logs.mkdir()
        (logs / "SecEvent.Evt").write_bytes(_security_log())
        (logs / "SysEvent.Evt").write_bytes(_evt_file([
            _record(1, "2004-08-27 14:59:00", 6005, [], source="EventLog", event_type=4)]))
        cls.n = write_csv(sorted(logs.glob("*.Evt")), cls.case.ez_output / "evtx" / CSV_NAME)
        cls.tables = import_module_output(cls.case, "evtx")
        mimir.build(cls.case)

    @classmethod
    def tearDownClass(cls):
        cls.case.close()
        cls.tmp.cleanup()

    def test_imported_as_an_event_log_table(self):
        self.assertEqual(self.n, 10)
        self.assertEqual(self.tables, [("evtx__classiceventlogs", 10)])
        t = next(t for t in self.case.artifact_tables() if t["table_name"] == "evtx__classiceventlogs")
        self.assertEqual(t["title"], "All classic event logs (.evt)")
        views = {v["value"]: v["row_count"] for v in self.case.artifact_groups()["evtx__classiceventlogs"]}
        self.assertEqual(views, {"Security": 9, "System": 1})
        row = self.case.execute('SELECT UserName, PayloadData2, MapDescription, UserId FROM evtx__classiceventlogs '
                                'WHERE EventId = \'528\' AND RecordNumber = \'2\'').fetchone()
        self.assertEqual(tuple(row), ("N-1A9ODN6ZXK4LQ\\Mr. Evil", "LogonType 2", "Successful logon", "S-1-5-18"))

    def test_sessions(self):
        users = {u["user"] for u in mimir.users(self.case)}
        self.assertIn("mr. evil", users)
        self.assertNotIn("system", users)
        s = mimir.sessions(self.case, "mr. evil")
        self.assertEqual([x["kind"] for x in s], ["Interactive", "RDP"])
        self.assertEqual(s[0]["logon_id"], "0x1a2b3")
        self.assertTrue(s[0]["end_known"])                   # the 551 with the same logon ID closed it
        self.assertEqual(s[0]["end"] - s[0]["start"], 22 * 60)
        self.assertEqual(s[1]["ip"], "10.0.0.9")

    def test_facts(self):
        facts = {e["kb"]: e for e in mimir.events(self.case, "mr. evil")}
        self.assertEqual(facts["evtx.security.592"]["action"], "process_start")
        self.assertIn("netstumbler.exe", facts["evtx.security.592"]["summary"].lower())
        self.assertEqual(facts["evtx.security.624"]["action"], "account_change")
        self.assertIn("support", facts["evtx.security.624"]["summary"])
        self.assertEqual(facts["evtx.security.517"]["action"], "log_cleared")     # the client, not SYSTEM
        self.assertEqual(facts["evtx.security.551"]["action"], "logoff")
        failed = self.case.execute("SELECT user, ip FROM mimir_facts WHERE kb = 'evtx.security.529'").fetchone()
        self.assertEqual(tuple(failed), ("administrator", "192.168.1.66"))

    def test_coverage(self):
        cov = {c["label"]: c for c in mimir.coverage(self.case)}
        self.assertTrue(cov["Logons"]["ok"])
        self.assertTrue(cov["Process creation"]["ok"])


class EmptySecurityLog(unittest.TestCase):
    """XP had logon auditing off by default: an empty SecEvent.Evt gives no sessions, and coverage says why."""

    def test_coverage_explains(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case = Case.create(root / "case", CaseInfo(case_number="XP", evidence_number="CPi",
                                                       image_path=str(root / "x.E01")))
            try:
                (root / "SecEvent.Evt").write_bytes(_evt_file([]))
                (root / "SysEvent.Evt").write_bytes(_evt_file([
                    _record(1, "2004-08-27 14:59:00", 6005, [], source="EventLog", event_type=4)]))
                write_csv([root / "SecEvent.Evt", root / "SysEvent.Evt"], case.ez_output / "evtx" / CSV_NAME)
                import_module_output(case, "evtx")
                mimir.build(case)
                cov = {c["label"]: c for c in mimir.coverage(case)}
                self.assertFalse(cov["Logons"]["ok"])
                self.assertIn("auditing off", cov["Logons"]["detail"])
            finally:
                case.close()


if __name__ == "__main__":
    unittest.main()
