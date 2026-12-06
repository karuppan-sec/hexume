"""Offline SAM logon-bypass edits.

Two layers are covered:
  * the value-level edits (clear password, enable account, read the account
    name) on synthetic SAM ``V`` / ``F`` structures - run everywhere;
  * the minimal registry-hive reader, against the Windows default-profile
    template ``C:\\Users\\Default\\NTUSER.DAT`` (a non-personal system file,
    present on any Windows install; skipped if it is not there). A full SAM is
    not available to the test, so the reader is exercised on a real hive while
    the account edits are exercised on crafted values.
"""

import os
import struct
import unittest
from pathlib import Path

from dfir_processor.core import logonbypass as lb

HIVE_CANDIDATES = [Path(r"C:\Users\Default\NTUSER.DAT"), Path(r"C:\Windows\System32\config\DEFAULT")]


def make_v(name: str, lm_len: int = 0x14, nt_len: int = 0x14) -> bytes:
    """A SAM 'V' value: 0xCC-byte header + the account name, with the LM/NT
    hash length fields set as asked."""
    name_utf16 = name.encode("utf-16-le")
    header = bytearray(lb.V_HEADER)
    struct.pack_into("<I", header, lb.V_NAME_OFS, 0)              # name right after the header
    struct.pack_into("<I", header, lb.V_NAME_LEN, len(name_utf16))
    struct.pack_into("<I", header, lb.V_LM_LEN, lm_len)
    struct.pack_into("<I", header, lb.V_NT_LEN, nt_len)
    return bytes(header) + name_utf16


def make_f(acb: int) -> bytes:
    f = bytearray(0x50)
    struct.pack_into("<H", f, lb.F_ACB, acb)
    return bytes(f)


class ValueEdits(unittest.TestCase):
    def test_blank_password_zeroes_both_hash_lengths(self):
        v = make_v("Alice", lm_len=0x14, nt_len=0x38)
        self.assertTrue(lb.has_nt_hash(v))
        new, changed = lb.blank_password(v)
        self.assertTrue(changed)
        self.assertFalse(lb.has_nt_hash(new))
        self.assertEqual(lb._u32(new, lb.V_LM_LEN), 0)
        self.assertEqual(lb._u32(new, lb.V_NT_LEN), 0)
        self.assertEqual(len(new), len(v))                       # same length: structure untouched
        self.assertEqual(lb.account_name(new), "Alice")          # name survives

    def test_blank_password_noop_when_already_blank(self):
        v = make_v("Bob", lm_len=0, nt_len=0)
        new, changed = lb.blank_password(v)
        self.assertFalse(changed)
        self.assertEqual(new, v)

    def test_blank_password_tolerates_short_value(self):
        new, changed = lb.blank_password(b"\x00" * 8)
        self.assertFalse(changed)

    def test_enable_account_clears_only_the_disabled_bit(self):
        f = make_f(lb.ACB_DISABLED | 0x0010)                     # disabled + normal account
        self.assertTrue(lb.is_disabled(f))
        new, changed = lb.enable_account(f)
        self.assertTrue(changed)
        self.assertFalse(lb.is_disabled(new))
        self.assertEqual(lb._u16(new, lb.F_ACB), 0x0010)         # the other bits are kept
        self.assertEqual(len(new), len(f))

    def test_enable_account_noop_when_already_enabled(self):
        f = make_f(0x0010)
        new, changed = lb.enable_account(f)
        self.assertFalse(changed)
        self.assertEqual(new, f)

    def test_account_name_decodes_utf16(self):
        self.assertEqual(lb.account_name(make_v("Administrator")), "Administrator")
        self.assertEqual(lb.account_name(b"\x00" * 4), "")       # too short to hold a header


class AccountSelection(unittest.TestCase):
    def acct(self, rid, name):
        return lb.Account(rid=rid, name=name, disabled=False, has_password=True)

    def test_no_filter_matches_everything(self):
        a = self.acct(1001, "Alice")
        self.assertTrue(lb._match(a, None))
        self.assertTrue(lb._match(a, []))
        self.assertTrue(lb._match(a, ["   "]))                   # blank entries = no filter

    def test_filter_by_name_case_insensitive(self):
        a = self.acct(1001, "Alice")
        self.assertTrue(lb._match(a, ["alice"]))
        self.assertTrue(lb._match(a, ["Bob", "ALICE"]))
        self.assertFalse(lb._match(a, ["Bob"]))

    def test_filter_by_rid(self):
        self.assertTrue(lb._match(self.acct(500, "Administrator"), ["500"]))
        self.assertFalse(lb._match(self.acct(501, "Guest"), ["500"]))

    def test_result_changed_flag(self):
        r = lb.BypassResult()
        self.assertFalse(r.changed)
        r.cleared.append("Alice")
        self.assertTrue(r.changed)


@unittest.skipUnless(os.name == "nt" and any(p.exists() for p in HIVE_CANDIDATES),
                     "no Windows registry hive available to read")
class HiveReader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = next(p for p in HIVE_CANDIDATES if p.exists())

    def test_walks_root_and_subkeys(self):
        hive = lb.Hive.load(self.path)
        self.assertTrue(hive.clean)
        root = hive._record(hive.root)
        self.assertEqual(bytes(hive.data[root:root + 2]), lb.NK_SIG)
        subkeys = hive._subkeys(root)
        self.assertTrue(subkeys)                                 # a profile hive has subkeys
        # every reported child really is a key node
        for nk in subkeys.values():
            self.assertEqual(bytes(hive.data[nk:nk + 2]), lb.NK_SIG)

    def test_value_offset_matches_windows_and_edits_in_place(self):
        hive = lb.Hive.load(self.path)

        def find_value(rec, depth=0):
            vals = hive._values(rec)
            if vals:
                return vals
            if depth > 4:
                return None
            for nk in hive._subkeys(rec).values():
                got = find_value(nk, depth + 1)
                if got:
                    return got
            return None

        vals = find_value(hive._record(hive.root))
        self.assertTrue(vals, "expected at least one value in the hive")
        name = next(iter(vals))
        off, length = vals[name]
        original = hive.value_bytes(vals[name])
        self.assertEqual(len(original), length)
        # flip a byte in place; a fresh parse must see the change at the same value
        hive.data[off] ^= 0xFF
        reparsed = lb.Hive(bytearray(hive.data))
        self.assertEqual(reparsed.value_bytes(vals[name])[0], original[0] ^ 0xFF)
        self.assertEqual(len(reparsed.value_bytes(vals[name])), length)

    def test_bypass_writes_only_the_target_value_in_place(self):
        import shutil
        import tempfile
        from unittest import mock

        with tempfile.TemporaryDirectory() as d:
            copy = Path(d) / "hive.bin"
            shutil.copy(self.path, copy)
            before = copy.read_bytes()

            reader = lb.Hive.load(copy)

            def find(rec, depth=0):
                vals = reader._values(rec)
                if vals:
                    return vals
                if depth > 4:
                    return None
                for nk in reader._subkeys(rec).values():
                    got = find(nk, depth + 1)
                    if got:
                        return got
                return None

            off, length = next(iter(find(reader._record(reader.root)).values()))
            acct = lb.Account(rid=1001, name="Tester", disabled=False, has_password=True)
            rows = [(1001, 0, acct, (off, length), None)]
            # stand in for a real SAM: one account, whose "V" is this value; force a same-length change
            with mock.patch.object(lb, "_read_accounts", return_value=rows), \
                 mock.patch.object(lb, "blank_password", side_effect=lambda v: (b"\xAA" * len(v), True)):
                res = lb.bypass_logon(copy, accounts=None, enable=False)

            self.assertIn("Tester", res.cleared)
            after = copy.read_bytes()
            self.assertEqual(len(after), len(before))                 # file length unchanged
            self.assertEqual(after[off:off + length], b"\xAA" * length)   # replacement written in place
            self.assertEqual(after[:off], before[:off])               # nothing before the value changed
            self.assertEqual(after[off + length:], before[off + length:])  # nothing after it changed

    def test_missing_key_raises(self):
        hive = lb.Hive.load(self.path)
        with self.assertRaises(lb.HiveError):
            hive.walk(("NoSuchKey_ZZZ", "Deeper"))

    def test_not_a_hive_raises(self):
        with self.assertRaises(lb.HiveError):
            lb.Hive(bytearray(b"NOTREGF" + b"\x00" * 100))


if __name__ == "__main__":
    unittest.main()
