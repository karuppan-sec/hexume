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


def make_f(acb: int, pwd_last_set: int = 1, account_expires: int = lb.FILETIME_NEVER, failed: int = 0,
           acb_high: int = 0xBEEF, country: int = 0x0409) -> bytes:
    """A 0x50-byte SAM 'F' value with the fields the hardening touches set as asked.
    `acb_high` (bytes 0x3A-0x3B, the word just above the ACB u16) and `country` (0x3C)
    carry sentinels so tests can prove the u16 ACB write at 0x38 leaves them untouched."""
    f = bytearray(0x50)
    struct.pack_into("<H", f, lb.F_ACB, acb)
    struct.pack_into("<H", f, 0x3A, acb_high)
    struct.pack_into("<H", f, 0x3C, country)
    struct.pack_into("<Q", f, lb.F_PWD_LAST_SET, pwd_last_set)
    struct.pack_into("<Q", f, lb.F_ACCOUNT_EXPIRES, account_expires)
    struct.pack_into("<H", f, lb.F_FAILED_COUNT, failed)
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


NOW = 133_000_000_000_000_000   # a fixed Windows FILETIME (~2022) for deterministic tests


class HardenF(unittest.TestCase):
    def test_full_harden_of_disabled_locked_mustchange_account(self):
        f = make_f(lb.ACB_DISABLED | 0x0010, pwd_last_set=0, failed=5)   # disabled, normal, must-change, 5 bad logons
        new, info = lb.harden_f(f, NOW)
        self.assertEqual(len(new), len(f))                               # same length
        self.assertTrue(info["enabled"])
        self.assertTrue(info["unlocked"])
        self.assertEqual(info["failed_cleared"], 5)
        self.assertTrue(info["pwnoexp_set"])
        self.assertTrue(info["must_change_cleared"])
        self.assertFalse(info["expiry_cleared"])
        acb = lb._u16(new, lb.F_ACB)
        self.assertFalse(acb & lb.ACB_DISABLED)                          # enabled
        self.assertTrue(acb & lb.ACB_PWNOEXP)                            # never expires
        self.assertFalse(acb & lb.ACB_AUTOLOCK)
        self.assertEqual(lb._u16(new, lb.F_FAILED_COUNT), 0)            # unlocked
        self.assertEqual(lb._u64(new, lb.F_PWD_LAST_SET), NOW)          # must-change cleared
        self.assertEqual(lb._u16(new, 0x3A), 0xBEEF)                    # bytes above the ACB u16 untouched
        self.assertEqual(lb._u16(new, 0x3C), 0x0409)                    # country code untouched by the u16 write

    def test_clears_autolock_and_zeroes_failed_count(self):
        f = make_f(lb.ACB_AUTOLOCK | 0x0010, failed=9)
        new, info = lb.harden_f(f, NOW)
        self.assertTrue(info["unlocked"])
        self.assertFalse(lb._u16(new, lb.F_ACB) & lb.ACB_AUTOLOCK)
        self.assertEqual(lb._u16(new, lb.F_FAILED_COUNT), 0)

    def test_already_open_account_only_sets_pwnoexp(self):
        f = make_f(0x0010 | lb.ACB_PWNOEXP, pwd_last_set=NOW, failed=0)   # enabled, never-expire, pwd set, unlocked
        new, info = lb.harden_f(f, NOW)
        self.assertFalse(info["enabled"])
        self.assertFalse(info["unlocked"])
        self.assertFalse(info["pwnoexp_set"])                            # already set
        self.assertFalse(info["must_change_cleared"])
        self.assertFalse(info["expiry_cleared"])
        self.assertEqual(new, f)                                         # nothing to change

    def test_past_account_expiry_pushed_to_never(self):
        past = NOW - 10_000_000_000
        f = make_f(0x0010 | lb.ACB_PWNOEXP, pwd_last_set=NOW, account_expires=past)
        new, info = lb.harden_f(f, NOW)
        self.assertTrue(info["expiry_cleared"])
        self.assertEqual(lb._u64(new, lb.F_ACCOUNT_EXPIRES), lb.FILETIME_NEVER)

    def test_future_or_never_expiry_untouched(self):
        for ae in (0, lb.FILETIME_NEVER, NOW + 10_000_000_000):
            f = make_f(0x0010 | lb.ACB_PWNOEXP, pwd_last_set=NOW, account_expires=ae)
            new, info = lb.harden_f(f, NOW)
            self.assertFalse(info["expiry_cleared"], ae)
            self.assertEqual(lb._u64(new, lb.F_ACCOUNT_EXPIRES), ae)

    def test_tolerates_short_f(self):
        new, info = lb.harden_f(b"\x00" * 8, NOW)
        self.assertEqual(new, b"\x00" * 8)
        self.assertFalse(any([info["enabled"], info["unlocked"], info["must_change_cleared"]]))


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

    def test_checksum_matches_and_dirty_detection(self):
        hive = lb.Hive.load(self.path)
        self.assertEqual(lb._u32(hive.data, lb.REGF_CHECKSUM), lb.base_block_checksum(hive.data))
        self.assertTrue(hive.clean)                                  # seqs match AND checksum valid
        # corrupting a header byte without fixing the checksum makes the hive read as dirty
        hive.data[0x10] ^= 0xFF
        self.assertFalse(hive.clean)
        # mismatched sequence numbers also read as dirty
        hive2 = lb.Hive.load(self.path)
        struct.pack_into("<I", hive2.data, lb.REGF_SEQ2, lb._u32(hive2.data, lb.REGF_SEQ1) + 1)
        self.assertFalse(hive2.clean)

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

    def test_pwnoexp_only_account_is_left_untouched(self):
        """An account that needs nothing (already blank + open) must not be written
        to just to flip ACB_PWNOEXP, and must be reported as unchanged - not silently."""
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

            ol = next(iter(find(reader._record(reader.root)).values()))
            acct = lb.Account(rid=1001, name="Kiosk", disabled=False, has_password=False)
            rows = [(1001, 0, acct, ol, ol)]
            pwnoexp_only = ({"enabled": False, "unlocked": False, "must_change_cleared": False,
                             "expiry_cleared": False, "failed_cleared": 0, "pwnoexp_set": True})
            with mock.patch.object(lb, "_read_accounts", return_value=rows), \
                 mock.patch.object(lb, "blank_password", side_effect=lambda v: (v, False)), \
                 mock.patch.object(lb, "harden_f", side_effect=lambda f, now: (b"\xEE" * len(f), pwnoexp_only)):
                res = lb.bypass_logon(copy, accounts=None)

            self.assertEqual(res.unchanged, ["Kiosk"])
            self.assertFalse(res.changed)
            self.assertEqual(res.cleared, [])
            self.assertEqual(copy.read_bytes(), before)             # nothing was written

    def test_missing_key_raises(self):
        hive = lb.Hive.load(self.path)
        with self.assertRaises(lb.HiveError):
            hive.walk(("NoSuchKey_ZZZ", "Deeper"))

    def test_not_a_hive_raises(self):
        with self.assertRaises(lb.HiveError):
            lb.Hive(bytearray(b"NOTREGF" + b"\x00" * 100))


if __name__ == "__main__":
    unittest.main()
