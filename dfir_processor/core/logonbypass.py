"""Offline Windows logon bypass for a mounted evidence volume.

Edits the SAM registry hive *in place* so a local account on the imaged
system can be signed into at the virtual-machine console with a blank
password. This is only ever run against the Arsenal Image Mounter
write-overlay copy of the disk (see :mod:`dfir_processor.core.vm`): the
evidence image itself is opened read-only and is never modified, so every
change lands in the differencing file in the case folder.

Technique - the same one the Offline NT Password & Registry Editor (chntpw)
uses:

  * **Clear the password.** The LM and NT hash *length* fields in the
    account's ``V`` value are set to zero, so Windows finds no stored hash
    and accepts an empty password at an interactive (console) logon. The
    hash bytes are never decrypted, so the SYSKEY and the SYSTEM hive are
    not needed.
  * **Enable the account.** The ``ACB_DISABLED`` bit in the account's ``F``
    value is cleared, so a disabled account - such as the built-in
    Administrator - can sign in.

Both are edits *inside* the existing binary values: the values keep their
length, so the hive's cell structure is untouched and nothing is
reallocated. Only the first 0x200 bytes of the hive carry a checksum and
they are not changed, so the edit needs no checksum fix-up.

Limitations: only local accounts stored in the SAM can be bypassed.
Microsoft-account- and Azure-AD-linked accounts authenticate online and
cannot be signed into offline. A hive from a system that was not shut down
cleanly may still have pending transaction logs; such a hive is reported as
"not clean" so the caller can warn.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

# -- regf / hive on-disk layout ------------------------------------------------
HBIN_BASE = 0x1000             # first hive bin; cell offsets are relative to here
REGF_ROOT_OFS = 0x24           # u32: offset of the root key cell
REGF_SEQ1, REGF_SEQ2 = 0x04, 0x08   # primary / secondary sequence numbers

NK_SIG = b"nk"
VK_SIG = b"vk"
NK_FLAG_ASCII_NAME = 0x0020
VK_FLAG_ASCII_NAME = 0x0001

# nk fields, relative to the record start (just past the 4-byte cell size)
NK_FLAGS = 0x02
NK_SUBKEYS = 0x14
NK_SUBKEY_LIST = 0x1C
NK_VALUES = 0x24
NK_VALUE_LIST = 0x28
NK_NAME_LEN = 0x48
NK_NAME = 0x4C

# vk fields, relative to the record start
VK_NAME_LEN = 0x02
VK_DATA_LEN = 0x04
VK_DATA_OFS = 0x08
VK_FLAGS = 0x10
VK_NAME = 0x14
VK_INLINE = 0x80000000         # top bit of data length: data held in the offset field

# -- SAM account value layout --------------------------------------------------
# The account's "V" value starts with a 0xCC-byte header of 17 entries, each
# (offset, length, flag) as three little-endian u32. Offsets are relative to
# the end of the header (0xCC). The entries we use:
V_HEADER = 0xCC
V_NAME_OFS, V_NAME_LEN = 0x0C, 0x10        # account name (UTF-16LE)
V_LM_LEN = 0xA0                            # length of the LM hash entry
V_NT_LEN = 0xAC                            # length of the NT hash entry

# The account's "F" value holds the account-control bits as a u16.
F_ACB = 0x38
ACB_DISABLED = 0x0001

USERS_PATH = ("SAM", "Domains", "Account", "Users")


def _u16(buf, off: int) -> int:
    return struct.unpack_from("<H", buf, off)[0]


def _u32(buf, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


# -- pure value edits (unit-tested without a hive) -----------------------------
def blank_password(v: bytes) -> tuple[bytes, bool]:
    """Return (new V value, changed?) with the LM and NT hash lengths zeroed."""
    if len(v) < V_NT_LEN + 4:
        return bytes(v), False
    b = bytearray(v)
    changed = False
    for off in (V_LM_LEN, V_NT_LEN):
        if _u32(b, off) != 0:
            struct.pack_into("<I", b, off, 0)
            changed = True
    return bytes(b), changed


def has_nt_hash(v: bytes) -> bool:
    return len(v) >= V_NT_LEN + 4 and _u32(v, V_NT_LEN) != 0


def enable_account(f: bytes) -> tuple[bytes, bool]:
    """Return (new F value, changed?) with the ACB_DISABLED bit cleared."""
    if len(f) < F_ACB + 2:
        return bytes(f), False
    b = bytearray(f)
    acb = _u16(b, F_ACB)
    if acb & ACB_DISABLED:
        struct.pack_into("<H", b, F_ACB, acb & ~ACB_DISABLED)
        return bytes(b), True
    return bytes(f), False


def is_disabled(f: bytes) -> bool:
    return len(f) >= F_ACB + 2 and bool(_u16(f, F_ACB) & ACB_DISABLED)


def account_name(v: bytes) -> str:
    """Account name read from the header of a "V" value."""
    if len(v) < V_HEADER:
        return ""
    ofs, length = _u32(v, V_NAME_OFS), _u32(v, V_NAME_LEN)
    start = V_HEADER + ofs
    if length <= 0 or start + length > len(v):
        return ""
    return v[start:start + length].decode("utf-16-le", "replace")


# -- minimal hive reader (locates the account values in the file) --------------
class HiveError(Exception):
    pass


class Hive:
    """Just enough of a regf reader to find the SAM account keys and the file
    offsets of their ``V`` and ``F`` values, so the values can be edited in
    place. Not a general registry library."""

    def __init__(self, data: bytearray):
        if data[:4] != b"regf":
            raise HiveError("not a registry hive (no 'regf' signature)")
        self.data = data
        self.root = HBIN_BASE + _u32(data, REGF_ROOT_OFS)

    @classmethod
    def load(cls, path: str | Path) -> "Hive":
        return cls(bytearray(Path(path).read_bytes()))

    @property
    def clean(self) -> bool:
        """A cleanly closed hive has matching sequence numbers (no pending log)."""
        return _u32(self.data, REGF_SEQ1) == _u32(self.data, REGF_SEQ2)

    def _record(self, cell_ofs: int) -> int:
        """File offset of a cell's record (just past its 4-byte size field)."""
        return cell_ofs + 4

    def _nk_name(self, rec: int) -> str:
        n = _u16(self.data, rec + NK_NAME_LEN)
        raw = bytes(self.data[rec + NK_NAME:rec + NK_NAME + n])
        if _u16(self.data, rec + NK_FLAGS) & NK_FLAG_ASCII_NAME:
            return raw.decode("latin-1", "replace")
        return raw.decode("utf-16-le", "replace")

    def _subkeys(self, nk_rec: int) -> dict[str, int]:
        """Map of child key name -> child nk record offset."""
        count = _u32(self.data, nk_rec + NK_SUBKEYS)
        lst = _u32(self.data, nk_rec + NK_SUBKEY_LIST)
        if count == 0 or lst == 0xFFFFFFFF:
            return {}
        out: dict[str, int] = {}
        self._collect_subkeys(HBIN_BASE + lst, out)
        return out

    def _collect_subkeys(self, list_cell: int, out: dict[str, int]) -> None:
        rec = self._record(list_cell)
        sig = bytes(self.data[rec:rec + 2])
        count = _u16(self.data, rec + 2)
        if sig in (b"lf", b"lh"):            # name-hash lists: 8 bytes/entry
            for i in range(count):
                nk_ofs = _u32(self.data, rec + 4 + i * 8)
                child = self._record(HBIN_BASE + nk_ofs)
                if bytes(self.data[child:child + 2]) == NK_SIG:
                    out[self._nk_name(child)] = child
        elif sig == b"li":                   # plain index list: 4 bytes/entry
            for i in range(count):
                nk_ofs = _u32(self.data, rec + 4 + i * 4)
                child = self._record(HBIN_BASE + nk_ofs)
                if bytes(self.data[child:child + 2]) == NK_SIG:
                    out[self._nk_name(child)] = child
        elif sig == b"ri":                   # list of sub-lists
            for i in range(count):
                sub = _u32(self.data, rec + 4 + i * 4)
                self._collect_subkeys(HBIN_BASE + sub, out)
        else:
            raise HiveError(f"unknown subkey list type {sig!r}")

    def _values(self, nk_rec: int) -> dict[str, tuple[int, int]]:
        """Map of value name -> (file offset of its data, length).

        Only non-inline values (as the SAM ``V`` and ``F`` always are) report a
        usable file offset; anything stored inline is skipped.
        """
        count = _u32(self.data, nk_rec + NK_VALUES)
        lst = _u32(self.data, nk_rec + NK_VALUE_LIST)
        if count == 0 or lst == 0xFFFFFFFF:
            return {}
        base = self._record(HBIN_BASE + lst)
        out: dict[str, tuple[int, int]] = {}
        for i in range(count):
            vk = self._record(HBIN_BASE + _u32(self.data, base + i * 4))
            if bytes(self.data[vk:vk + 2]) != VK_SIG:
                continue
            nlen = _u16(self.data, vk + VK_NAME_LEN)
            raw = bytes(self.data[vk + VK_NAME:vk + VK_NAME + nlen])
            name = (raw.decode("latin-1", "replace") if _u16(self.data, vk + VK_FLAGS) & VK_FLAG_ASCII_NAME
                    else raw.decode("utf-16-le", "replace")) if nlen else ""
            dlen = _u32(self.data, vk + VK_DATA_LEN)
            if dlen & VK_INLINE:             # tiny values held in the offset field
                continue
            dofs = _u32(self.data, vk + VK_DATA_OFS)
            out[name] = (HBIN_BASE + dofs + 4, dlen & 0x7FFFFFFF)   # +4: past the cell size
        return out

    def walk(self, path: tuple[str, ...]) -> int:
        """Return the nk record offset for a key path, case-insensitively."""
        rec = self._record(self.root)
        if bytes(self.data[rec:rec + 2]) != NK_SIG:
            raise HiveError("hive root is not a key")
        for part in path:
            keys = self._subkeys(rec)
            match = next((v for k, v in keys.items() if k.lower() == part.lower()), None)
            if match is None:
                raise HiveError(f"key not found: {'/'.join(path)} (missing '{part}')")
            rec = match
        return rec

    def value_bytes(self, off_len: tuple[int, int]) -> bytes:
        off, length = off_len
        return bytes(self.data[off:off + length])

    def users(self) -> dict[str, int]:
        """Map of RID-named subkey -> nk record for every account under Users."""
        return {k: v for k, v in self._subkeys(self.walk(USERS_PATH)).items()
                if len(k) == 8 and all(c in "0123456789abcdefABCDEF" for c in k)}


# -- high-level operations -----------------------------------------------------
@dataclass
class Account:
    rid: int
    name: str
    disabled: bool
    has_password: bool


@dataclass
class BypassResult:
    cleared: list[str] = field(default_factory=list)      # password blanked
    enabled: list[str] = field(default_factory=list)      # account re-enabled
    unchanged: list[str] = field(default_factory=list)    # already open
    accounts: list[Account] = field(default_factory=list)  # every local account seen
    clean: bool = True
    warnings: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(self.cleared or self.enabled)


def _read_accounts(hive: Hive) -> list[tuple[int, int, Account, tuple[int, int], tuple[int, int] | None]]:
    """Internal: (rid, nk_rec, Account, V off/len, F off/len) for each account."""
    rows = []
    for name, nk in sorted(hive.users().items(), key=lambda kv: int(kv[0], 16)):
        vals = hive._values(nk)
        if "V" not in vals:
            continue
        v = hive.value_bytes(vals["V"])
        f = hive.value_bytes(vals["F"]) if "F" in vals else b""
        acct = Account(rid=int(name, 16), name=account_name(v) or f"RID {int(name, 16)}",
                       disabled=is_disabled(f) if f else False, has_password=has_nt_hash(v))
        rows.append((int(name, 16), nk, acct, vals["V"], vals.get("F")))
    return rows


def list_accounts(sam_path: str | Path) -> list[Account]:
    """Every local account in the SAM hive (no changes are made)."""
    hive = Hive.load(sam_path)
    return [row[2] for row in _read_accounts(hive)]


def _match(acct: Account, wanted: list[str] | None) -> bool:
    if not wanted:                     # no filter -> every local account
        return True
    low = [w.strip().lower() for w in wanted if w.strip()]
    return not low or acct.name.lower() in low or str(acct.rid) in low


def bypass_logon(sam_path: str | Path, accounts: list[str] | None = None, enable: bool = True) -> BypassResult:
    """Clear the password (and optionally enable) the chosen local accounts in
    the SAM hive, writing the hive back in place. Pass ``accounts=None`` (or an
    empty list) to apply to every local account."""
    path = Path(sam_path)
    hive = Hive.load(path)
    res = BypassResult(clean=hive.clean)
    if not hive.clean:
        res.warnings.append("The SAM hive was not closed cleanly (pending transaction log); "
                            "the system may not have been shut down before imaging.")
    rows = _read_accounts(hive)
    res.accounts = [r[2] for r in rows]
    targeted = [r for r in rows if _match(r[2], accounts)]
    if accounts:
        missing = [w for w in accounts if w.strip()
                   and not any(_match(a, [w]) for a in res.accounts)]
        for w in missing:
            res.warnings.append(f"No local account named '{w}' was found.")
    if not targeted:
        res.warnings.append("No matching local accounts to change.")
        return res

    edits: list[tuple[int, bytes]] = []        # (file offset, replacement bytes), all same-length
    for _rid, _nk, acct, v_ol, f_ol in targeted:
        new_v, v_changed = blank_password(hive.value_bytes(v_ol))
        if v_changed:
            edits.append((v_ol[0], new_v))
        f_changed = False
        if enable and f_ol is not None:
            new_f, f_changed = enable_account(hive.value_bytes(f_ol))
            if f_changed:
                edits.append((f_ol[0], new_f))
        if v_changed:
            res.cleared.append(acct.name)
        if f_changed:
            res.enabled.append(acct.name)
        if not v_changed and not f_changed:
            res.unchanged.append(acct.name)

    if edits:
        # Edit in place: every change is inside an existing value and keeps its
        # length, so the hive structure, the file's ACLs and its attributes are
        # all preserved - only the password/enabled bytes change.
        with open(path, "r+b") as fh:
            for off, data in edits:
                fh.seek(off)
                fh.write(data)
    return res
