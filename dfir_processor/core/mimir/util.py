"""Small helpers shared by the Mimir extractors: timestamps, paths, accounts, columns."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone

# ---------------------------------------------------------------- timestamps
_TS = re.compile(r"(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,7}))?")


def parse_ts(value) -> float | None:
    """EZ tools write UTC as 'yyyy-MM-dd HH:mm:ss.fffffff'. Returns POSIX seconds (UTC) or None."""
    if value is None:
        return None
    m = _TS.search(str(value))
    if not m:
        return None
    y, mo, d, h, mi, s, frac = m.groups()
    try:
        dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), tzinfo=timezone.utc)
    except ValueError:
        return None
    if dt.year < 1990:                        # 1601 / 1970 placeholders mean "no time"
        return None
    return dt.timestamp() + (int(frac.ljust(7, "0")) / 1e7 if frac else 0.0)


def fmt_ts(ts: float | None) -> str:
    if ts is None:
        return ""
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


# --------------------------------------------------------------------- paths
_VOLUME = re.compile(r"^\\(?:volume\{[^}]*\}|device\\harddiskvolume\d+|\?\?\\[a-z]:)", re.I)
_USER_IN_PATH = re.compile(r"\\(?:users|documents and settings)\\([^\\]+)\\", re.I)     # Vista+ / XP and 2003
NOT_USERS = {"public", "default", "default user", "all users", "administrator.default",
             "localservice", "networkservice"}                                        # XP service profiles

USER_WRITABLE = re.compile(
    r"\\users\\[^\\]+\\(downloads|desktop|documents|music|pictures|videos|appdata\\local\\temp|appdata\\roaming|"
    r"appdata\\local(?!\\microsoft\\windowsapps))\\|\\users\\public\\|\\windows\\temp\\|\\programdata\\|"
    r"\\\$recycle\.bin\\|\\perflogs\\|"
    r"\\documents and settings\\[^\\]+\\(desktop|my documents|local settings\\temp|application data|"   # XP / 2003
    r"local settings\\application data)\\|\\recycler\\", re.I)


def path_key(path: str | None) -> str:
    """Comparable form of a Windows path: lower case, backslashes, no drive / volume prefix.
    'C:/Users/Mojo/a.exe', '\\VOLUME{01d..}\\USERS\\MOJO\\A.EXE' -> '\\users\\mojo\\a.exe'."""
    if not path:
        return ""
    p = str(path).strip().strip('"').replace("/", "\\")
    p = re.sub(r"^(file:_|containerfile:_|\\\\\?\\)", "", p, flags=re.I)
    p = _VOLUME.sub("", p)
    p = re.sub(r"^[a-z]:", "", p, flags=re.I)
    p = p.lower()
    if p and not p.startswith("\\"):
        p = "\\" + p
    return p


def drive_of(path: str | None) -> str:
    m = re.match(r"^\s*\"?([a-z]):", str(path or ""), re.I)
    return m.group(1).upper() + ":" if m else ""


def name_key(path: str | None) -> str:
    k = path_key(path)
    return k.rsplit("\\", 1)[-1] if k else ""


def user_from_path(path: str | None) -> str:
    m = _USER_IN_PATH.search(path_key(path) + "\\")
    if m and m.group(1).lower() not in NOT_USERS:
        return m.group(1).lower()
    return ""


def user_writable(path: str | None) -> bool:
    return bool(USER_WRITABLE.search(path_key(path)))


EXECUTABLE = re.compile(r"\.(exe|dll|scr|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|msi|lnk|jar|py)$", re.I)


def first_path(text: str | None) -> str:
    """First Windows path in free text such as a service ImagePath or a task command line."""
    if not text:
        return ""
    m = re.search(r"\"([a-z]:\\[^\"]+)\"|([a-z]:\\[^\s\"<>|]+)|(%\w+%\\[^\s\"<>|]+)", str(text), re.I)
    return (m.group(1) or m.group(2) or m.group(3)) if m else ""


# ------------------------------------------------------------------ accounts
SYSTEM_SIDS = re.compile(r"^S-1-5-(18|19|20|90-\d+-\d+|96-\d+-\d+)$|^S-1-0-0$", re.I)
SYSTEM_NAMES = {"system", "local service", "network service", "anonymous logon", "anonymous", "-", "",
                "defaultaccount", "wdagutilityaccount", "guest", "local system", "localsystem", "localservice",
                "networkservice", "nt authority\\system"}


def split_account(value: str | None) -> tuple[str, str]:
    """'DOMAIN\\user' / 'Target: DOMAIN\\user (S-1-..)' -> ('domain', 'user')."""
    v = str(value or "").strip()
    v = re.sub(r"^(Target|Detection User|User):\s*", "", v, flags=re.I)
    v = re.sub(r"\s*\(S-1-[\d-]+\)\s*$", "", v)
    if "\\" in v:
        d, u = v.rsplit("\\", 1)
        return d.strip(), u.strip()
    if "@" in v:
        u, d = v.split("@", 1)
        return d.strip(), u.strip()
    return "", v


def is_system_account(name: str | None, sid: str | None = None) -> bool:
    n = (name or "").strip().lower()
    if sid and SYSTEM_SIDS.match(sid.strip()):
        return True
    return (n in SYSTEM_NAMES or n.endswith("$") or n.startswith("dwm-") or n.startswith("umfd-")
            or n.startswith("font driver host") or n.startswith("window manager"))


# ------------------------------------------------------------------- columns
def find_col(columns: list[str], *candidates: str) -> str | None:
    """Column by name, case-insensitive; the first candidate that exists."""
    low = {c.lower(): c for c in columns}
    for cand in candidates:
        if cand.lower() in low:
            return low[cand.lower()]
    return None


def payload_fields(payload: str | None) -> dict[str, str]:
    """EvtxECmd's Payload column holds the event's EventData / UserData as JSON; flatten it to name -> value."""
    out: dict[str, str] = {}
    if not payload or payload[:1] not in "{[":
        return out
    try:
        data = json.loads(payload)
    except ValueError:
        return out

    def walk(node, key=""):
        if isinstance(node, dict):
            if "@Name" in node:
                out.setdefault(str(node["@Name"]), str(node.get("#text", "") or ""))
                return
            for k, v in node.items():
                if isinstance(v, (str, int, float)) and not k.startswith("@xmlns"):
                    out.setdefault(k.lstrip("@#"), str(v))
                else:
                    walk(v, k)
        elif isinstance(node, list):
            for v in node:
                walk(v, key)

    walk(data)
    return out


def after(prefix: str, value: str | None) -> str:
    """'LogonType 10' with prefix 'LogonType' -> '10'; 'Name: PSEXESVC' with 'Name:' -> 'PSEXESVC'."""
    v = str(value or "")
    i = v.lower().find(prefix.lower())
    return v[i + len(prefix):].strip(" :") if i >= 0 else ""
