"""Mimir knowledge base (knowledge.toml): what each kind of fact proves, what it does not, and how to read its time.

Every fact the extractors emit names one entry (`kb` key, e.g. "prefetch.run"). From the entry Mimir derives
the fact's group (the question it helps answer), its time interval, a time label that says what the time means,
and the caveat shown next to it. The entries are data, so they can be reviewed and corrected without touching code.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

KB_FILE = Path(__file__).with_name("knowledge.toml")
TIME_KINDS = ("exact", "about", "at_or_before", "file_time")
WHO = {"named": "named in the record", "profile": "from the user's profile or registry hive",
       "sid": "from the user's SID", "none": "not recorded (system-wide artifact)"}

# timeline strip lanes, by group
LOGONS, EXECUTION, FILES, PERSISTENCE, DEVICES, ALERTS = ("Logons", "Execution", "Files & web", "Persistence",
                                                         "Devices", "Alerts & accounts")
LANES = [LOGONS, EXECUTION, FILES, PERSISTENCE, DEVICES, ALERTS]
GROUP_LANE = {"logons": LOGONS, "credentials": ALERTS, "execution": EXECUTION, "files": FILES, "deleted": FILES,
              "browser": FILES, "usb": DEVICES, "network": DEVICES, "persistence": PERSISTENCE,
              "defences": ALERTS, "alerts": ALERTS}


@dataclass(frozen=True)
class Artifact:
    key: str
    name: str
    group: str
    proves: str
    not_proves: str
    time: str
    time_kind: str
    who: str
    window: tuple[float, float] = (0.0, 0.0)
    needs: str = ""

    @property
    def lane(self) -> str:
        return GROUP_LANE.get(self.group, ALERTS)


class KnowledgeError(ValueError):
    pass


@lru_cache(maxsize=1)
def _load() -> tuple[dict[str, Artifact], dict[str, str]]:
    data = tomllib.loads(KB_FILE.read_text(encoding="utf-8"))
    groups = dict(data.get("groups", {}))
    arts: dict[str, Artifact] = {}
    for key, v in data.get("artifact", {}).items():
        missing = [f for f in ("name", "group", "proves", "not_proves", "time", "time_kind", "who") if not v.get(f)]
        if missing:
            raise KnowledgeError(f"{key}: missing {', '.join(missing)}")
        if v["group"] not in groups:
            raise KnowledgeError(f"{key}: unknown group {v['group']!r}")
        if v["time_kind"] not in TIME_KINDS:
            raise KnowledgeError(f"{key}: unknown time_kind {v['time_kind']!r}")
        if v["who"] not in WHO:
            raise KnowledgeError(f"{key}: unknown who {v['who']!r}")
        window = tuple(float(x) for x in v.get("window", (0, 0)))
        if v["time_kind"] == "about" and (len(window) != 2 or window[0] > 0 or window[1] < 0 or window == (0, 0)):
            raise KnowledgeError(f"{key}: 'about' needs window = [seconds before (<= 0), seconds after (>= 0)]")
        arts[key] = Artifact(key=key, name=v["name"], group=v["group"], proves=v["proves"],
                             not_proves=v["not_proves"], time=v["time"], time_kind=v["time_kind"], who=v["who"],
                             window=window, needs=v.get("needs", ""))
    return arts, groups


def artifacts() -> dict[str, Artifact]:
    return _load()[0]


def groups() -> dict[str, str]:
    """group id -> title, in display order."""
    return _load()[1]


def artifact(key: str) -> Artifact:
    try:
        return _load()[0][key]
    except KeyError:
        raise KnowledgeError(f"no knowledge-base entry for {key!r}") from None


def interval(key: str, ts: float) -> tuple[float | None, float]:
    """(start, end) of when the activity happened. start None = unbounded (at or before `end`)."""
    a = artifact(key)
    if a.time_kind == "about":
        return ts + a.window[0], ts + a.window[1]
    if a.time_kind == "at_or_before":
        return None, ts
    return ts, ts


def _clock(ts: float, date: bool) -> str:
    d = datetime.fromtimestamp(ts, tz=timezone.utc)
    return d.strftime("%Y-%m-%d %H:%M:%S" if date else "%H:%M:%S")


def time_label(key: str, ts: float, date: bool = True) -> str:
    """The time as it should be read: '10:04:02', '10:04:02 (±10 s)', '10:05:00 or earlier', ..."""
    a = artifact(key)
    t = _clock(ts, date)
    if a.time_kind == "about":
        lo, hi = -a.window[0], a.window[1]
        span = f"±{int(hi)} s" if lo == hi else f"-{int(lo)} s / +{int(hi)} s"
        return f"{t} ({span})"
    if a.time_kind == "at_or_before":
        return f"{t} or earlier"
    if a.time_kind == "file_time":
        return f"{t} (file time)"
    return t


def caveat(key: str) -> str:
    a = artifact(key)
    return f"Shows: {a.proves} Does not show: {a.not_proves}"


__all__ = ["Artifact", "KnowledgeError", "artifacts", "artifact", "groups", "interval", "time_label", "caveat",
           "LANES", "GROUP_LANE", "WHO", "TIME_KINDS"]
