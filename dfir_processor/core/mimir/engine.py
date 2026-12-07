"""Mimir index: facts, users and logon sessions, stored in case.db.

build(case)            read every artifact table once, write mimir_facts / mimir_users / mimir_sessions
needs_build(case)      the artifact tables changed since the last build (or the index format did)
users(case)            accounts with activity (system accounts last)
sessions(case, user)   logon sessions of one user
events(case, user, start, end)   the user's facts in a window (with 'noise' flags), repeats collapsed
coverage(case)         which questions this evidence can answer, and why not where it cannot

A fact's time is an interval (t0, t1) derived from its knowledge-base entry: exact facts have t0 == t1, "about"
facts a window around the recorded time, "at or before" facts no start (t0 NULL).
"""

from __future__ import annotations

import bisect
import json
import logging
import time
from dataclasses import dataclass, field

from ..case import Case, utc_now
from pathlib import Path

from . import kb as knowledge
from .extract import Event, extractors_for, yara_events
from .kb import ALERTS, LANES
from .util import is_system_account

log = logging.getLogger("dfir.mimir")
VERSION = "5"                  # 3: RDP only from remote addresses; 4: XP profiles, SAM last logon; 5: XP .evt logs
INFER_KINDS = {"Interactive", "RDP", "Unlock", "Cached interactive"}   # sessions used to infer who did something
MIN_SCORE = 30                                                         # default noise threshold

SCHEMA = """
DROP TABLE IF EXISTS mimir_events;
DROP TABLE IF EXISTS mimir_facts;
DROP TABLE IF EXISTS mimir_users;
DROP TABLE IF EXISTS mimir_sessions;
CREATE TABLE mimir_facts (
    id INTEGER PRIMARY KEY, ts REAL, t0 REAL, t1 REAL, kb TEXT, grp TEXT, user TEXT, sid TEXT, account TEXT,
    attribution TEXT, action TEXT, lane TEXT, score INTEGER, summary TEXT, path TEXT, path_key TEXT, name_key TEXT,
    sha1 TEXT, ip TEXT, logon_id TEXT, session_id INTEGER, src_table TEXT, src_rowid INTEGER, src_title TEXT,
    details TEXT
);
CREATE INDEX mimir_facts_user_ts ON mimir_facts(user, ts);
CREATE TABLE mimir_users (user TEXT PRIMARY KEY, name TEXT, sids TEXT, events INTEGER, sessions INTEGER,
                          first_ts REAL, last_ts REAL, is_system INTEGER);
CREATE TABLE mimir_sessions (id INTEGER PRIMARY KEY, user TEXT, kind TEXT, start REAL, end REAL, end_known INTEGER,
                             ip TEXT, logon_id TEXT, workstation TEXT, events TEXT);
"""


@dataclass
class Session:
    user: str
    kind: str
    start: float
    end: float | None = None
    ip: str = ""
    logon_id: str = ""
    workstation: str = ""
    events: list = field(default_factory=list)     # indexes into the event list (logon, logoff, rdp ...)
    id: int = 0
    disconnect: float | None = None


def signature(case: Case) -> str:
    tables = sorted((t["table_name"], t["row_count"]) for t in case.artifact_tables())
    try:
        yara = case.execute("SELECT COUNT(*) FROM yara_hits").fetchone()[0]
    except Exception:
        yara = 0
    return json.dumps({"v": VERSION, "tables": tables, "yara": yara})


def needs_build(case: Case) -> bool:
    try:
        case.execute("SELECT 1 FROM mimir_facts LIMIT 1")
    except Exception:
        return True
    return case.get_meta("mimir_signature") != signature(case)


# =============================================================================
def build(case: Case, progress=None) -> dict:
    t0 = time.time()
    progress = progress or (lambda m, d, t: None)
    tables = [t for t in case.artifact_tables() if extractors_for(t)]
    events: list[Event] = []
    per_source: dict[str, int] = {}
    for i, t in enumerate(tables):
        progress(f"Reading {t['title']}", i, len(tables) + 2)
        n0 = len(events)
        try:
            events.extend(extractors_for(t)(case, t))
        except Exception as e:                       # one odd table must not stop the rest
            log.exception("Mimir: %s failed", t["table_name"])
            case.log(f"Mimir: could not read {t['title']}: {e}")
        per_source[t["title"]] = len(events) - n0
    n0 = len(events)
    events.extend(yara_events(case))
    if len(events) > n0:
        per_source["YARA matches"] = len(events) - n0
    events.sort(key=lambda e: e.ts)

    progress("Matching users and sessions", len(tables), len(tables) + 2)
    sid_names = _resolve_sids(events)
    sessions = _build_sessions(events)
    inferred = _infer_from_sessions(events, sessions)

    progress("Writing the Mimir index", len(tables) + 1, len(tables) + 2)
    _write(case, events, sessions, sid_names)
    stats = {"events": len(events), "sessions": len(sessions), "inferred": inferred, "sources": per_source,
             "seconds": round(time.time() - t0, 1), "built": utc_now()}
    case.set_meta("mimir_signature", signature(case))
    case.set_meta("mimir_stats", json.dumps(stats))
    case.log(f"Mimir index built: {len(events)} events, {len(sessions)} sessions, {inferred} attributed by session, "
             f"{stats['seconds']} s")
    return stats


def _resolve_sids(events: list[Event]) -> dict[str, str]:
    """SID -> account name from records that carry both (e.g. 4624 TargetUserSid + TargetUserName)."""
    seen: dict[str, list[tuple[str, str]]] = {}         # SID -> [(name, domain)] in the order seen
    for e in events:          # only where the record itself names both (not users attributed from a path)
        if e.sid and e.user and e.attribution == "direct" and e.sid.upper().startswith("S-1-5-21-"):
            dom = e.account.split("\\", 1)[0].lower() if "\\" in e.account else ""
            if e.user not in [n for n, _ in seen.setdefault(e.sid.upper(), [])]:
                seen[e.sid.upper()].append((e.user, dom))
    # One SID is one account. A Microsoft-account sign-in names the same SID by e-mail: prefer the name of the
    # profile folder, then a local / domain name.
    profiles = {e.user for e in events if e.attribution == "path"}
    names: dict[str, str] = {}
    for sid, cands in seen.items():
        names[sid] = next((n for n, _ in cands if n in profiles), None) or             next((n for n, d in cands if d != "microsoftaccount"), cands[0][0])
    for e in events:
        if e.sid and e.attribution == "direct" and e.user and names.get(e.sid.upper(), e.user) != e.user:
            e.user = names[e.sid.upper()]
    for e in events:                                   # accounts created / changed: 4720 TargetSid -> TargetUserName
        tsid, target = e.details.get("target_sid"), e.details.get("target")
        if e.action == "account_change" and tsid and target and "\\" not in target:
            names.setdefault(tsid.upper(), target.lower())
    for e in events:
        if e.sid and not e.user and e.sid.upper() in names:
            e.user = names[e.sid.upper()]
            e.attribution = e.attribution or "direct"
        msid = e.details.get("member_sid")
        if msid and e.details.get("member") == msid and msid.upper() in names:
            e.details["member"] = names[msid.upper()]
            e.summary = e.summary.replace(msid, names[msid.upper()])
    return names


CONSOLE_KINDS = ("Interactive", "Cached interactive", "Unlock")
SESSION_OPEN = {"rdp_logon": "RDP", "rdp_reconnect": "RDP", "console_logon": "Interactive"}
SESSION_CLOSE = ("rdp_logoff", "rdp_disconnect", "console_logoff", "console_disconnect", "session_logoff")


def _security_kind(e: Event) -> str:
    """Session kind of a 4624. Type 10 is RDP; type 7 (unlock) from a remote address is an RDP reconnect."""
    lt = e.details.get("logon_type", "")
    if lt == "10" or (lt == "7" and e.ip):
        return "RDP"
    return {"2": "Interactive", "3": "Network", "7": "Unlock", "11": "Cached interactive"}.get(lt, "Other")


def _name_session_logoffs(events: list[Event]) -> None:
    """Session-manager 23 (logoff) has no address: it is RDP or console as the logon of the same session ID was."""
    kind_of: dict[str, str] = {}
    for e in events:
        sess = e.details.get("session") or ""
        if e.action in ("rdp_logon", "rdp_reconnect", "console_logon", "console_reconnect") and sess:
            kind_of[sess] = e.action.split("_")[0]
        elif e.action == "session_logoff" and kind_of.get(sess):
            k = kind_of[sess]
            e.action = f"{k}_logoff"
            e.summary = ("RDP logoff" if k == "rdp" else "Console logoff") + f" (session {sess})"
            e.score = 30 if k == "rdp" else 10


def _name_outgoing_rdp(events: list[Event]) -> None:
    """RDP client 1025 / 1026 do not name the server: it is the one in the same user's 1024 just before."""
    last: dict[str, Event] = {}
    for e in events:
        who = e.sid or e.user
        if e.action == "rdp_out" and e.details.get("hyperv_vm") is not None:      # a 1024
            last[who] = e
        elif e.action in ("rdp_out_connected", "rdp_out_disconnect") and who in last:
            start = last[who]
            server, vm = start.details.get("server", ""), start.details.get("hyperv_vm")
            to = f"Hyper-V VM {server[:8]}" if vm else server
            e.details.update(server=server, hyperv_vm=vm)
            reason = e.details.get("reason")
            if e.action == "rdp_out_connected":
                e.summary = f"Connected to the console of {to}" if vm else f"Outgoing RDP connected to {to}"
            else:
                e.summary = (f"Closed the console of {to}" if vm else f"Outgoing RDP to {to} disconnected")                     + (f" ({reason})" if reason else "")
                del last[who]


def _build_sessions(events: list[Event]) -> list[Session]:
    """Logon sessions per user. A session is RDP only on remote evidence: a type 10 logon, a type 7 logon from a
    remote address, or a session-manager logon / reconnect from a remote address. Session-manager events with
    the address LOCAL are console sign-ins at the machine."""
    _name_session_logoffs(events)
    _name_outgoing_rdp(events)
    sessions: list[Session] = []
    by_logon: dict[tuple[str, str], Session] = {}
    by_lsm: dict[tuple[str, str], Session] = {}            # (user, session-manager session id) -> session

    def family(kind):
        return "rdp" if kind == "RDP" else "console" if kind in CONSOLE_KINDS else ""

    def is_open(s, ts):
        return s.start <= ts and (s.end is None or s.end > ts)

    for i, e in enumerate(events):
        if not e.user:
            continue
        sess = e.details.get("session") or ""
        if e.action == "logon":
            kind = _security_kind(e)
            if kind == "Network" and not e.ip:
                continue                                        # local network logons: noise
            s = Session(e.user, kind, e.ts, ip=e.ip, logon_id=e.logon_id,
                        workstation=e.details.get("workstation", ""), events=[i])
            sessions.append(s)
            if e.logon_id:
                by_logon[(e.user, e.logon_id.lower())] = s
        elif e.action == "logoff" and e.logon_id:
            s = by_logon.get((e.user, e.logon_id.lower()))
            if s and s.end is None and e.ts >= s.start:
                s.end = e.ts
                s.events.append(i)
        elif e.action in SESSION_OPEN or e.action == "rdp_connect":
            # attach to the Security logon of the same user and family close in time, else open a session
            fam = e.action.split("_")[0]
            near = [s for s in sessions if s.user == e.user and family(s.kind) == fam and abs(s.start - e.ts) <= 120]
            if near:
                s = near[-1]
                s.events.append(i)
                s.ip = s.ip or e.ip
            elif e.action in SESSION_OPEN:
                s = Session(e.user, SESSION_OPEN[e.action], e.ts, ip=e.ip, events=[i])
                sessions.append(s)
            else:
                continue
            if sess:
                by_lsm[(e.user, sess)] = s
        elif e.action == "console_reconnect":
            s = by_lsm.get((e.user, sess))
            if s and is_open(s, e.ts):
                s.events.append(i)
        elif e.action in SESSION_CLOSE:
            s = by_lsm.get((e.user, sess)) if sess else None
            if not (s and is_open(s, e.ts)):
                fam = e.action.split("_")[0]
                cand = [o for o in sessions if o.user == e.user and is_open(o, e.ts)
                        and (family(o.kind) == fam if fam in ("rdp", "console") else family(o.kind))]
                s = cand[-1] if cand else None
            if s:
                s.events.append(i)
                if e.action.endswith("logoff"):
                    s.end = e.ts
                else:
                    s.disconnect = e.ts                 # the logoff, if recorded, ends the session
    # sessions without a logoff end at the user's next logon of the same kind, or after 12 h
    sessions.sort(key=lambda s: s.start)
    for s in sessions:
        if s.end is None and s.disconnect:
            s.end = s.disconnect
        if s.end is None:
            nxt = [o.start for o in sessions if o.user == s.user and o.kind == s.kind and o.start > s.start]
            s.end = min([s.start + 12 * 3600] + nxt)
            s.events.append(-1)                                  # marker: end not recorded
    for n, s in enumerate(sessions, 1):
        s.id = n
    return sessions


def _infer_from_sessions(events: list[Event], sessions: list[Session]) -> int:
    """Events nobody is named in (Prefetch, ShimCache, services installed as SYSTEM, ...): attribute to a user when
    exactly one user had an interactive / RDP session at that moment. Marked as inferred ('session')."""
    spans = sorted(((s.start, s.end, s.user, s.id) for s in sessions if s.kind in INFER_KINDS), key=lambda x: x[0])
    starts = [x[0] for x in spans]
    n = 0
    for e in events:
        system = not e.user and (not e.account or is_system_account(e.account.rsplit("\\", 1)[-1], e.sid))
        hi = bisect.bisect_right(starts, e.ts)
        active = {(u, sid) for (st, en, u, sid) in spans[max(0, hi - 200):hi] if st <= e.ts <= (en or st)}
        users = {u for u, _ in active}
        if e.user:
            ids = [sid for u, sid in active if u == e.user]
            e.details["session_id"] = ids[-1] if ids else None
            continue
        if system and len(users) == 1:
            e.user = next(iter(users))
            e.attribution = "session"
            e.details["session_id"] = next(sid for u, sid in active if u == e.user)
            if e.account:
                e.details["recorded_account"] = e.account
            n += 1
    return n


def _write(case: Case, events: list[Event], sessions: list[Session], sid_names: dict[str, str]) -> None:
    with case._lock:
        db = case.db
        db.executescript(SCHEMA)
        db.execute("BEGIN")
        rows = []
        for i, e in enumerate(events):
            t0, t1 = e.interval
            rows.append((i + 1, e.ts, t0, t1, e.kb, e.group, e.user, e.sid, e.account, e.attribution, e.action,
                         e.lane, e.score, e.summary, e.path, e.path_key, e.name_key, e.sha1, e.ip, e.logon_id,
                         e.details.get("session_id"), e.src_table, e.src_rowid, e.src_title,
                         json.dumps(e.details, default=str)))
        db.executemany(f"INSERT INTO mimir_facts VALUES ({', '.join('?' * 25)})", rows)
        db.executemany("INSERT INTO mimir_sessions VALUES (?,?,?,?,?,?,?,?,?,?)",
                       [(s.id, s.user, s.kind, s.start, s.end, 0 if -1 in s.events else 1, s.ip, s.logon_id,
                         s.workstation, json.dumps([i + 1 for i in s.events if i >= 0])) for s in sessions])
        users: dict[str, dict] = {}
        for e in events:
            if not e.user:
                continue
            u = users.setdefault(e.user, {"events": 0, "first": e.ts, "last": e.ts, "sids": set()})
            u["events"] += 1
            u["first"], u["last"] = min(u["first"], e.ts), max(u["last"], e.ts)
            if e.sid and e.sid.upper().startswith("S-1-5-21-") and e.attribution != "session":
                u["sids"].add(e.sid.upper())
        for sid, name in sid_names.items():
            if name in users:
                users[name]["sids"].add(sid)
        db.executemany("INSERT INTO mimir_users VALUES (?,?,?,?,?,?,?,?)",
                       [(k, k, json.dumps(sorted(v["sids"])), v["events"],
                         sum(1 for s in sessions if s.user == k), v["first"], v["last"],
                         1 if is_system_account(k) else 0) for k, v in users.items()])
        db.execute("COMMIT")


# ============================================================================= queries
def stats(case: Case) -> dict:
    try:
        return json.loads(case.get_meta("mimir_stats") or "{}")
    except ValueError:
        return {}


def users(case: Case) -> list[dict]:
    rows = case.execute("SELECT user, sids, events, sessions, first_ts, last_ts, is_system FROM mimir_users "
                        "ORDER BY is_system, sessions DESC, events DESC").fetchall()
    return [{"user": u, "sids": json.loads(s or "[]"), "events": n, "sessions": ns, "first": f, "last": la,
             "system": bool(sy)} for u, s, n, ns, f, la, sy in rows]


def sessions(case: Case, user: str) -> list[dict]:
    rows = case.execute("SELECT id, kind, start, end, end_known, ip, logon_id, workstation, events FROM mimir_sessions "
                        "WHERE user = ? ORDER BY start", (user,)).fetchall()
    return [{"id": i, "kind": k, "start": s, "end": e, "end_known": bool(ek), "ip": ip, "logon_id": lid,
             "workstation": ws, "events": json.loads(ev or "[]")} for i, k, s, e, ek, ip, lid, ws, ev in rows]


COLS = ("id", "ts", "t0", "t1", "kb", "grp", "user", "sid", "account", "attribution", "action", "lane", "score",
        "summary", "path", "path_key", "name_key", "sha1", "ip", "logon_id", "session_id", "src_table", "src_rowid",
        "src_title", "details")


def events(case: Case, user: str, start: float | None = None, end: float | None = None,
           show_all: bool = False) -> list[dict]:
    """All of the user's facts in the window (each with 'noise': below the threshold); repeats collapsed."""
    sql = f"SELECT {', '.join(COLS)} FROM mimir_facts WHERE user = ?"
    params: list = [user]
    if start is not None:
        sql += " AND ts >= ?"
        params.append(start)
    if end is not None:
        sql += " AND ts <= ?"
        params.append(end)
    out: list[dict] = []
    last: dict[tuple, dict] = {}
    for row in case.execute(sql + " ORDER BY ts", params).fetchall():
        e = dict(zip(COLS, row))
        e["details"] = json.loads(e["details"] or "{}")
        e["group"] = e.pop("grp")
        e["noise"] = e["score"] < MIN_SCORE
        key = (e["action"], e["summary"], e["src_title"])
        prev = last.get(key)
        if prev and e["ts"] - prev["last_ts"] <= 600 and e["lane"] != ALERTS:   # same thing again within 10 min
            prev["count"] += 1
            prev["last_ts"] = e["ts"]
            prev["collapsed"].append(e["id"])
            continue
        e["count"], e["last_ts"], e["collapsed"] = 1, e["ts"], []
        last[key] = e
        out.append(e)
    return out


# ============================================================================= coverage
def _modules_with_tables(case: Case) -> set[str]:
    """Processing modules that produced artifact tables (tables live under ez_output/<module>/)."""
    out = set()
    for t in case.artifact_tables():
        parts = Path(t["source_csv"] or "").parts
        if len(parts) > 1 and (t["row_count"] or 0) > 0:
            out.add(parts[1])
    return out


def _why_missing(summary: dict, modules: tuple[str, ...], what: str) -> str:
    states = {m: summary["modules"].get(m) for m in modules}
    if any(s == "failed" for s in states.values()):
        return f"{what}: processing failed (see the log)"
    if all(s is None for s in states.values()):
        return f"{what}: not processed"
    return f"{what}: not in this evidence"


def _rdp_coverage(case: Case, have: set, summary: dict, logs: int) -> dict:
    """Incoming remote desktop: how many logons came from a remote address, and how many were console sign-ins."""
    if "evtx" not in have or not logs:
        return {"label": "Remote desktop", "ok": False,
                "detail": "no logon logs" if "evtx" in have else _why_missing(summary, ("evtx",), "Event logs")}
    rdp, ips = case.execute("SELECT COUNT(*), COUNT(DISTINCT NULLIF(ip, '')) FROM mimir_sessions "
                            "WHERE kind = 'RDP'").fetchone()
    console = case.execute("SELECT COUNT(*) FROM mimir_facts WHERE action = 'console_logon'").fetchone()[0]
    connects = case.execute("SELECT COUNT(*) FROM mimir_facts WHERE action = 'rdp_connect'").fetchone()[0]
    if rdp:
        detail = f"{rdp} RDP session{'s' if rdp != 1 else ''} from {ips} address{'es' if ips != 1 else ''}"
    elif connects:
        detail = f"no RDP logons; {connects} connection{'s' if connects != 1 else ''} reached the login screen"
    else:
        detail = "no incoming RDP logons in the logs"
    if console:
        detail += f"; {console} console sign-in{'s' if console != 1 else ''} at the machine"
    out_rows = case.execute("SELECT details FROM mimir_facts WHERE action = 'rdp_out' AND kb LIKE '%.1024'").fetchall()
    vms = sum(1 for (d,) in out_rows if json.loads(d or "{}").get("hyperv_vm"))
    if len(out_rows) - vms:
        n = len(out_rows) - vms
        detail += f"; {n} outgoing RDP connection{'s' if n != 1 else ''} to other computers"
    if vms:
        detail += f"; {vms} Hyper-V VM console{'s' if vms != 1 else ''} opened (not remote computers)"
    return {"label": "Remote desktop", "ok": True, "detail": detail,
            "short": f"{rdp} session{'s' if rdp != 1 else ''}" if rdp else "none"}


def coverage(case: Case) -> list[dict]:
    """What Mimir can answer with this evidence: [{"label", "ok", "detail"}], in display order."""
    kb_counts = dict(case.execute("SELECT kb, COUNT(*) FROM mimir_facts GROUP BY kb").fetchall())
    have = _modules_with_tables(case)
    summary = case.processing_summary()

    def any_kb(*prefixes):
        return sum(n for k, n in kb_counts.items() if k.startswith(prefixes))

    def names(*prefixes):
        found = {knowledge.artifact(k).name for k, n in kb_counts.items() if n and k.startswith(prefixes)
                 and k in knowledge.artifacts()}
        return ", ".join(sorted(found))

    out = []
    logons = any_kb("evtx.security.46", "evtx.security.528", "evtx.security.540", "evtx.lsm.")
    out.append({"label": "Logons", "ok": "evtx" in have and bool(logons),
                "detail": ("Security and session-manager logs" if logons
                           else "no logon events in the logs (logon auditing off, or the Security log is empty)")
                if "evtx" in have else _why_missing(summary, ("evtx",), "Event logs")})
    out.append(_rdp_coverage(case, have, summary, any_kb("evtx.lsm.", "evtx.rcm.", "evtx.security.46", "evtx.security.528")))
    exec_src = names("prefetch.", "amcache.", "registry.bam", "registry.userassist", "evtx.security.4688",
                     "evtx.security.592", "evtx.sysmon.1")
    out.append({"label": "Execution", "ok": bool(exec_src),
                "detail": exec_src or _why_missing(summary, ("prefetch", "amcache", "registry"), "Prefetch, Amcache, BAM")})
    proc = any_kb("evtx.security.4688", "evtx.security.592", "evtx.sysmon.1")
    out.append({"label": "Process creation", "ok": bool(proc),
                "detail": "Security 4688 (592 on XP) / Sysmon" if proc else
                ("4688 not audited and no Sysmon" if "evtx" in have else _why_missing(summary, ("evtx",), "Event logs"))})
    files = any_kb("lnk.", "jumplist.")
    out.append({"label": "Files opened", "ok": bool(files),
                "detail": names("lnk.", "jumplist.") or _why_missing(summary, ("lnk", "jumplists"), "LNK / jump lists")})
    web = any_kb("browser.")
    out.append({"label": "Browser", "ok": bool(web),
                "detail": "browser history and downloads" if web else _why_missing(summary, ("sqlite",), "Browsers")})
    usb = any_kb("evtx.partition.", "evtx.kernelpnp.")
    out.append({"label": "USB devices", "ok": bool(usb),
                "detail": "device event logs" if usb else
                ("no device events in the logs" if "evtx" in have else _why_missing(summary, ("evtx",), "Event logs"))})
    pers = "evtx" in have or "registry" in have
    out.append({"label": "Persistence", "ok": pers,
                "detail": "services, tasks, Run keys" if pers else
                _why_missing(summary, ("evtx", "registry"), "Event logs / registry")})
    return out


__all__ = ["build", "needs_build", "users", "sessions", "events", "stats", "coverage", "LANES", "MIN_SCORE"]
