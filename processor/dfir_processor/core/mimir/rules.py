"""Mimir chains: explainable rules that stitch a user's events into short stories.

A chain is a list of steps; every step names the events it rests on (their
source rows) and why it is linked to the previous step - same SHA-1, same path,
same file name, named in the script, inside the same RDP session, time gap. Rules
only use the selected user's events in the selected window.
"""

from __future__ import annotations

from .util import fmt_ts, user_writable

EXEC_LIKE = {"exec", "process_start", "run_mru"}
PERSIST = {"service_install", "task_created", "run_key"}
GENERIC_NAMES = {"cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "svchost.exe", "explorer.exe", "conhost.exe",
                 "wscript.exe", "cscript.exe", "mshta.exe", "regsvr32.exe", "msiexec.exe", "dllhost.exe", ""}
DAY = 24 * 3600


def _refs(e: dict) -> set[str]:
    return set(e.get("details", {}).get("refs") or [])


def link(a: dict, b: dict) -> str | None:
    """Why event b belongs with event a (same file), strongest reason first; None if unrelated."""
    if a.get("sha1") and a["sha1"] == b.get("sha1"):
        return "same SHA-1"
    if a.get("path_key") and a["path_key"] == b.get("path_key"):
        return "same path"
    an, bn = a.get("name_key") or "", b.get("name_key") or ""
    if an and an == bn and an not in GENERIC_NAMES:
        return "same file name"
    if bn and bn not in GENERIC_NAMES and bn in _refs(a):
        return "named in the earlier step"
    if an and an not in GENERIC_NAMES and an in _refs(b):
        return "names the same file"
    return None


def _gap(a: float, b: float) -> str:
    d = abs(b - a)
    if d < 90:
        return f"{d:.0f} s later"
    if d < 5400:
        return f"{d / 60:.0f} min later"
    if d < 2 * DAY:
        return f"{d / 3600:.1f} h later"
    return f"{d / DAY:.0f} days later"


def _sources(evs: list[dict]) -> str:
    names = []
    for e in evs:
        s = e.get("details", {}).get("source") or e.get("src_title", "").split(" · ")[0]
        if s not in names:
            names.append(s)
    return ", ".join(names)


def _step(evs: list[dict], label: str, reason: str = "") -> dict:
    evs = sorted(evs, key=lambda e: e["ts"])
    first = evs[0]
    return {"ts": first["ts"], "label": label, "reason": reason, "ids": [e["id"] for e in evs], "lane": first["lane"],
            "ts_kind": first["ts_kind"], "attribution": first["attribution"], "sources": _sources(evs),
            "detail": first["summary"]}


NAMED = ("direct", "path")          # the user is named in the record / it is in the user's profile


def _confidence(steps: list[dict]) -> str:
    """How sure the stitching is: the weakest link decides.
    strong (3): same SHA-1 / same path, or both events name the same user (inside the session / time order)
    medium (2): same file name / named in a script, or a step attributed only by session time
    weak   (1): time order only, and the user is not named in both records"""
    if not steps:
        return "low"
    strengths = [3 if steps[0]["attribution"] in NAMED else 2]
    for prev, s in zip(steps, steps[1:]):
        r = s["reason"] or ""
        both_named = prev["attribution"] in NAMED and s["attribution"] in NAMED
        if r.startswith(("same SHA-1", "same path")):
            v = 3
        elif r.startswith(("same file name", "named", "names")):
            v = 2
        else:
            v = 3 if both_named else 1
        if s["attribution"] == "session":
            v = min(v, 2)
        strengths.append(v)
    return {3: "high", 2: "medium", 1: "low"}[min(strengths)]


def _chain(rule: str, title: str, severity: str, steps: list[dict], session: dict | None = None) -> dict:
    steps = [s for s in steps if s]
    return {"rule": rule, "title": title, "severity": severity, "confidence": _confidence(steps), "steps": steps,
            "start": steps[0]["ts"], "end": steps[-1]["ts"], "session": session,
            "story": " → ".join(f"{fmt_ts(s['ts'])[11:]} {s['label']}" for s in steps)}


def _file_groups(evs: list[dict]) -> list[list[dict]]:
    """Execution evidence of the same program from several artifacts (Prefetch, Amcache, BAM, ...) as one group."""
    groups: list[list[dict]] = []
    for e in sorted(evs, key=lambda e: e["ts"]):
        for g in groups:
            if any(link(x, e) in ("same SHA-1", "same path", "same file name") for x in g):
                g.append(e)
                break
        else:
            groups.append([e])
    return groups


def _exec_label(g: list[dict]) -> str:
    name = next((e["name_key"] for e in g if e["name_key"]), g[0]["summary"])
    return f"Executed {name}"


def _same_task(e: dict, events: list[dict], used: set[int]) -> list[dict]:
    """A scheduled task is logged twice (Security 4698 and Task Scheduler 106): one step, both records."""
    task = (e.get("details", {}).get("task") or "").lower()
    if e["action"] != "task_created" or not task:
        return [e]
    return [e] + [o for o in events if o is not e and o["action"] == "task_created" and o["id"] not in used
                  and (o.get("details", {}).get("task") or "").lower() == task and abs(o["ts"] - e["ts"]) <= 120]


def _after_steps(file_events: list[dict], events: list[dict], used: set[int], t0: float) -> list[dict]:
    """Persistence and detections that reference the same file within a day after t0."""
    out = []
    for kind, label in ((PERSIST, "Persistence: {}"), ({"malware", "yara"}, "Detected: {}")):
        cand = [e for e in events if e["action"] in kind and t0 <= e["ts"] <= t0 + DAY and e["id"] not in used]
        for e in cand:
            if e["id"] in used:
                continue
            reason = next((link(f, e) or link(e, f) for f in file_events if link(f, e) or link(e, f)), None)
            if reason:
                group = _same_task(e, events, used)
                used.update(x["id"] for x in group)
                out.append(_step(group, label.format(e["summary"]), f"{reason}, {_gap(t0, e['ts'])}"))
    return out


# ============================================================================= rules
def chains(events: list[dict], sessions: list[dict]) -> list[dict]:
    """All chains for one user's events (sorted by time) and sessions."""
    out: list[dict] = []
    used: set[int] = set()                     # events already told in a story
    by_id = {e["id"]: e for e in events}
    suspicious_exec = [e for e in events if e["action"] in EXEC_LIKE and (user_writable(e["path"]) or e["score"] >= 50)]

    # 1. Remote access -> (download) -> execution -> (persistence / detection)
    for s in sessions:
        if s["kind"] not in ("RDP", "Network") or not s["ip"]:
            continue
        in_session = [e for e in suspicious_exec if s["start"] <= e["ts"] <= s["end"] and e["id"] not in used]
        anchor = [by_id[i] for i in s["events"] if i in by_id][:1]
        if not in_session or not anchor:
            continue
        for g in _file_groups(in_session):
            t_exec = g[0]["ts"]
            steps = [_step(anchor, f"{s['kind']} logon from {s['ip']}")]
            arrivals = [e for e in events if e["action"] in ("download", "file_created", "file_open")
                        and t_exec - DAY <= e["ts"] <= t_exec and any(link(e, x) for x in g)]
            if arrivals:
                a = arrivals[0]
                steps.append(_step([a], a["summary"], f"{link(a, g[0])}, {_gap(steps[0]['ts'], a['ts'])}"))
                used.add(a["id"])
            steps.append(_step(g, _exec_label(g), f"inside the {s['kind']} session from {s['ip']}, "
                                                  f"{_gap(steps[-1]['ts'], t_exec)}"))
            steps += _after_steps(g, events, used, t_exec)
            used.update(e["id"] for e in g)
            used.update(e["id"] for e in anchor)
            out.append(_chain("remote_payload", f"Remote access, then {_exec_label(g).lower()}", "high", steps, s))

    # 2. Download -> execution
    for d in [e for e in events if e["action"] == "download" and e["id"] not in used]:
        g = [e for e in suspicious_exec if e["id"] not in used and d["ts"] <= e["ts"] <= d["ts"] + DAY and link(d, e)]
        if not g:
            continue
        steps = [_step([d], d["summary"]), _step(g, _exec_label(g), f"{link(d, g[0])}, {_gap(d['ts'], g[0]['ts'])}")]
        steps += _after_steps(g, events, used, g[0]["ts"])
        used.update([d["id"], *(e["id"] for e in g)])
        out.append(_chain("download_exec", f"Downloaded and executed {g[0]['name_key']}", "high", steps))

    # 3. Suspicious PowerShell -> what it touched
    for p in [e for e in events if e["action"] == "powershell" and e.get("details", {}).get("suspicious")
              and e["id"] not in used]:
        steps = [_step([p], "Suspicious PowerShell script block")]
        used.add(p["id"])
        for e in events:
            if e["id"] in used or not (p["ts"] <= e["ts"] <= p["ts"] + 1800):
                continue
            if e["action"] in EXEC_LIKE | {"download", "file_created", "malware", "yara"} | PERSIST:
                reason = link(p, e)
                if reason:
                    steps.append(_step([e], e["summary"], f"{reason}, {_gap(p['ts'], e['ts'])}"))
                    used.add(e["id"])
        out.append(_chain("powershell", "Suspicious PowerShell" + (" and what followed" if len(steps) > 1 else ""),
                          "high", steps))

    # 4. Execution -> persistence (not already told)
    for pe in [e for e in events if e["action"] in PERSIST and e["id"] not in used and e["score"] >= 60]:
        g = [e for e in suspicious_exec if e["id"] not in used and abs(e["ts"] - pe["ts"]) <= DAY and link(e, pe)]
        steps = []
        group = _same_task(pe, events, used)
        if g:
            steps.append(_step(g, _exec_label(g)))
            steps.append(_step(group, f"Persistence: {pe['summary']}", f"{link(g[0], pe)}, {_gap(g[0]['ts'], pe['ts'])}"))
            used.update(e["id"] for e in g)
        else:
            steps.append(_step(group, f"Persistence: {pe['summary']}"))
        used.update(e["id"] for e in group)
        out.append(_chain("persistence", "Persistence created" + (f" for {g[0]['name_key']}" if g else ""),
                          "high" if g else "medium", steps))

    # 5. Malware detected (with what led to it)
    for m in [e for e in events if e["action"] in ("malware", "yara") and e["id"] not in used]:
        before = [e for e in events if e["id"] not in used and m["ts"] - DAY <= e["ts"] <= m["ts"]
                  and e["action"] in EXEC_LIKE | {"download", "file_open", "file_created", "powershell"} and link(e, m)]
        steps = [_step([b], b["summary"]) for b in before[:3]]
        steps.append(_step([m], m["summary"], (f"{link(before[-1], m)}, {_gap(before[-1]['ts'], m['ts'])}"
                                               if before else "")))
        used.update([m["id"], *(b["id"] for b in before[:3])])
        out.append(_chain("malware", f"Malware detected: {m['details'].get('threat') or m['name_key']}", "high", steps))

    # 6. Anti-forensics / defence evasion
    for a in [e for e in events if e["action"] in ("log_cleared", "defender_disabled") and e["id"] not in used]:
        s = next((s for s in sessions if s["start"] <= a["ts"] <= s["end"]), None)
        steps = []
        if s and s["events"]:
            first = by_id.get(s["events"][0])
            if first:
                steps.append(_step([first], f"{s['kind']} logon" + (f" from {s['ip']}" if s["ip"] else "")))
        steps.append(_step([a], a["summary"], f"inside that session, {_gap(steps[0]['ts'], a['ts'])}" if steps else ""))
        used.add(a["id"])
        out.append(_chain("anti_forensics", "Defence evasion: " + a["summary"].lower(), "high", steps, s))

    # 7. Account manipulation (within an hour)
    acc = [e for e in events if e["action"] == "account_change" and e["id"] not in used and e["score"] >= 80]
    while acc:
        group = [e for e in acc if e["ts"] - acc[0]["ts"] <= 3600]
        acc = acc[len(group):]
        steps = [_step([e], e["summary"], _gap(group[0]["ts"], e["ts"]) if i else "") for i, e in enumerate(group)]
        used.update(e["id"] for e in group)
        out.append(_chain("accounts", "Account manipulation", "high", steps))

    # 8. Removable media: device connected -> files opened from it
    removable = [e for e in events if e["action"] == "file_open" and e.get("details", {}).get("removable")
                 and e["id"] not in used]
    for u in [e for e in events if e["action"] == "usb" and e["id"] not in used]:
        opened = [e for e in removable if u["ts"] <= e["ts"] <= u["ts"] + 4 * 3600 and e["id"] not in used]
        steps = [_step([u], u["summary"])] + [_step([e], e["summary"], f"removable drive, {_gap(u['ts'], e['ts'])}")
                                               for e in opened[:8]]
        used.update([u["id"], *(e["id"] for e in opened[:8])])
        out.append(_chain("usb", "USB storage used" if opened else "USB storage connected",
                          "medium" if opened else "low", steps))
    left = [e for e in removable if e["id"] not in used]
    if left:
        out.append(_chain("usb", "Files opened from a removable drive", "medium",
                          [_step([e], e["summary"]) for e in left[:10]]))
        used.update(e["id"] for e in left[:10])

    out.sort(key=lambda c: c["start"])
    return out
