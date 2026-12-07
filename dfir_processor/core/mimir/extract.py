"""Extractors: artifact tables in case.db -> Mimir facts (one common shape).

Every fact names its knowledge-base entry (`kb`, see knowledge.toml): that entry says
which question the fact helps answer (its group and timeline lane), how its time must
be read (exact, about, at or before, a file time) and what it does NOT prove. Every
fact also keeps its source row (table + rowid), so it can always be checked against
the evidence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterator

from .util import (EXECUTABLE, SYSTEM_SIDS, after, drive_of, find_col, first_path, is_system_account, name_key, parse_ts,
                   path_key, payload_fields, split_account, user_from_path, user_writable)

from . import kb as knowledge
from .kb import ALERTS, LANES  # noqa: F401  (timeline lanes come from the knowledge base)

EXEC_ACTIONS = {"exec", "process_start", "run_mru"}
# built-in tools attackers like to use ("living off the land"): worth showing even from C:\Windows
LOLBINS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
           "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe", "psexec.exe", "psexesvc.exe", "schtasks.exe",
           "net.exe", "net1.exe", "whoami.exe", "nltest.exe", "vssadmin.exe", "wevtutil.exe", "reg.exe", "sc.exe",
           "msbuild.exe", "installutil.exe", "curl.exe", "ftp.exe", "mstsc.exe", "7z.exe", "rar.exe", "winrar.exe"}
LOGON_TYPES = {"2": "Interactive", "3": "Network", "4": "Batch", "5": "Service", "7": "Unlock", "8": "Network cleartext",
               "9": "New credentials", "10": "RDP", "11": "Cached interactive", "0": "System"}


@dataclass
class Event:
    """One fact: something an artifact shows happened, when, to what, and (if known) by whom."""
    ts: float                  # the recorded time (see `kb` for what it means)
    kb: str                    # knowledge-base entry, e.g. "prefetch.run"
    action: str
    summary: str
    src_table: str
    src_rowid: int
    src_title: str
    user: str = ""             # account name, lower case, no domain
    sid: str = ""
    account: str = ""          # as recorded, e.g. "WORKGROUP\\mojo" or "NT AUTHORITY\\SYSTEM"
    attribution: str = ""      # direct (named in the record) / path (in the user's profile) / session (inferred)
    path: str = ""
    sha1: str = ""
    ip: str = ""
    logon_id: str = ""
    score: int = 20
    details: dict = field(default_factory=dict)

    @property
    def group(self) -> str:
        return knowledge.artifact(self.kb).group

    @property
    def lane(self) -> str:
        return knowledge.artifact(self.kb).lane

    @property
    def interval(self) -> tuple[float | None, float]:
        return knowledge.interval(self.kb, self.ts)

    @property
    def path_key(self) -> str:
        return path_key(self.path)

    @property
    def name_key(self) -> str:
        return name_key(self.path)


def _set_user(e: Event, account: str = "", sid: str = "", path_hint: str = "") -> Event:
    """Attribute an event: the account in the record, else the profile folder in a path."""
    dom, name = split_account(account)
    e.account = (f"{dom}\\{name}" if dom else name) if name else ""
    e.sid = (sid or "").strip()
    if name and not is_system_account(name, e.sid):
        e.user, e.attribution = name.lower(), "direct"
    elif e.sid and not SYSTEM_SIDS.match(e.sid) and e.sid.upper().startswith("S-1-5-21-"):
        e.attribution = "direct"                 # name resolved from the SID later
    else:
        u = user_from_path(path_hint or e.path)
        if u:
            e.user, e.attribution = u, "path"
    return e


def _rows(case, table: str, cols: list[str], where: str = "", params: tuple = ()) -> Iterator[tuple]:
    q = ", ".join('"' + c.replace('"', '""') + '"' for c in cols)
    yield from case.execute(f'SELECT rowid, {q} FROM "{table}"{where}', params).fetchall()


# ============================================================== event logs
# channel (lower case) -> event ids that matter; everything else is left out (noise)
EVTX_KEEP = {
    "security": {4624, 4625, 4634, 4647, 4648, 4688, 4697, 4698, 4720, 4722, 4724, 4728, 4732, 4756, 4740, 4778, 4779,
                 1102} | {528, 540, 538, 551, 529, 624, 592, 517},
    "system": {7045, 104},
    "microsoft-windows-powershell/operational": {4104},
    "microsoft-windows-terminalservices-localsessionmanager/operational": {21, 22, 23, 24, 25},
    "microsoft-windows-terminalservices-remoteconnectionmanager/operational": {1149},
    "microsoft-windows-terminalservices-rdpclient/operational": {1024, 1025, 1026, 1102},
    "microsoft-windows-taskscheduler/operational": {106, 140, 141},
    "microsoft-windows-windows defender/operational": {1116, 1117, 5001},
    "microsoft-windows-partition/diagnostic": {1006},
    "microsoft-windows-kernel-pnp/configuration": {400, 410},
    "microsoft-windows-sysmon/operational": {1, 11},
}
# Windows XP / 2003 Security events (classic .evt logs, see core/classic_evt.py) -> the modern event read the same
# way. classic_evt names their insertion strings like the modern fields (TargetUserName, LogonType, IpAddress ...),
# so one code path serves both; the fact keeps its own knowledge-base entry (evtx.security.528 ...).
XP_SECURITY = {528: 4624, 540: 4624, 538: 4634, 551: 4647, 529: 4625, 624: 4720, 592: 4688, 517: 1102}
XP_LOGON_ID = re.compile(r"^\(\s*(0x[0-9a-f]+)\s*,\s*(0x[0-9a-f]+)\s*\)$", re.I)


def logon_id(value: str) -> str:
    """XP writes logon IDs as "(0x0,0x3E7)" (high, low); modern logs as "0x3e7". Both -> "0x3e7"."""
    m = XP_LOGON_ID.match((value or "").strip())
    return hex((int(m[1], 16) << 32) | int(m[2], 16)) if m else value


PS_SUSPICIOUS = re.compile(
    r"iex\b|invoke-expression|downloadstring|downloadfile|net\.webclient|invoke-webrequest|\biwr\b|start-bitstransfer|"
    r"frombase64string|-enc(odedcommand)?\b|bypass|-w(indowstyle)?\s+hidden|mimikatz|add-mppreference|"
    r"set-mppreference|invoke-shellcode|reflection\.assembly|virtualalloc|new-object\s+-com", re.I)
GUID = re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?", re.I)
URL = re.compile(r"https?://[^\s'\"<>)]+", re.I)
LOCAL_IPS = {"", "-", "::1", "127.0.0.1", "0.0.0.0", "localhost"}
# Session-manager / window-station address fields that mean "this machine", not a remote client
LOCAL_ADDRESSES = LOCAL_IPS | {"local", "unknown", "n/a"}


def remote_address(addr: str) -> str:
    """The client address if it is a remote one, else "" (LOCAL, ::1, Unknown, ... are this machine)."""
    addr = (addr or "").strip()
    return "" if addr.lower() in LOCAL_ADDRESSES else addr


def _refs_from_text(text: str) -> list[str]:
    """File names / path keys mentioned in a script or command: used to link steps of a story."""
    refs = set()
    for u in URL.findall(text or ""):
        tail = u.rstrip("/").rsplit("/", 1)[-1].split("?")[0]
        if "." in tail:
            refs.add(tail.lower())
    for m in re.finditer(r"[\w\-. ]+\.(exe|ps1|dll|bat|cmd|vbs|js|hta|scr|msi|zip|7z|rar)\b", text or "", re.I):
        refs.add(m.group(0).strip().lower().rsplit("\\", 1)[-1])
    return sorted(refs)


def evtx_events(case, t: dict) -> Iterator[Event]:
    cols = t["columns"]
    c = {k: find_col(cols, k) for k in ("TimeCreated", "EventId", "Channel", "Provider", "UserId", "UserName",
                                         "RemoteHost", "PayloadData1", "PayloadData2", "PayloadData3", "PayloadData4",
                                         "PayloadData5", "PayloadData6", "ExecutableInfo", "MapDescription",
                                         "Payload")}
    if not (c["TimeCreated"] and c["EventId"] and c["Channel"]):
        return
    present = [r[0] for r in case.execute(f'SELECT DISTINCT "{c["Channel"]}" FROM "{t["table_name"]}"').fetchall()]
    channels = [ch for ch in present if (ch or "").lower() in EVTX_KEEP]
    if not channels:
        return
    want = [v for v in c.values() if v]
    where = f' WHERE "{c["Channel"]}" IN ({", ".join("?" * len(channels))})'
    for row in _rows(case, t["table_name"], want, where, tuple(channels)):
        rowid, vals = row[0], dict(zip(want, row[1:]))
        get = lambda k: str(vals.get(c[k]) or "") if c[k] else ""  # noqa: E731
        ch = get("Channel").lower()
        try:
            eid = int(float(get("EventId")))
        except ValueError:
            continue
        if eid not in EVTX_KEEP.get(ch, ()):
            continue
        ts = parse_ts(get("TimeCreated"))
        if ts is None:
            continue
        p = payload_fields(get("Payload"))
        e = _evtx_one(ch, eid, ts, p, get, t, rowid)
        if e:
            e.logon_id = logon_id(e.logon_id)
            e.details.setdefault("event_id", eid)
            e.details.setdefault("channel", get("Channel"))
            yield e


CHANNEL_KEYS = (("powershell", "powershell"), ("localsessionmanager", "lsm"), ("remoteconnectionmanager", "rcm"), ("rdpclient", "rdpclient"),
                ("taskscheduler", "task"), ("windows defender", "defender"), ("partition", "partition"),
                ("kernel-pnp", "kernelpnp"), ("sysmon", "sysmon"))


def channel_key(ch: str) -> str:
    """Knowledge-base prefix of an event-log channel: facts are keyed "evtx.<key>.<event id>"."""
    ch = ch.lower()
    if ch in ("security", "system"):
        return ch
    return next((k for frag, k in CHANNEL_KEYS if frag in ch), re.sub(r"[^a-z0-9]+", "", ch))


def _evtx_one(ch, eid, ts, p, get, t, rowid) -> Event | None:
    from ..eventlogs import channel_title
    title = f"{channel_title(get('Channel'))} · {eid}"          # e.g. "Security · 4624"
    kb = f"evtx.{channel_key(ch)}.{eid}"

    def ev(action, summary, score, **kw):
        return Event(ts=ts, kb=kb, action=action, summary=summary, src_table=t["table_name"], src_rowid=rowid,
                     src_title=title, score=score, **kw)

    def pv(name, fallback=""):
        return p.get(name) or fallback

    if ch == "security":
        eid = XP_SECURITY.get(eid, eid)                   # an XP event reads like its modern counterpart
        if eid in (4624, 4625, 4634, 4647):
            account = pv("TargetUserName") and f"{pv('TargetDomainName')}\\{pv('TargetUserName')}"
            account = account or get("PayloadData1") or (get("UserName") if eid == 4647 else "")
            ltype = pv("LogonType") or after("LogonType", get("PayloadData2"))
            lid = pv("TargetLogonId") or after("LogonId", get("PayloadData3"))
            ip = pv("IpAddress") or (re.search(r"\(([^)]*)\)\s*$", get("RemoteHost")) or [None, ""])[1]
            ws = pv("WorkstationName") or get("RemoteHost").split(" (")[0]
            kind = LOGON_TYPES.get(str(ltype), f"type {ltype}" if ltype else "")
            if eid == 4624:
                if str(ltype) in ("0", "5"):
                    return None                                   # service / system logons: noise
                ip = remote_address(ip)
                if str(ltype) == "7" and ip:
                    kind = "RDP reconnect"                    # an unlock from a remote address
                remote = str(ltype) == "10" or (str(ltype) in ("3", "7") and bool(ip))
                score = 70 if str(ltype) == "10" or kind == "RDP reconnect" else 55 if remote                     else 35 if str(ltype) in ("2", "11") else 15
                e = ev("logon", f"Logon ({kind})" + (f" from {ip}" if ip else ""), score,
                       ip=ip, logon_id=lid,
                       details={"logon_type": str(ltype), "workstation": ws})
            elif eid == 4625:
                e = ev("logon_failed", f"Failed logon ({kind})" + (f" from {ip}" if ip not in LOCAL_IPS else ""),
                       45, ip="" if ip in LOCAL_IPS else ip, details={"logon_type": str(ltype)})
            else:
                e = ev("logoff", "Logoff" + (f" ({kind})" if kind else ""), 20, logon_id=lid,
                       details={"logon_type": str(ltype)})
            return _set_user(e, account, pv("TargetUserSid"))
        if eid == 4648:
            target = pv("TargetUserName") or after("Target:", get("PayloadData1"))
            server = pv("TargetServerName") or after("TargetServerName:", get("PayloadData2"))
            e = ev("explicit_creds", f"Used explicit credentials of {target} for {server}", 50,
                   path=pv("ProcessName") or get("ExecutableInfo"), details={"target": target, "server": server})
            return _set_user(e, pv("SubjectUserName") and f"{pv('SubjectDomainName')}\\{pv('SubjectUserName')}"
                             or get("UserName"), pv("SubjectUserSid"))
        if eid == 4688:
            image = pv("NewProcessName") or get("ExecutableInfo").split(" ")[0]
            cmd = pv("CommandLine") or get("ExecutableInfo")
            parent = pv("ParentProcessName") or after("Parent process:", get("PayloadData1"))
            score = 25 + (35 if user_writable(image) else 0) + (25 if PS_SUSPICIOUS.search(cmd or "") else 0)
            e = ev("process_start", f"Started {name_key(image) or image}" + (f" ({cmd[:120]})" if cmd else ""),
                   score, path=image, details={"command_line": cmd, "parent": parent, "refs": _refs_from_text(cmd)})
            return _set_user(e, pv("SubjectUserName") and f"{pv('SubjectDomainName')}\\{pv('SubjectUserName')}"
                             or get("UserName"), pv("SubjectUserSid"))
        if eid in (4697, 4698):
            if eid == 4697:
                name, image = pv("ServiceName"), pv("ServiceFileName") or get("ExecutableInfo")
                e = ev("service_install", f"Service installed: {name}", 80, path=first_path(image) or image,
                       details={"service": name, "image": image, "refs": _refs_from_text(image)})
            else:
                name, content = pv("TaskName") or after("TaskName:", get("PayloadData1")), \
                    pv("TaskContent") or after("TaskContent:", get("PayloadData2"))
                cmd = (re.search(r"<Command>(.*?)</Command>", content or "", re.S) or [None, ""])[1]
                e = ev("task_created", f"Scheduled task created: {name}", 75, path=first_path(cmd) or cmd,
                       details={"task": name, "command": cmd, "refs": _refs_from_text(cmd)})
            return _set_user(e, pv("SubjectUserName") and f"{pv('SubjectDomainName')}\\{pv('SubjectUserName')}"
                             or get("UserName"), pv("SubjectUserSid"))
        if eid in (4720, 4722, 4724, 4728, 4732, 4756, 4740):
            target = pv("TargetUserName") or after("Target:", get("PayloadData1"))
            member = pv("MemberName") or after("MemberName:", get("PayloadData3"))
            member_sid = pv("MemberSid") or after("MemberSid:", get("PayloadData4"))
            if member in ("", "-") and member_sid:
                member = member_sid                         # resolved to a name later when the SID is known
            what = {4720: f"Created account {target}", 4722: f"Enabled account {target}",
                    4724: f"Reset password of {target}", 4740: f"Account {target} locked out"}.get(
                eid, f"Added {member or target} to group {target}")
            e = ev("account_change", what, 85 if eid in (4720, 4728, 4732, 4756) else 55,
                   details={"target": target, "member": member, "member_sid": member_sid,
                            "target_sid": pv("TargetSid")})
            return _set_user(e, pv("SubjectUserName") and f"{pv('SubjectDomainName')}\\{pv('SubjectUserName')}"
                             or get("UserName"), pv("SubjectUserSid"))
        if eid in (4778, 4779):
            # RDP only when the window station is an RDP one or the client is remote; "Console" with
            # LOCAL / ::1 / Unknown is fast user switching or a local lock / unlock
            ip = remote_address(pv("ClientAddress"))
            station = pv("SessionName")
            rdp = bool(ip) or station.lower().startswith("rdp-tcp")
            verb = "reconnected" if eid == 4778 else "disconnected"
            if rdp:
                summary = f"RDP session {verb}" + (f" ({ip})" if ip else "")
            else:
                summary = f"Console session {verb}" + (f" ({station})" if station and station.lower() != "console" else "")
            e = ev(("rdp_" if rdp else "console_") + ("reconnect" if eid == 4778 else "disconnect"), summary,
                   40 if rdp else 10, ip=ip, logon_id=pv("LogonID"),
                   details={"session_name": station, "client": pv("ClientName")})
            return _set_user(e, pv("AccountName") and f"{pv('AccountDomain')}\\{pv('AccountName')}")
        if eid == 1102:
            e = ev("log_cleared", "Security event log cleared", 95)
            return _set_user(e, pv("SubjectUserName") and f"{pv('SubjectDomainName')}\\{pv('SubjectUserName')}"
                             or get("UserName"), pv("SubjectUserSid"))
    if ch == "system":
        if eid == 7045:
            name = pv("ServiceName") or after("Name:", get("PayloadData1"))
            image = pv("ImagePath") or get("ExecutableInfo")
            score = 70 + (20 if user_writable(first_path(image)) or "psexe" in (name or "").lower() else 0)
            # AccountName is the account the service runs as (often LocalSystem), not who installed it:
            # the installer is the record's UserId
            e = ev("service_install", f"Service installed: {name}", score, path=first_path(image) or image,
                   details={"service": name, "image": image, "refs": _refs_from_text(image),
                            "service_account": pv("AccountName") or after("Account:", get("PayloadData3"))})
            return _set_user(e, "", get("UserId"))
        if eid == 104:
            e = ev("log_cleared", f"Event log cleared: {pv('Channel') or 'System'}", 95)
            return _set_user(e, pv("SubjectUserName") and f"{pv('SubjectDomainName')}\\{pv('SubjectUserName')}"
                             or get("UserName"), get("UserId"))
    if ch == "microsoft-windows-powershell/operational":
        script = pv("ScriptBlockText") or after("ScriptBlockText:", get("PayloadData2"))
        sus = PS_SUSPICIOUS.search(script or "")
        e = ev("powershell", ("Suspicious PowerShell: " if sus else "PowerShell script block: ")
               + re.sub(r"\s+", " ", script or "")[:160], 85 if sus else 15,
               path=pv("Path") or after("Path:", get("PayloadData1")),
               details={"script": (script or "")[:4000], "suspicious": bool(sus), "refs": _refs_from_text(script)})
        return _set_user(e, "", get("UserId"))
    if "localsessionmanager" in ch:
        # These events are logged for every Windows session. Only a remote Source Network Address makes it RDP;
        # "LOCAL" is a console sign-in at the machine (also logged at boot). 23 carries no address: it is
        # matched to its session's logon by session ID when sessions are built (see engine).
        if eid == 22:
            return None
        user = pv("User") or get("UserName")
        sess = pv("SessionID") or after("Session ID:", get("PayloadData1"))
        ip = remote_address(pv("Address") or get("RemoteHost"))
        verb = {21: "logon", 23: "logoff", 24: "disconnected", 25: "reconnected"}[eid]
        action = {21: "logon", 23: "logoff", 24: "disconnect", 25: "reconnect"}[eid]
        if eid == 23:
            e = ev("session_logoff", f"Session logoff (session {sess})" if sess else "Session logoff", 20)
        elif ip:
            e = ev(f"rdp_{action}", f"RDP {verb} from {ip}", 65 if eid in (21, 25) else 30, ip=ip)
        else:
            e = ev(f"console_{action}", f"Console {verb}" + (f" (session {sess})" if sess else ""), 10)
        e.details["session"] = sess
        return _set_user(e, user)
    if "remoteconnectionmanager" in ch:
        # 1149: a client reached the RDP login screen (network-level authentication). It is not a logon:
        # it is logged before the session logs on, and on some Windows versions only after credentials pass.
        ip = remote_address(pv("Param3") or get("RemoteHost"))
        user = (pv("Param2") and f"{pv('Param2')}\\{pv('Param1')}") or get("UserName")
        e = ev("rdp_connect", "RDP connection" + (f" from {ip}" if ip else "") + " (login screen reached)", 55, ip=ip)
        return _set_user(e, user)
    if "rdpclient" in ch:
        # Outgoing: the remote desktop client on this machine, run by the user in UserId. A server name that is
        # a GUID is a Hyper-V virtual machine's console (VMConnect uses the same client), not another computer.
        target = pv("Value") or after("Dest:", get("PayloadData1"))
        vm = bool(GUID.fullmatch(target or ""))
        to = f"Hyper-V VM {target[:8]}" if vm else (target or "unknown server")
        if eid == 1024:
            e = ev("rdp_out", (f"Opened the console of {to}" if vm else f"Outgoing RDP to {to}"), 25 if vm else 60,
                   ip="" if vm else target, details={"server": target, "hyperv_vm": vm})
        elif eid == 1025:
            e = ev("rdp_out_connected", "Outgoing RDP connected", 15)      # the server: from the 1024 (engine)
        elif eid == 1102:
            e = ev("rdp_out", f"Outgoing RDP data connection to {target}", 40, ip=target, details={"server": target})
        else:                                                         # 1026
            reason = after("Disconnect Reason:", get("PayloadData1")) or pv("Value")
            e = ev("rdp_out_disconnect", "Outgoing RDP disconnected" + (f" ({reason})" if reason else ""), 10,
                   details={"reason": reason})
        return _set_user(e, "", get("UserId"))
    if "taskscheduler" in ch:
        task = pv("TaskName") or after("Task:", get("PayloadData1"))
        if eid == 106:
            e = ev("task_created", f"Scheduled task registered: {task}", 70, details={"task": task,
                                                                                               "refs": [task.rsplit("\\", 1)[-1].lower()]})
        else:
            return None
        return _set_user(e, pv("UserContext") or get("UserName"))
    if "windows defender" in ch:
        if eid in (1116, 1117):
            path = (pv("Path") or get("ExecutableInfo"))
            path = re.sub(r"^(file|containerfile):_", "", path or "", flags=re.I).split(";")[0]
            threat = pv("Threat Name") or after("Malware name:", get("PayloadData1"))
            e = ev("malware", ("Defender detected " if eid == 1116 else "Defender acted on ") + f"{threat}",
                   95, path=path, details={"threat": threat, "process": pv("Process Name")})
            return _set_user(e, pv("Detection User") or get("UserName"))
        if eid == 5001:
            e = ev("defender_disabled", "Defender real-time protection disabled", 90)
            return _set_user(e, "", get("UserId"))
    if "partition" in ch:
        model = pv("Model") or after("Model:", get("PayloadData1"))
        serial = pv("SerialNumber") or after("SerialNumber:", get("PayloadData4"))
        return ev("usb", f"Storage device connected: {model}" + (f" (S/N {serial})" if serial else ""), 50,
                  details={"model": model, "serial": serial})
    if "kernel-pnp" in ch:
        dev = pv("DeviceInstanceId") or get("PayloadData1")
        if "usbstor" not in (dev or "").lower():
            return None
        return ev("usb", f"USB storage device configured: {dev}", 45, details={"device": dev})
    if "sysmon" in ch:
        if eid == 1:
            image, cmd = pv("Image"), pv("CommandLine")
            hashes = pv("Hashes")
            sha1 = (re.search(r"SHA1=([0-9a-f]{40})", hashes or "", re.I) or [None, ""])[1].lower()
            score = 25 + (35 if user_writable(image) else 0) + (25 if PS_SUSPICIOUS.search(cmd or "") else 0)
            e = ev("process_start", f"Started {name_key(image)}" + (f" ({cmd[:120]})" if cmd else ""), score,
                   path=image, sha1=sha1, details={"command_line": cmd, "parent": pv("ParentImage"),
                                                   "refs": _refs_from_text(cmd)})
            return _set_user(e, pv("User"))
        if eid == 11:
            target = pv("TargetFilename")
            if not user_writable(target):
                return None
            e = ev("file_created", f"File created: {target}", 40 if EXECUTABLE.search(target) else 20,
                   path=target, details={"process": pv("Image")})
            return _set_user(e, pv("User"), path_hint=target)
    return None


# ================================================================ execution
def prefetch_events(case, t: dict) -> Iterator[Event]:
    cols = t["columns"]
    run, exe = find_col(cols, "RunTime"), find_col(cols, "ExecutableName")
    if not (run and exe):
        return                                     # the timeline CSV has one row per run - use only that one
    for rowid, rt, name in _rows(case, t["table_name"], [run, exe]):
        ts = parse_ts(rt)
        if ts is None or not name:
            continue
        uw = user_writable(name)
        e = Event(ts=ts, kb="prefetch.run", action="exec", summary=f"Ran {name_key(name) or name}",
                  src_table=t["table_name"], src_rowid=rowid, src_title=t["title"], path=name,
                  score=55 if uw else (32 if name_key(name) in LOLBINS else 12),
                  details={"source": "Prefetch"})
        yield _set_user(e, path_hint=name)


def amcache_events(case, t: dict) -> Iterator[Event]:
    cols = t["columns"]
    full = find_col(cols, "FullPath", "LowerCaseLongPath", "Path")
    when = find_col(cols, "FileKeyLastWriteTimestamp", "KeyLastWriteTimestamp", "LastWriteTimestamp")
    sha1 = find_col(cols, "SHA1", "FileId")
    oscomp = find_col(cols, "IsOsComponent")
    if not (full and when):
        return
    want = [x for x in (full, when, sha1, oscomp) if x]
    for row in _rows(case, t["table_name"], want):
        rowid, v = row[0], dict(zip(want, row[1:]))
        ts = parse_ts(v.get(when))
        path = str(v.get(full) or "")
        if ts is None or not path:
            continue
        h = re.sub(r"^0000", "", str(v.get(sha1) or "")).lower() if sha1 else ""
        os_part = str(v.get(oscomp) or "").lower() in ("true", "1") if oscomp else False
        uw = user_writable(path)
        e = Event(ts=ts, kb="amcache.entry", action="exec", summary=f"On the system: {name_key(path)} (Amcache)",
                  src_table=t["table_name"], src_rowid=rowid, src_title=t["title"], path=path,
                  sha1=h if len(h) == 40 else "", score=8 if os_part else (55 if uw else 15),
                  details={"source": "Amcache"})
        yield _set_user(e, path_hint=path)


def shimcache_events(case, t: dict) -> Iterator[Event]:
    cols = t["columns"]
    path, when, executed = find_col(cols, "Path"), find_col(cols, "LastModifiedTimeUTC", "LastModifiedTime"), \
        find_col(cols, "Executed")
    if not (path and when):
        return
    want = [x for x in (path, when, executed) if x]
    for row in _rows(case, t["table_name"], want):
        rowid, v = row[0], dict(zip(want, row[1:]))
        ts, p = parse_ts(v.get(when)), str(v.get(path) or "")
        if ts is None or not p:
            continue
        e = Event(ts=ts, kb="shimcache.entry", action="shimcache", summary=f"Seen by Windows: {name_key(p)} (ShimCache)",
                  src_table=t["table_name"], src_rowid=rowid, src_title=t["title"], path=p,
                  score=25 if user_writable(p) else 5,
                  details={"source": "ShimCache", "executed_flag": str(v.get(executed) or "") if executed else ""})
        yield _set_user(e, path_hint=p)


def registry_events(case, t: dict) -> Iterator[Event]:
    cols = t["columns"]
    desc, hive, key, vname = (find_col(cols, x) for x in ("Description", "HivePath", "KeyPath", "ValueName"))
    vd, vd2, vd3, lw = (find_col(cols, x) for x in ("ValueData", "ValueData2", "ValueData3", "LastWriteTimestamp"))
    if not (desc and vname):
        return
    wanted = ("UserAssist", "Background Activity Moderator (BAM)", "Desktop Activity Moderator (DAM)", "RunMRU",
              "Run (NTUSER)", "Run (SYSTEM)", "Run (Group Policy)", "RunOnce (NTUSER)", "RunOnce (SYSTEM)",
              "Startup Programs", "User Accounts (SAM)")
    want = [x for x in (desc, hive, key, vname, vd, vd2, vd3, lw) if x]
    where = f' WHERE "{desc}" IN ({", ".join("?" * len(wanted))})'
    for row in _rows(case, t["table_name"], want, where, wanted):
        rowid, v = row[0], dict(zip(want, row[1:]))
        get = lambda k: str(v.get(k) or "") if k else ""  # noqa: E731
        d = get(desc)
        hive_user = user_from_path(get(hive))
        texts = [get(vd), get(vd2), get(vd3)]
        base = dict(src_table=t["table_name"], src_rowid=rowid, src_title=f"{t['title']} · {d}")
        if d == "UserAssist":
            ts = next((x for x in (parse_ts(s) for s in texts) if x), None)
            prog = get(vname) or get(vd)
            if ts is None or not prog:
                continue
            e = Event(ts=ts, kb="registry.userassist", action="exec", summary=f"Ran {name_key(prog) or prog} (UserAssist)",
                      path=prog, score=50 if user_writable(prog) else 18,
                      details={"source": "UserAssist"}, **base)
            e.user, e.attribution = hive_user, "direct" if hive_user else ""
            yield e
        elif "Activity Moderator" in d:
            ts = next((x for x in (parse_ts(s) for s in texts) if x), None)
            prog = get(vname)
            sid = (re.search(r"(S-1-5-21-[\d-]+)", get(key)) or [None, ""])[1]
            if ts is None or not prog or not prog.startswith(("\\", "C:", "c:")):
                continue
            e = Event(ts=ts, kb="registry.bam", action="exec", summary=f"Ran {name_key(prog)} (BAM)",
                      path=prog, sid=sid, attribution="direct" if sid else "",
                      score=55 if user_writable(prog) else 14, details={"source": "BAM"}, **base)
            if not sid:
                _set_user(e, path_hint=prog)
            yield e
        elif d == "User Accounts (SAM)":
            # "Username: Mr. Evil Id: 1003 ..." / "Created: ... Last login: 2004-08-27 15:08:23.47 Last password ..."
            # The SAM's last interactive logon: on systems without usable event logs (XP .evt) the only logon record.
            who = re.search(r"Username:\s*(.*?)\s+Id:\s*(\d+)", get(vd))
            last = re.search(r"Last login:\s*(\d{4}-\d\d-\d\d[ T][\d:.]+)", get(vd2))
            ts = parse_ts(last.group(1)) if last else None
            if not who or ts is None:
                continue
            name, rid = who.group(1).strip(), who.group(2)
            e = Event(ts=ts, kb="registry.sam.lastlogon", action="last_logon",
                      summary=f"Last logon of {name} (SAM, RID {rid})", score=30,
                      details={"source": "SAM", "rid": rid, "created": (re.search(
                          r"Created:\s*(\d{4}-\d\d-\d\d[ T][\d:.]+)", get(vd2)) or [None, ""])[1]}, **base)
            yield _set_user(e, account=name)
        elif d == "RunMRU":
            ts = parse_ts(get(lw))
            cmd = get(vd)
            if ts is None or not cmd or get(vname).lower() == "mrulist":
                continue
            e = Event(ts=ts, kb="registry.runmru", action="run_mru", summary=f"Typed in Run box: {cmd[:120]}",
                      path=first_path(cmd) or cmd, score=45,
                      details={"command": cmd, "refs": _refs_from_text(cmd)}, **base)
            e.user, e.attribution = hive_user, "direct" if hive_user else ""
            yield e
        else:                                                         # Run keys / startup programs
            ts = parse_ts(get(lw))
            cmd = get(vd)
            if ts is None or not cmd:
                continue
            target = first_path(cmd) or cmd
            e = Event(ts=ts, kb="registry.runkey", action="run_key", summary=f"Autostart entry {get(vname)}: {cmd[:120]}",
                      path=target, score=75 if user_writable(target) else 25,
                      details={"entry": get(vname), "command": cmd, "refs": _refs_from_text(cmd)}, **base)
            if hive_user:
                e.user, e.attribution = hive_user, "direct"
            yield e


# ============================================================ files & web
def lnk_events(case, t: dict, jumplist: bool = False) -> Iterator[Event]:
    cols = t["columns"]
    src = find_col(cols, "SourceFile")
    created = find_col(cols, "SourceCreated", "CreationTime")
    modified = find_col(cols, "SourceModified", "LastModified")
    target_cols = [x for x in (find_col(cols, "LocalPath"), find_col(cols, "TargetIDAbsolutePath"),
                               find_col(cols, "Path"), find_col(cols, "NetworkPath"), find_col(cols, "CommonPath")) if x]
    drive = find_col(cols, "DriveType")
    app = find_col(cols, "AppIdDescription")
    label = find_col(cols, "VolumeLabel")
    if not (src and (created or modified) and target_cols):
        return
    want = [x for x in [src, created, modified, drive, app, label, *target_cols] if x]
    for row in _rows(case, t["table_name"], want):
        rowid, v = row[0], dict(zip(want, row[1:]))
        get = lambda k: str(v.get(k) or "") if k else ""  # noqa: E731
        target = next((get(x) for x in target_cols if get(x)), "")
        if not target:
            continue
        removable = "removable" in get(drive).lower() or (drive_of(target) not in ("", "C:") and drive_of(target))
        network = target.startswith("\\\\")
        score = 22 + (28 if removable or network else 0) + (18 if EXECUTABLE.search(target) else 0) \
            + (8 if user_writable(target) else 0)
        where = " (removable drive)" if removable else " (network)" if network else ""
        via = f" with {get(app)}" if get(app) else ""
        times = []
        if modified and parse_ts(get(modified)):
            times.append(("opened_last", parse_ts(get(modified))))
        if created and parse_ts(get(created)) and (not times or abs(parse_ts(get(created)) - times[0][1]) > 60):
            times.append(("opened_first", parse_ts(get(created))))
        for kind, ts in times:
            e = Event(ts=ts, kb=f"{'jumplist' if jumplist else 'lnk'}.{kind}", action="file_open",
                      summary=f"Opened {target}{where}{via}" + (" (first time)" if kind == "opened_first" else ""),
                      src_table=t["table_name"], src_rowid=rowid, src_title=t["title"], path=target,
                      score=score, details={"source": "Jump list" if jumplist else "LNK",
                                            "removable": bool(removable), "volume": get(label)})
            e.user = user_from_path(get(src))
            e.attribution = "path" if e.user else ""
            yield e


def browser_events(case, t: dict) -> Iterator[Event]:
    cols = t["columns"]
    src = find_col(cols, "SourceFile")
    target = find_col(cols, "TargetPath", "target_path", "CurrentPath", "current_path", "FullPath", "DownloadPath")
    url = find_col(cols, "URL", "Url", "TabUrl", "tab_url", "SiteUrl", "site_url", "Source", "Referrer")
    start = find_col(cols, "StartTime", "start_time", "DownloadStart", "StartTimeUTC", "DateAdded")
    visit = find_col(cols, "LastVisitTime", "last_visit_time", "VisitTime", "visit_time", "VisitDate")
    title = find_col(cols, "Title", "title")
    if target and start:                                           # downloads
        want = [x for x in (src, target, url, start) if x]
        for row in _rows(case, t["table_name"], want):
            rowid, v = row[0], dict(zip(want, row[1:]))
            ts = parse_ts(v.get(start))
            path = str(v.get(target) or "")
            if ts is None or not path:
                continue
            u = str(v.get(url) or "") if url else ""
            e = Event(ts=ts, kb="browser.download", action="download",
                      summary=f"Downloaded {name_key(path)}" + (f" from {u[:120]}" if u else ""),
                      src_table=t["table_name"], src_rowid=rowid, src_title=t["title"], path=path,
                      score=55 if EXECUTABLE.search(path) else 30, details={"url": u})
            yield _set_user(e, path_hint=str(v.get(src) or "") or path)
    elif url and visit:                                             # history: context only, low score
        want = [x for x in (src, url, visit, title) if x]
        for row in _rows(case, t["table_name"], want):
            rowid, v = row[0], dict(zip(want, row[1:]))
            ts = parse_ts(v.get(visit))
            u = str(v.get(url) or "")
            if ts is None or not u.startswith(("http", "file")):
                continue
            e = Event(ts=ts, kb="browser.visit", action="web_visit", summary=f"Visited {u[:140]}",
                      src_table=t["table_name"], src_rowid=rowid, src_title=t["title"], score=8,
                      details={"url": u, "title": str(v.get(title) or "") if title else "",
                               "refs": _refs_from_text(u)})
            yield _set_user(e, path_hint=str(v.get(src) or ""))


def yara_events(case) -> Iterator[Event]:
    try:
        rows = case.execute("SELECT id, rule, image_path, mtime FROM yara_hits").fetchall()
    except Exception:
        return
    for rid, rule, path, mtime in rows:
        ts = parse_ts(mtime)
        if ts is None:
            continue
        e = Event(ts=ts, kb="yara.match", action="yara", summary=f"YARA rule {rule} matched {name_key(path)}",
                  src_table="yara_hits", src_rowid=rid, src_title="YARA matches", path=path or "",
                  score=80, details={"rule": rule})
        yield _set_user(e, path_hint=path)


# -------------------------------------------------------------------- routing
def extractors_for(t: dict):
    """Which extractor reads an artifact table (by the EZ tool that produced it)."""
    m = (t.get("module") or "").lower()
    if m in ("evtxecmd", "evtx"):
        return evtx_events
    if m in ("pecmd", "prefetch"):
        return prefetch_events
    if m in ("amcacheparser", "amcache"):
        return amcache_events
    if m in ("appcompatcacheparser", "appcompat"):
        return shimcache_events
    if m in ("recmd", "registry"):
        return registry_events
    if m in ("lecmd", "lnk"):
        return lnk_events
    if m in ("jlecmd", "jumplists"):
        return lambda case, t: lnk_events(case, t, jumplist=True)
    if m in ("sqlecmd", "sqlite"):
        return browser_events
    return None
