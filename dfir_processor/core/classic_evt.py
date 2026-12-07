"""Classic event logs (.evt) of Windows NT / 2000 / XP / Server 2003.

Vista and later write .evtx, which EvtxECmd parses. Older systems keep their logs in
C:\\WINDOWS\\system32\\config as SecEvent.Evt, SysEvent.Evt, AppEvent.Evt (plus any
application logs). EvtxECmd cannot read them, so they are parsed here with
dissect.eventlog and written as a CSV in EvtxECmd's column layout: the importer,
the per-log views and Mimir then treat them like any other event log.

An .evt record carries only an array of insertion strings, no field names. For the
Security events Mimir uses, the strings get names (the same names as their modern
4624 / 4688 ... counterparts where the meaning is the same); other events keep
String1, String2, ... Messages are not rendered: that needs the message DLLs of the
original system.
"""

from __future__ import annotations

import csv
import io
import json
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterator

from dissect.eventlog.evt import EVENTLOGRECORD_SIZE, Evt, c_evt, parse_record

CSV_NAME = "ClassicEventLogs.csv"

# Same columns as EvtxECmd's CSV, so one importer / view / Mimir path serves both
COLUMNS = ["RecordNumber", "EventRecordId", "TimeCreated", "EventId", "Level", "Provider", "Channel", "ProcessId",
           "ThreadId", "Computer", "ChunkNumber", "UserId", "MapDescription", "UserName", "RemoteHost",
           "PayloadData1", "PayloadData2", "PayloadData3", "PayloadData4", "PayloadData5", "PayloadData6",
           "ExecutableInfo", "HiddenRecord", "SourceFile", "Keywords", "ExtraDataOffset", "Payload"]

# File name -> log (channel) name
LOG_NAMES = {"secevent.evt": "Security", "sysevent.evt": "System", "appevent.evt": "Application"}

LEVELS = {0: "Information", 1: "Error", 2: "Warning", 4: "Information", 8: "Success Audit", 16: "Failure Audit"}

_LOGON = ("TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType", "LogonProcessName",
          "AuthenticationPackageName", "WorkstationName", "LogonGuid", "SubjectUserName", "SubjectDomainName",
          "SubjectLogonId", "ProcessId", "TransmittedServices", "IpAddress", "IpPort")
_FAILED = ("FailureReason", "TargetUserName", "TargetDomainName", "LogonType", "LogonProcessName",
           "AuthenticationPackageName", "WorkstationName", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
           "ProcessId", "TransmittedServices", "IpAddress", "IpPort")

# Security event id -> (description, names of the insertion strings). XP before SP2 writes fewer strings
# (528 has only the first seven); the names apply to the strings that are there.
SECURITY = {
    528: ("Successful logon", _LOGON),
    540: ("Successful network logon", _LOGON),
    538: ("User logoff", ("TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType")),
    551: ("User initiated logoff", ("TargetUserName", "TargetDomainName", "TargetLogonId")),
    529: ("Logon failure - unknown user name or bad password", _FAILED),
    624: ("User account created", ("TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserName",
                                   "SubjectDomainName", "SubjectLogonId", "PrivilegeList")),
    592: ("A new process has been created", ("NewProcessId", "NewProcessName", "ProcessId", "SubjectUserName",
                                             "SubjectDomainName", "SubjectLogonId")),
    # "Primary" is the account the event log service runs as; "Client" (named Subject here, as in
    # 1102) is the account that cleared the log
    517: ("The audit log was cleared", ("PrimaryUserName", "PrimaryDomainName", "PrimaryLogonId",
                                        "SubjectUserName", "SubjectDomainName", "SubjectLogonId")),
}


def log_name(path: Path) -> str:
    """Channel name of an .evt file: SecEvent.Evt -> Security, others by file name."""
    return LOG_NAMES.get(path.name.lower(), path.stem)


def field_names(channel: str, event_id: int, count: int) -> list[str]:
    names = list(SECURITY[event_id][1]) if channel == "Security" and event_id in SECURITY else []
    return (names + [f"String{i + 1}" for i in range(len(names), count)])[:count]


def records(path: Path, log: Callable[[str], None] | None = None) -> Iterator:
    """Records of one .evt file. If the file cannot be walked from its header (a log left dirty when
    the system went down, a damaged header), records are carved by their signature instead."""
    data = path.read_bytes()
    try:
        recs = list(Evt(io.BytesIO(data)))
    except Exception as e:  # noqa: BLE001 - any parse error falls back to carving
        if log:
            log(f"WARNING {path.name}: {e}; carving records by signature")
        recs = list(carve(data))
    for rec in recs:
        yield rec._replace(UserSid=_record_sid(data, rec))


def carve(data: bytes) -> Iterator:
    """Records found anywhere in the buffer: "LfLe" at offset 4, with the record length repeated at its end."""
    pos = data.find(b"LfLe", 4)
    while pos != -1:
        start = pos - 4
        (length,) = struct.unpack_from("<I", data, start)
        if EVENTLOGRECORD_SIZE + 8 <= length <= 0x10000 and start + length <= len(data)                 and struct.unpack_from("<I", data, start + length - 4)[0] == length:
            buf = io.BytesIO(data[start:start + length])
            try:
                rec = c_evt.EVENTLOGRECORD(buf)
                yield parse_record(rec, buf)
                pos = data.find(b"LfLe", start + length + 4)
                continue
            except Exception:  # noqa: BLE001 - not a record after all
                pass
        pos = data.find(b"LfLe", pos + 4)


def sid_string(raw: bytes) -> str:
    """Binary SID -> "S-1-5-21-...". (dissect.eventlog's own conversion returns "S-?" on Python 3.)"""
    if len(raw) < 8 or raw[0] != 1 or len(raw) < 8 + 4 * raw[1]:
        return ""
    authority = int.from_bytes(raw[2:8], "big")
    subs = struct.unpack_from(f"<{raw[1]}I", raw, 8)
    return "-".join(["S", str(raw[0]), str(authority)] + [str(x) for x in subs])


def _record_sid(data: bytes, rec) -> str:
    """The record's user SID, read from its bytes in the file (found by its unique header)."""
    hdr = rec.record
    if not hdr.UserSidLength:
        return ""
    start = data.find(hdr.dumps())
    if start < 0:                                      # header split by the log wrapping around: unknown
        return ""
    return sid_string(data[start + hdr.UserSidOffset:start + hdr.UserSidOffset + hdr.UserSidLength])


def _ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.0000000")


def row_for(rec, channel: str, source_file: str) -> dict:
    eid = int(rec.EventCode)
    strings = [s or "" for s in rec.Strings]
    names = field_names(channel, eid, len(strings))
    f = dict(zip(names, strings))
    data = [{"@Name": n, "#text": v} for n, v in zip(names, strings)]
    if rec.Data:
        data.append({"@Name": "Binary", "#text": rec.Data.hex().upper()})
    row = {c: "" for c in COLUMNS}
    row.update(RecordNumber=rec.RecordNumber, EventRecordId=rec.RecordNumber, TimeCreated=_ts(rec.TimeGenerated),
               EventId=eid, Level=LEVELS.get(int(rec.EventType), str(rec.EventType)), Provider=rec.SourceName,
               Channel=channel, Computer=rec.Computername, UserId=rec.UserSid or "", SourceFile=source_file,
               Payload=json.dumps({"EventData": {"Data": data}}, ensure_ascii=False))
    if channel == "Security" and eid in SECURITY:
        row["MapDescription"] = SECURITY[eid][0]
        user = f.get("TargetUserName") or f.get("SubjectUserName")
        dom = f.get("TargetDomainName") if f.get("TargetUserName") else f.get("SubjectDomainName")
        row["UserName"] = f"{dom}\\{user}" if dom and user else user or ""
        if "WorkstationName" in f or "IpAddress" in f:
            row["RemoteHost"] = f"{f.get('WorkstationName', '')} ({f.get('IpAddress', '') or '-'})".strip()
        if "TargetUserName" in f:
            row["PayloadData1"] = f"Target: {row['UserName']}"
        if "LogonType" in f:
            row["PayloadData2"] = f"LogonType {f['LogonType']}"
        if "TargetLogonId" in f:
            row["PayloadData3"] = f"LogonId: {f['TargetLogonId']}"
        if "NewProcessName" in f:
            row["ExecutableInfo"] = f["NewProcessName"]
    return row


def write_csv(files: list[Path], out_csv: Path, log: Callable[[str], None] | None = None) -> int:
    """Parse .evt files into one EvtxECmd-style CSV. Returns the number of records written."""
    n = 0
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    with open(out_csv, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, COLUMNS)
        w.writeheader()
        for path in files:
            channel = log_name(path)
            count = 0
            for rec in records(path, log):
                w.writerow(row_for(rec, channel, str(path)))
                count += 1
            n += count
            if log:
                log(f"{path.name}: {count} records ({channel})")
    return n
