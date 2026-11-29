"""Event logs: split EvtxECmd's single output table into one view per log (channel).

EvtxECmd writes every .evtx file into one CSV. Investigators think in logs
(Security, System, PowerShell, RDP, ...), so the Artifacts tree shows one entry
per Channel under "Event logs". The data stays in one table: a view is that
table filtered on Channel, so search and export work per log, and "All event
logs" still shows everything for cross-log searches.
"""

from __future__ import annotations

import re

from .case import Case

CHANNEL_COLUMN = "Channel"

# Well-known logs: (channel, title). Listed first, in this order; everything else follows by event count.
KNOWN = [
    ("Security", "Security"),
    ("System", "System"),
    ("Application", "Application"),
    ("Microsoft-Windows-PowerShell/Operational", "PowerShell (Operational)"),
    ("Windows PowerShell", "Windows PowerShell"),
    ("Microsoft-Windows-Sysmon/Operational", "Sysmon"),
    ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "RDP - Local Session Manager"),
    ("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", "RDP - Remote Connection Manager"),
    ("Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational", "RDP - Core (RdpCoreTS)"),
    ("Microsoft-Windows-TerminalServices-RDPClient/Operational", "RDP - Client (outgoing)"),
    ("Microsoft-Windows-TaskScheduler/Operational", "Task Scheduler"),
    ("Microsoft-Windows-Windows Defender/Operational", "Windows Defender"),
    ("Microsoft-Windows-WMI-Activity/Operational", "WMI activity"),
    ("Microsoft-Windows-WinRM/Operational", "WinRM"),
    ("Microsoft-Windows-Bits-Client/Operational", "BITS client"),
    ("Microsoft-Windows-SMBServer/Security", "SMB server (Security)"),
    ("Microsoft-Windows-SmbClient/Security", "SMB client (Security)"),
    ("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", "Windows Firewall"),
    ("Microsoft-Windows-NTLM/Operational", "NTLM"),
    ("Microsoft-Windows-DriverFrameworks-UserMode/Operational", "Driver frameworks (USB devices)"),
    ("Microsoft-Windows-Partition/Diagnostic", "Partition (storage devices)"),
    ("Microsoft-Windows-Shell-Core/Operational", "Shell core"),
    ("Microsoft-Windows-AppLocker/EXE and DLL", "AppLocker - EXE and DLL"),
    ("Microsoft-Windows-CodeIntegrity/Operational", "Code integrity"),
]
_KNOWN = {c.lower(): (i, t) for i, (c, t) in enumerate(KNOWN)}


def channel_title(channel: str) -> str:
    """Readable name for a channel: known logs by name, others without the Microsoft-Windows- prefix."""
    if not channel:
        return "(no channel)"
    known = _KNOWN.get(channel.lower())
    if known:
        return known[1]
    name = re.sub(r"^Microsoft-Windows-", "", channel)
    if "/" in name:
        base, kind = name.rsplit("/", 1)
        return f"{base} ({kind})"
    return name


def is_event_log_table(module: str, columns: list[str]) -> bool:
    return module in ("evtx", "EvtxECmd") and CHANNEL_COLUMN in columns


def build_groups(case: Case, table: str) -> int:
    """(Re)build the per-log views of an EvtxECmd table. Returns the number of logs."""
    q = '"' + table.replace('"', '""') + '"'
    with case._lock:
        db = case.db
        db.execute(f'CREATE INDEX IF NOT EXISTS "{table}__channel" ON {q} ("{CHANNEL_COLUMN}")')
        counts = db.execute(f'SELECT COALESCE("{CHANNEL_COLUMN}", \'\'), COUNT(*) FROM {q} '
                            f'GROUP BY 1').fetchall()
        db.execute("DELETE FROM artifact_groups WHERE table_name = ?", (table,))
        rows = []
        for value, n in counts:
            known = _KNOWN.get((value or "").lower())
            order = known[0] if known else (2000 if not value else 1000)     # known logs, others, "(no channel)"
            rows.append((table, CHANNEL_COLUMN, value or "", channel_title(value or ""), n, order))
        db.executemany("INSERT INTO artifact_groups(table_name, column_name, value, title, row_count, sort_key) "
                       "VALUES (?,?,?,?,?,?)", rows)
    return len(rows)


def ensure_groups(case: Case) -> int:
    """For cases processed before logs were split: build the views once. Returns tables updated."""
    have = case.artifact_groups()
    n = 0
    for t in case.artifact_tables():
        if t["table_name"] not in have and is_event_log_table(t["module"], t["columns"]):
            build_groups(case, t["table_name"])
            n += 1
    return n
