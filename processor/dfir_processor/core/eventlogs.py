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

# Sections of the Event logs tree, in display order. "Key logs" are the ones to look at first.
KEY = "Key logs"
REMOTE = "Remote access & network"
EXECUTION = "Execution & code"
DEVICES = "Devices & storage"
ACCOUNTS = "Accounts & policy"
OTHER = "Other logs"
SECTIONS = [KEY, REMOTE, EXECUTION, DEVICES, ACCOUNTS, OTHER]

# Well-known logs: (channel, title, section). Shown in this order within their section; others by event count.
KNOWN = [
    ("Security", "Security", KEY),
    ("System", "System", KEY),
    ("Application", "Application", KEY),
    ("Microsoft-Windows-PowerShell/Operational", "PowerShell (Operational)", KEY),
    ("Windows PowerShell", "Windows PowerShell", KEY),
    ("Microsoft-Windows-Sysmon/Operational", "Sysmon", KEY),
    ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "RDP - Local Session Manager", KEY),
    ("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", "RDP - Remote Connection Manager",
     KEY),
    ("Microsoft-Windows-Windows Defender/Operational", "Windows Defender", KEY),
    ("Microsoft-Windows-WinRM/Operational", "WinRM", KEY),
    ("Microsoft-Windows-TaskScheduler/Operational", "Task Scheduler", KEY),
    ("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", "Windows Firewall", KEY),

    ("Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational", "RDP - Core (RdpCoreTS)", REMOTE),
    ("Microsoft-Windows-TerminalServices-RDPClient/Operational", "RDP - Client (outgoing)", REMOTE),
    ("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Admin", "RDP - Remote Connection Manager (Admin)",
     REMOTE),
    ("Microsoft-Windows-SMBServer/Security", "SMB server (Security)", REMOTE),
    ("Microsoft-Windows-SmbClient/Security", "SMB client (Security)", REMOTE),
    ("Microsoft-Windows-NTLM/Operational", "NTLM", REMOTE),
    ("OpenSSH/Operational", "OpenSSH", REMOTE),
    ("Microsoft-Windows-Bits-Client/Operational", "BITS client", REMOTE),
    ("Microsoft-Windows-DNS-Client/Operational", "DNS client", REMOTE),
    ("Microsoft-Windows-NetworkProfile/Operational", "Network profiles", REMOTE),
    ("Microsoft-Windows-WLAN-AutoConfig/Operational", "Wi-Fi (WLAN AutoConfig)", REMOTE),

    ("Microsoft-Windows-WMI-Activity/Operational", "WMI activity", EXECUTION),
    ("Microsoft-Windows-AppLocker/EXE and DLL", "AppLocker - EXE and DLL", EXECUTION),
    ("Microsoft-Windows-AppLocker/MSI and Script", "AppLocker - MSI and Script", EXECUTION),
    ("Microsoft-Windows-AppLocker/Packaged app-Execution", "AppLocker - Packaged apps", EXECUTION),
    ("Microsoft-Windows-CodeIntegrity/Operational", "Code integrity", EXECUTION),
    ("Microsoft-Windows-Shell-Core/Operational", "Shell core", EXECUTION),

    ("Microsoft-Windows-DriverFrameworks-UserMode/Operational", "Driver frameworks (USB devices)", DEVICES),
    ("Microsoft-Windows-Partition/Diagnostic", "Partition (storage devices)", DEVICES),
    ("Microsoft-Windows-Kernel-PnP/Configuration", "Plug and Play (device setup)", DEVICES),
    ("Microsoft-Windows-Storage-ClassPnP/Operational", "Storage class driver", DEVICES),
    ("Microsoft-Windows-Ntfs/Operational", "NTFS", DEVICES),

    ("Microsoft-Windows-GroupPolicy/Operational", "Group Policy", ACCOUNTS),
    ("Microsoft-Windows-User Profile Service/Operational", "User Profile Service", ACCOUNTS),
]
_KNOWN = {c.lower(): (i, t, s) for i, (c, t, s) in enumerate(KNOWN)}

# Logs not listed above go to a section by name; anything else is "Other logs".
_PATTERNS = [
    (re.compile(r"TerminalServices|RemoteDesktop|RemoteApp|SMB|WinRM|OpenSSH|Dns|Network|WLAN|Wired|Firewall|"
                r"Bits-Client|NTLM", re.I), REMOTE),
    (re.compile(r"PowerShell|WMI|AppLocker|CodeIntegrity|Shell-Core|TaskScheduler|Defender|AppX|Sysmon", re.I),
     EXECUTION),
    (re.compile(r"DriverFrameworks|Partition|Kernel-PnP|Storage|Ntfs|USB|DeviceSetup|Volume|Disk", re.I), DEVICES),
    (re.compile(r"GroupPolicy|User Profile|Kerberos|Authentication|Netlogon|LSA|CAPI2|Biometric", re.I),
     ACCOUNTS),
]


def section_of(channel: str) -> str:
    """Section of the Event logs tree a log belongs to."""
    known = _KNOWN.get((channel or "").lower())
    if known:
        return known[2]
    for rx, section in _PATTERNS:
        if channel and rx.search(channel):
            return section
    return OTHER


def display_order(channel: str) -> int:
    """Position of a log within its section: known logs in list order, then the rest."""
    known = _KNOWN.get((channel or "").lower())
    return known[0] if known else (2000 if not channel else 1000)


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
            rows.append((table, CHANNEL_COLUMN, value or "", channel_title(value or ""), n,
                         display_order(value or "")))     # known logs, others, "(no channel)"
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
