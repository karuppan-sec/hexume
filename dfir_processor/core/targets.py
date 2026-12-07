"""What to pull out of the image for the forensic-artifact bucket.

Modelled on common KAPE triage target sets. Paths are relative to the
system drive ("system") or to each user profile ("user"). "special" entries are
NTFS metadata streams read straight from the MFT.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Target:
    key: str            # referenced by EZ modules
    category: str       # shown in the GUI
    scope: str          # "system" | "user" | "special"
    patterns: tuple[str, ...]


TARGETS: tuple[Target, ...] = (
    # ---- File system -------------------------------------------------------
    Target("mft", "File system", "special", ("$MFT",)),
    Target("usnjrnl", "File system", "special", ("$J",)),
    Target("logfile", "File system", "special", ("$LogFile",)),
    # ---- Registry ----------------------------------------------------------
    Target("registry_system", "Registry", "system", tuple(
        f"Windows/System32/config/{hive}{suffix}"
        for hive in ("SYSTEM", "SOFTWARE", "SAM", "SECURITY", "DEFAULT")
        for suffix in ("", ".LOG", ".LOG1", ".LOG2"))),
    Target("registry_regback", "Registry", "system", ("Windows/System32/config/RegBack/*",)),
    Target("registry_user", "Registry", "user", (
        "NTUSER.DAT", "NTUSER.DAT.LOG1", "NTUSER.DAT.LOG2",
        "AppData/Local/Microsoft/Windows/UsrClass.dat",
        "AppData/Local/Microsoft/Windows/UsrClass.dat.LOG1",
        "AppData/Local/Microsoft/Windows/UsrClass.dat.LOG2")),
    Target("amcache", "Registry", "system", (
        "Windows/AppCompat/Programs/Amcache.hve",
        "Windows/AppCompat/Programs/Amcache.hve.LOG1",
        "Windows/AppCompat/Programs/Amcache.hve.LOG2")),
    # ---- Execution ---------------------------------------------------------
    Target("prefetch", "Execution", "system", ("Windows/Prefetch/*.pf",)),
    Target("recentfilecache", "Execution", "system", ("Windows/AppCompat/Programs/RecentFileCache.bcf",)),
    Target("srum", "Execution", "system", ("Windows/System32/sru/*",)),
    Target("tasks", "Execution", "system", ("Windows/System32/Tasks/**/*", "Windows/Tasks/*")),
    # ---- Event logs --------------------------------------------------------
    Target("evtx", "Event logs", "system", ("Windows/System32/winevt/Logs/*.evtx",)),
    Target("evt", "Event logs", "system", ("Windows/System32/config/*.evt",)),     # NT / 2000 / XP / 2003
    Target("sum", "Event logs", "system", ("Windows/System32/LogFiles/Sum/*",)),
    # ---- User activity -----------------------------------------------------
    Target("lnk", "User activity", "user", (
        "AppData/Roaming/Microsoft/Windows/Recent/*.lnk",
        "AppData/Roaming/Microsoft/Office/Recent/*.lnk",
        "Desktop/*.lnk")),
    Target("jumplists", "User activity", "user", (
        "AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/*",
        "AppData/Roaming/Microsoft/Windows/Recent/CustomDestinations/*")),
    Target("timeline", "User activity", "user", ("AppData/Local/ConnectedDevicesPlatform/*/ActivitiesCache.db*",)),
    Target("psreadline", "User activity", "user", (
        "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/*.txt",)),
    Target("recyclebin", "User activity", "system", ("$Recycle.Bin/*/$I*",)),
    # ---- Browsers / SQLite (SQLECmd hunts these) ---------------------------
    Target("browsers", "Browsers", "user", (
        "AppData/Local/Google/Chrome/User Data/*/History",
        "AppData/Local/Google/Chrome/User Data/*/Cookies",
        "AppData/Local/Google/Chrome/User Data/*/Web Data",
        "AppData/Local/Google/Chrome/User Data/*/Login Data",
        "AppData/Local/Microsoft/Edge/User Data/*/History",
        "AppData/Local/Microsoft/Edge/User Data/*/Web Data",
        "AppData/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite",
        "AppData/Roaming/Mozilla/Firefox/Profiles/*/cookies.sqlite",
        "AppData/Roaming/Mozilla/Firefox/Profiles/*/formhistory.sqlite",
        "AppData/Roaming/Mozilla/Firefox/Profiles/*/downloads.sqlite")),
)

TARGETS_BY_KEY = {t.key: t for t in TARGETS}

# Folders the YARA "user files" bucket scans by default (relative to each profile).
USER_FILE_FOLDERS = ("Desktop", "Documents", "Downloads", "Pictures", "Videos", "Music",
                     "OneDrive", "AppData/Local/Temp", "AppData/Roaming")
