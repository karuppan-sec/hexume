"""Mimir: per-user stories from the forensic artifacts.

Reads the artifact tables in case.db (event logs, Prefetch, Amcache, ShimCache,
registry, LNK / jump lists, browsers, YARA), puts them in one event shape with
their source rows, ties them to users and logon sessions, filters noise, and
links related events into short explained chains (rules.py).
"""

from .engine import MIN_SCORE, build, events, needs_build, sessions, stats, users
from .extract import LANES, TS_KINDS
from .rules import chains

__all__ = ["build", "needs_build", "users", "sessions", "events", "stats", "chains", "LANES", "TS_KINDS", "MIN_SCORE"]
