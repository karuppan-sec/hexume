"""Mimir: per-user stories from the forensic artifacts.

Reads the artifact tables in case.db (event logs, Prefetch, Amcache, ShimCache,
registry, LNK / jump lists, browsers, YARA) and turns every relevant row into a
fact: what happened, when (as an interval), to what, by whom, from which source
row, and what the source does and does not prove (knowledge.toml). Facts are tied
to users and logon sessions, noise is filtered, and related facts are linked into
short explained stories (rules.py).
"""

from . import kb
from .engine import MIN_SCORE, build, coverage, events, needs_build, sessions, stats, users
from .kb import LANES
from .rules import chains

__all__ = ["build", "needs_build", "users", "sessions", "events", "stats", "coverage", "chains", "kb", "LANES",
           "MIN_SCORE"]
