"""Thread-safe persistent state shared by the DNS, proxy, web and CLI processes.

SQLite (WAL) is the source of truth. Lookups are served from an in-memory snapshot
that is refreshed when another writer bumps a version counter.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from xlocks.core import domains
from xlocks.core.config import Config

log = logging.getLogger("xlocks.store")

MODES = ("ON", "PAUSED", "OFF")
ACTIONS = ("ALLOW", "BLOCK", "BYPASS")
BACKENDS = ("heuristic", "ollama", "llamacpp")
DEFAULT_THRESHOLD = 0.80
MAX_EVENTS = 5000
BYPASS_FILE = Path(__file__).with_name("bypass.txt")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS rules (
    domain TEXT PRIMARY KEY, action TEXT NOT NULL, timestamp REAL NOT NULL);
CREATE TABLE IF NOT EXISTS reputation (
    domain TEXT PRIMARY KEY, status TEXT NOT NULL, confidence REAL NOT NULL,
    reason TEXT NOT NULL, timestamp REAL NOT NULL, ttl INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS blocklist (
    domain TEXT NOT NULL, list TEXT NOT NULL, PRIMARY KEY (domain, list));
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp REAL NOT NULL, kind TEXT NOT NULL,
    domain TEXT NOT NULL, verdict TEXT NOT NULL, confidence REAL, latency_ms REAL,
    reason TEXT NOT NULL, client TEXT NOT NULL);
"""


@dataclass(frozen=True)
class Decision:
    action: str  # ALLOW, BLOCK, BYPASS or UNKNOWN
    source: str  # manual, learned, list:<name>, builtin, cache, none
    match: str = ""
    confidence: float = 1.0
    reason: str = ""


def _load_bypass() -> frozenset[str]:
    lines = BYPASS_FILE.read_text(encoding="utf-8").splitlines()
    return frozenset(x.strip() for x in lines if x.strip() and not x.startswith("#"))


class Store:
    def __init__(self, config: Config) -> None:
        self.config = config
        config.ensure_dirs()
        self._lock = threading.RLock()
        self._db = sqlite3.connect(config.db_path, check_same_thread=False, timeout=2.0)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=NORMAL")
            self._db.executescript(_SCHEMA)
        self._builtin_bypass = _load_bypass()
        self._settings: dict[str, str] = {}
        self._rules: dict[str, str] = {}
        self._reputation: dict[str, tuple[str, float, str, float, int]] = {}
        self._seeds: dict[str, str] = {}
        self._versions: tuple[str, str] = ("", "")
        self._checked = 0.0
        self._refresh(force=True)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ---- snapshot handling -------------------------------------------------
    def _refresh(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._checked < self.config.refresh_interval:
            return
        with self._lock:
            self._checked = now
            settings = dict(self._db.execute("SELECT key, value FROM settings").fetchall())
            versions = (settings.get("version", "0"), settings.get("lists_version", "0"))
            first = self._versions == ("", "")
            self._settings = settings
            if first or versions[0] != self._versions[0]:
                self._rules = {r["domain"]: r["action"]
                               for r in self._db.execute("SELECT domain, action FROM rules")}
                self._reputation = {
                    r["domain"]: (r["status"], r["confidence"], r["reason"],
                                  r["timestamp"], r["ttl"])
                    for r in self._db.execute("SELECT * FROM reputation")}
            if first or versions[1] != self._versions[1]:
                self._seeds = {r["domain"]: r["list"] for r in
                               self._db.execute("SELECT domain, list FROM blocklist")}
            self._versions = versions

    def _bump(self, key: str = "version") -> None:
        self._db.execute(
            "INSERT INTO settings VALUES (?, '1') ON CONFLICT(key) "
            "DO UPDATE SET value = CAST(value AS INTEGER) + 1", (key,))

    def _set(self, key: str, value: str) -> None:
        self._db.execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", (key, value))

    # ---- runtime settings --------------------------------------------------
    def mode(self) -> str:
        self._refresh()
        mode = self._settings.get("mode", "ON")
        until = float(self._settings.get("paused_until", "0"))
        if mode == "PAUSED" and until and time.time() >= until:
            return "ON"
        return mode

    def paused_until(self) -> float:
        return float(self._settings.get("paused_until", "0")) if self.mode() == "PAUSED" else 0.0

    def set_mode(self, mode: str, minutes: float | None = None) -> None:
        mode = mode.upper()
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        if minutes is not None and (mode != "PAUSED" or not 0 < minutes <= 1440):
            raise ValueError("minutes (1-1440) only applies to PAUSED")
        with self._lock, self._db:
            self._set("mode", mode)
            self._set("paused_until", str(time.time() + minutes * 60 if minutes else 0))
        self._refresh(force=True)

    def threshold(self) -> float:
        self._refresh()
        return float(self._settings.get("threshold", DEFAULT_THRESHOLD))

    def set_threshold(self, value: float) -> None:
        if not 0.5 <= value <= 0.99:
            raise ValueError("threshold must be between 0.50 and 0.99")
        with self._lock, self._db:
            self._set("threshold", f"{value:.2f}")
        self._refresh(force=True)

    def backend(self) -> str:
        self._refresh()
        return self._settings.get("backend", "heuristic")

    def set_backend(self, value: str) -> None:
        if value not in BACKENDS:
            raise ValueError(f"backend must be one of {BACKENDS}")
        with self._lock, self._db:
            self._set("backend", value)
        self._refresh(force=True)

    # ---- decisions ---------------------------------------------------------
    def decide(self, host: str) -> Decision:
        """Precedence: manual > learned block > blocklists > bypass > cached allow."""
        self._refresh()
        chain = list(domains.suffixes(host))
        for name in chain:
            if action := self._rules.get(name):
                return Decision(action, "manual", name, reason="manual rule")
        now = time.time()
        for name in chain:
            entry = self._reputation.get(name)
            if entry and entry[0] == "BLOCK" and (not entry[4] or now < entry[3] + entry[4]):
                return Decision("BLOCK", "learned", name, entry[1], entry[2])
        for name in chain:
            if listed := self._seeds.get(name):
                return Decision("BLOCK", f"list:{listed}", name,
                                reason=f"on the '{listed}' blocklist")
        for name in chain:
            if name in self._builtin_bypass:
                return Decision("BYPASS", "builtin", name, reason="built-in passthrough")
        entry = self._reputation.get(host)  # ALLOW is exact-host only
        if entry and entry[0] == "ALLOW" and now < entry[3] + entry[4]:
            return Decision("ALLOW", "cache", host, entry[1], entry[2])
        return Decision("UNKNOWN", "none")

    # ---- manual rules ------------------------------------------------------
    def set_rule(self, domain: str, action: str) -> str:
        name, action = domains.normalize(domain), action.upper()
        if action not in ACTIONS:
            raise ValueError(f"action must be one of {ACTIONS}")
        if "." not in name and not domains.is_ip(name):
            raise ValueError("a rule needs a full domain, not a bare label or TLD")
        if name in domains.PUBLIC_SUFFIXES:
            raise ValueError(f"{name} is a public suffix shared by many owners")
        with self._lock, self._db:
            self._db.execute("INSERT OR REPLACE INTO rules VALUES (?, ?, ?)",
                             (name, action, time.time()))
            self._bump()
        self._refresh(force=True)
        return name

    def remove_rule(self, domain: str) -> bool:
        return self._delete("rules", domains.normalize(domain))

    def forget(self, domain: str) -> bool:
        """Drop the cached or learned AI verdict for a domain."""
        return self._delete("reputation", domains.normalize(domain))

    def _delete(self, table: str, name: str) -> bool:
        with self._lock, self._db:
            count = self._db.execute(f"DELETE FROM {table} WHERE domain = ?", (name,)).rowcount
            self._bump()
        self._refresh(force=True)
        return count > 0

    def rules(self) -> list[dict]:
        return self._rows("SELECT * FROM rules ORDER BY timestamp DESC")

    def reputations(self, status: str | None = None, limit: int = 200) -> list[dict]:
        if status:
            return self._rows("SELECT * FROM reputation WHERE status = ? "
                              "ORDER BY timestamp DESC LIMIT ?", (status, limit))
        return self._rows("SELECT * FROM reputation ORDER BY timestamp DESC LIMIT ?", (limit,))

    # ---- AI reputation cache -----------------------------------------------
    def remember(self, domain: str, status: str, confidence: float,
                 reason: str, ttl: int) -> None:
        if status not in ACTIONS:
            raise ValueError("invalid status")
        with self._lock, self._db:
            # One statement, so a slow "safe" result can never replace a live BLOCK,
            # even when it comes from another process.
            self._db.execute(
                "INSERT INTO reputation VALUES (?,?,?,?,?,?) ON CONFLICT(domain) DO UPDATE "
                "SET status=excluded.status, confidence=excluded.confidence, "
                "reason=excluded.reason, timestamp=excluded.timestamp, ttl=excluded.ttl "
                "WHERE excluded.status != 'ALLOW' OR reputation.status != 'BLOCK' OR "
                "(reputation.ttl != 0 AND "
                "reputation.timestamp + reputation.ttl <= excluded.timestamp)",
                (domain, status, confidence, reason[:300], time.time(), ttl))
            self._bump()
        self._refresh(force=True)

    def clear_allow_cache(self) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM reputation WHERE status = 'ALLOW'")
            self._bump()
        self._refresh(force=True)

    # ---- imported blocklists -----------------------------------------------
    def replace_list(self, name: str, items: Iterable[str]) -> int:
        clean = set(items)
        with self._lock, self._db:
            self._db.execute("DELETE FROM blocklist WHERE list = ?", (name,))
            self._db.executemany("INSERT INTO blocklist VALUES (?, ?)",
                                 ((d, name) for d in clean))
            self._bump("lists_version")
        self._refresh(force=True)
        return len(clean)

    def list_counts(self) -> dict[str, int]:
        return {r["list"]: r["n"] for r in self._rows(
            "SELECT list, COUNT(*) AS n FROM blocklist GROUP BY list")}

    # ---- event feed --------------------------------------------------------
    def log_event(self, kind: str, domain: str, verdict: str, *, reason: str = "",
                  confidence: float | None = None, latency_ms: float | None = None,
                  client: str = "") -> None:
        """Best effort: the feed must never break DNS resolution or blocking."""
        try:
            with self._lock, self._db:
                cursor = self._db.execute(
                    "INSERT INTO events (timestamp, kind, domain, verdict, confidence, "
                    "latency_ms, reason, client) VALUES (?,?,?,?,?,?,?,?)",
                    (time.time(), kind, domain, verdict, confidence, latency_ms,
                     reason[:300], client))
                self._db.execute("DELETE FROM events WHERE id <= ?",
                                 (cursor.lastrowid - MAX_EVENTS,))
        except sqlite3.Error:
            log.warning("could not record event", exc_info=True)

    def events(self, limit: int = 100, exclude: str | None = None) -> list[dict]:
        limit = max(1, min(limit, 500))
        if exclude:
            return self._rows("SELECT * FROM events WHERE verdict != ? ORDER BY id DESC LIMIT ?",
                              (exclude, limit))
        return self._rows("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))

    def _rows(self, query: str, args: tuple = ()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._db.execute(query, args).fetchall()]
