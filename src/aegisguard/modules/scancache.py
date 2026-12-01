"""Remembers files that scanned clean, so a repeat scan can skip them while they are unchanged.

A file is skipped only if its size and modified time match and it was clean at the same or a stricter scan level
with the same threat list. Anything that had findings is always looked at again. The cache is only a speed-up:
if it is missing or unreadable, everything is simply scanned.
"""
from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

from ..core import config

LEVELS = {"quick": 1, "full": 1, "custom": 1, "deep": 2}


def signature_key(known_bad: dict[str, str]) -> str:
    h = hashlib.sha256()
    for k in sorted(known_bad):
        h.update(k.encode())
    return f"v1:{len(known_bad)}:{h.hexdigest()[:16]}"


class ScanCache:
    def __init__(self, sig: str, level: int):
        self.sig, self.level = sig, level
        self.con: sqlite3.Connection | None = None
        self.pending: list[tuple] = []
        try:
            config.DATA_DIR.mkdir(parents=True, exist_ok=True)
            self.con = sqlite3.connect(str(config.DATA_DIR / "scan_cache.db"), timeout=10)
            self.con.execute("CREATE TABLE IF NOT EXISTS clean(path TEXT PRIMARY KEY, mtime INTEGER, size INTEGER, "
                             "level INTEGER, sig TEXT)")
            self.con.execute("PRAGMA journal_mode=WAL")
        except (sqlite3.Error, OSError):
            self.con = None

    def is_clean(self, path: Path) -> bool:
        if not self.con:
            return False
        try:
            st = path.stat()
            row = self.con.execute("SELECT mtime, size, level, sig FROM clean WHERE path=?", (str(path).lower(),)).fetchone()
        except (sqlite3.Error, OSError):
            return False
        return bool(row and row[0] == st.st_mtime_ns and row[1] == st.st_size and row[2] >= self.level and row[3] == self.sig)

    def mark_clean(self, path: Path) -> None:
        if not self.con:
            return
        try:
            st = path.stat()
        except OSError:
            return
        self.pending.append((str(path).lower(), st.st_mtime_ns, st.st_size, self.level, self.sig))
        if len(self.pending) >= 1000:
            self.flush()

    def forget(self, path: Path) -> None:
        if self.con:
            try:
                self.con.execute("DELETE FROM clean WHERE path=?", (str(path).lower(),))
            except sqlite3.Error:
                pass

    def flush(self) -> None:
        if not self.con or not self.pending:
            return
        try:
            self.con.executemany("INSERT OR REPLACE INTO clean VALUES (?,?,?,?,?)", self.pending)
            self.con.commit()
        except sqlite3.Error:
            pass
        self.pending = []

    def close(self) -> None:
        self.flush()
        if self.con:
            try:
                self.con.close()
            except sqlite3.Error:
                pass
            self.con = None


def clear() -> None:
    for name in ("scan_cache.db", "scan_cache.db-wal", "scan_cache.db-shm"):
        try:
            (config.DATA_DIR / name).unlink()
        except OSError:
            pass
