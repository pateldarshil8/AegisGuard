"""Scheduled scans: a quick and/or full scan every day, week or month while AegisGuard is running.

If the PC was off or AegisGuard was closed when a scan was due, it runs the next time AegisGuard is open.
Scans run on their own thread so file, process and network watching carry on meanwhile. Like all checks they only
read; anything found is reported through the normal alerts.
"""
from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from datetime import datetime

from ..core import config, settings as settings_mod
from ..core.models import ScanResult
from . import scanner

HOURS = {"daily": 24, "weekly": 24 * 7, "monthly": 24 * 30}
KINDS = ("quick", "full")


def _path():
    return config.DATA_DIR / "schedule.json"


def load_state() -> dict:
    try:
        data = json.loads(_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(state: dict) -> None:
    try:
        config.DATA_DIR.mkdir(parents=True, exist_ok=True)
        _path().write_text(json.dumps(state, indent=2), encoding="utf-8")
    except OSError:
        pass


def frequency(s: settings_mod.Settings, kind: str) -> str:
    return getattr(s, f"{kind}_scan_schedule", "off")


def due(s: settings_mod.Settings, kind: str, now: float | None = None) -> bool:
    """True when this kind of scan is enabled and its interval has passed. The clock starts when first enabled."""
    freq = frequency(s, kind)
    if freq not in HOURS:
        return False
    now = time.time() if now is None else now
    state = load_state()
    last = state.get(kind, {}).get("last_run")
    if last is None:  # first time: start counting now instead of scanning at once
        state.setdefault(kind, {})["last_run"] = now
        save_state(state)
        return False
    return now - last >= HOURS[freq] * 3600


def next_due(s: settings_mod.Settings, kind: str) -> float | None:
    freq = frequency(s, kind)
    last = load_state().get(kind, {}).get("last_run")
    if freq not in HOURS or last is None:
        return None
    return last + HOURS[freq] * 3600


def describe(s: settings_mod.Settings, kind: str) -> str:
    """One line for the settings page, e.g. 'Last run 2026-12-01 03:10 (12,000 files, 0 findings). Next: ...'."""
    if frequency(s, kind) == "off":
        return "Off"
    info = load_state().get(kind, {})
    parts = []
    if info.get("last_summary"):
        parts.append("Last run " + info["last_summary"])
    nxt = next_due(s, kind)
    parts.append("Next: " + (datetime.fromtimestamp(nxt).strftime("%Y-%m-%d %H:%M") if nxt else "after the first interval"))
    return ". ".join(parts)


class ScheduledScans:
    """Starts due scans on a background thread; the monitor collects finished results with take()."""

    def __init__(self, get_settings: Callable[[], settings_mod.Settings], stop: threading.Event | None = None,
                 runner: Callable[..., ScanResult] | None = None):
        self.get_settings, self.stop_event = get_settings, stop or threading.Event()
        self.runner = runner or scanner.run
        self._thread: threading.Thread | None = None
        self._results: list[ScanResult] = []
        self._lock = threading.Lock()

    @property
    def busy(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def tick(self) -> ScanResult:
        """Called regularly by the monitor: start a due scan (one at a time) and hand back anything finished."""
        s = self.get_settings()
        if not self.busy:
            for kind in KINDS:  # full is checked after quick, so a due full scan is never starved
                if due(s, kind):
                    self._thread = threading.Thread(target=self._run, args=(kind,), name=f"aegisguard-{kind}-scan", daemon=True)
                    self._thread.start()
                    break
        return self.take()

    def take(self) -> ScanResult:
        with self._lock:
            done, self._results = self._results, []
        out = ScanResult()
        for r in done:
            out.findings.extend(r.findings)
        return out

    def _run(self, kind: str) -> None:
        try:
            res = self.runner(mode=kind, cancelled=self.stop_event.is_set, log=True)
        except Exception:
            return
        if res.meta.get("stopped"):
            return  # interrupted by quitting: stay due so it runs next time
        state = load_state()
        state[kind] = {"last_run": time.time(),
                       "last_summary": f"{datetime.now().strftime('%Y-%m-%d %H:%M')} "
                                       f"({res.meta.get('files_scanned', 0):,} files, {len(res.findings)} findings)"}
        save_state(state)
        with self._lock:
            self._results.append(res)
