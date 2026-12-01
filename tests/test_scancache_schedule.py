import os
import time

from aegisguard.core import settings
from aegisguard.core.models import ScanResult
from aegisguard.modules import schedule, scanner


def test_second_scan_skips_unchanged_clean_files(tmp_path):
    d = tmp_path / "scanme"
    d.mkdir()
    for i in range(5):
        (d / f"f{i}.txt").write_text("hi")
    first = scanner.run([d], "full")
    second = scanner.run([d], "full")
    assert first.meta["skipped_unchanged"] == 0 and second.meta["skipped_unchanged"] == 5
    assert second.meta["files_scanned"] == 5
    (d / "f0.txt").write_text("changed")
    os.utime(d / "f0.txt", ns=(1, 2))
    assert scanner.run([d], "full").meta["skipped_unchanged"] == 4
    assert scanner.run([d], "full", use_cache=False).meta["skipped_unchanged"] == 0


def test_cache_does_not_hide_findings_and_deep_rescans(tmp_path):
    d = tmp_path / "x"
    d.mkdir()
    (d / "invoice.pdf.exe").write_bytes(b"MZ" + b"\0" * 10)
    (d / "ok.dat").write_bytes(b"MZ" + b"\0" * 10)
    (d / "clean.txt").write_text("hello")
    for _ in range(2):
        assert any("Double" in f.title for f in scanner.run([d], "full").findings)
    assert scanner.run([d], "deep").meta["skipped_unchanged"] == 0  # clean at 'full' is not enough for 'deep'
    assert scanner.run([d], "deep").meta["skipped_unchanged"] >= 1


def test_schedule_due_logic(tmp_path):
    s = settings.Settings(quick_scan_schedule="daily", full_scan_schedule="off")
    t0 = 1_000_000.0
    assert schedule.due(s, "quick", t0) is False  # first sight starts the clock
    assert schedule.due(s, "quick", t0 + 23 * 3600) is False
    assert schedule.due(s, "quick", t0 + 25 * 3600) is True
    assert schedule.due(s, "full", t0 + 10**7) is False  # disabled


def test_scheduled_scan_runs_once_and_delivers_results(tmp_path):
    s = settings.Settings(quick_scan_schedule="daily")
    schedule.save_state({"quick": {"last_run": time.time() - 90000}})
    calls = []

    def fake(mode, cancelled=None, log=False):
        from aegisguard.core.models import Finding, Severity
        calls.append(mode)
        r = ScanResult()
        r.add(Finding("scanner", "Bad", Severity.HIGH))
        r.meta["files_scanned"] = 7
        return r

    sc = schedule.ScheduledScans(lambda: s, runner=fake)
    sc.tick()
    sc._thread.join(5)
    out = sc.tick()
    assert calls == ["quick"] and [f.title for f in out.findings] == ["Bad"]
    assert sc.tick().findings == [] and calls == ["quick"]  # not due again
    assert "1 findings" in schedule.describe(s, "quick")


def test_interrupted_scan_stays_due(tmp_path):
    s = settings.Settings(quick_scan_schedule="daily")
    schedule.save_state({"quick": {"last_run": 1.0}})

    def stopped(mode, cancelled=None, log=False):
        r = ScanResult()
        r.meta["stopped"] = True
        return r

    sc = schedule.ScheduledScans(lambda: s, runner=stopped)
    sc.tick()
    sc._thread.join(5)
    assert schedule.load_state()["quick"]["last_run"] == 1.0


def test_settings_validate_schedule():
    s = settings.Settings(quick_scan_schedule="hourly")
    settings.save(s)
    assert settings.load().quick_scan_schedule == "daily"


def test_scan_history_recorded_only_when_asked(tmp_path):
    from aegisguard.modules import history
    d = tmp_path / "h"
    d.mkdir()
    (d / "a.txt").write_text("x")
    scanner.run([d], "full")
    assert history.recent_scans() == []
    scanner.run([d], "full", log=True)
    rec = history.recent_scans()[0]
    assert rec.mode == "full" and rec.files == 1 and rec.findings == 0 and not rec.stopped
