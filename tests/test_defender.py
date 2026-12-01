from datetime import datetime

from aegisguard.modules import defender

NOW = datetime(2026, 12, 1, 12, 0)


def titles(status):
    return [f.title for f in defender.analyze(status, NOW).findings]


def test_healthy():
    assert titles({"AntivirusEnabled": True, "RealTimeProtectionEnabled": True, "IsTamperProtected": True,
                   "sig": "2026-12-01T03:00:00.0000000Z"}) == []
    assert defender.analyze({"AntivirusEnabled": True, "RealTimeProtectionEnabled": True,
                             "sig": "2026-11-29T03:00:00.0000000"}, NOW).meta["defender_signature_age_days"] == 2


def test_realtime_off_and_old_definitions():
    t = titles({"AntivirusEnabled": True, "RealTimeProtectionEnabled": False, "IsTamperProtected": False,
                "sig": "2026-11-20T03:00:00.0000000+00:00"})
    assert "Defender real-time protection is off" in t and "Defender tamper protection is off" in t
    assert any("11 days old" in x for x in t)


def test_antivirus_off_and_unreadable():
    assert titles({"AntivirusEnabled": False}) == ["Windows Defender antivirus is off"]
    assert titles(None) == ["Could not read Windows Defender status"]
