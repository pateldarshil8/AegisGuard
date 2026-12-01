"""Windows Defender status (read-only): is it on, is real-time protection on, are its definitions current.

AegisGuard works alongside Defender, it does not replace it. This only reads Defender's own status; turning anything
on is done in Windows Security.
"""
from __future__ import annotations

import json
import subprocess
from datetime import datetime

from ..core import proc
from ..core.models import Finding, ScanResult, Severity

PS = ("Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected,"
      "@{n='sig';e={$_.AntivirusSignatureLastUpdated.ToString('o')}} | ConvertTo-Json -Compress")
HOW = "Open Windows Security > Virus & threat protection and turn it on."


def query() -> dict | None:
    try:
        out = proc.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", PS],
                       capture_output=True, text=True, timeout=30).stdout.strip()
        data = json.loads(out) if out else None
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def analyze(status: dict | None, now: datetime | None = None) -> ScanResult:
    res = ScanResult()
    if status is None:
        res.add(Finding("defender", "Could not read Windows Defender status", Severity.LOW,
                        "Defender may be replaced by another antivirus, or PowerShell is unavailable.",
                        "Check Windows Security > Virus & threat protection."))
        return res
    res.meta["defender_realtime"] = bool(status.get("RealTimeProtectionEnabled"))
    if not status.get("AntivirusEnabled"):
        res.add(Finding("defender", "Windows Defender antivirus is off", Severity.HIGH,
                        "No antivirus is protecting this PC unless you use another one.", HOW))
        return res
    if not status.get("RealTimeProtectionEnabled"):
        res.add(Finding("defender", "Defender real-time protection is off", Severity.HIGH,
                        "Files are not checked as they are opened or downloaded.", HOW))
    if status.get("IsTamperProtected") is False:
        res.add(Finding("defender", "Defender tamper protection is off", Severity.LOW,
                        "Malware could switch Defender off.", "Turn on Tamper Protection in Windows Security."))
    try:
        updated = datetime.strptime(str(status.get("sig"))[:19], "%Y-%m-%dT%H:%M:%S")  # PowerShell writes 7 fraction digits
        age = ((now or datetime.now()) - updated).days
        res.meta["defender_signature_age_days"] = age
        if age >= 7:
            res.add(Finding("defender", f"Defender definitions are {age} days old", Severity.MEDIUM,
                            f"Last updated {updated:%Y-%m-%d}.", "Run Windows Update, or Check for updates in Windows Security."))
        elif age >= 3:
            res.add(Finding("defender", f"Defender definitions are {age} days old", Severity.LOW,
                            f"Last updated {updated:%Y-%m-%d}.", "Check for updates in Windows Security."))
    except ValueError:
        pass
    return res


def run() -> ScanResult:
    return analyze(query())
