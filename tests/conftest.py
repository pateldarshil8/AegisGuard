import pytest

from aegisguard.core import config


@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path_factory, monkeypatch):
    """Keep every test's settings, caches and logs out of the real data folder."""
    data = tmp_path_factory.mktemp("data")
    monkeypatch.setattr(config, "DATA_DIR", data)
    monkeypatch.setattr(config, "REPORTS_DIR", data / "reports")
    monkeypatch.setattr(config, "QUARANTINE_DIR", data / "quarantine")
