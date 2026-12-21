"""The collection-time source check skips missing or drifted files instead of raising, so a drifted
local cache never breaks collection of the standard test suite."""
import json

from atlas_kg.loaders import base

from test_loaders_sources import _have


def test_have_true_for_matching_file(monkeypatch, tmp_path):
    shelf_dir = tmp_path / "atlas@v2026.08"
    shelf_dir.mkdir()
    src = base.CACHE / "atlas@v2026.08"
    if not src.exists() or not base.FETCHED.exists():
        import pytest
        pytest.skip("public sources not downloaded")
    for f in src.iterdir():
        (shelf_dir / f.name).write_bytes(f.read_bytes())
    monkeypatch.setattr(base, "CACHE", tmp_path)
    assert _have("atlas@v2026.08") is True


def test_have_false_on_pin_drift(monkeypatch, tmp_path):
    lock = json.loads(base.FETCHED.read_text()) if base.FETCHED.exists() else None
    if lock is None:
        import pytest
        pytest.skip("no fetched.lock.json")
    lock["atlas@v2026.08"]["data"]["sha256"] = "0" * 64
    fake = tmp_path / "fetched.lock.json"
    fake.write_text(json.dumps(lock))
    monkeypatch.setattr(base, "FETCHED", fake)
    assert _have("atlas@v2026.08") is False


def test_have_false_when_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(base, "CACHE", tmp_path / "empty")
    assert _have("atlas@v2026.08") is False
