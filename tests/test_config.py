"""Configurable defaults, production ceilings and eval sweeps (src/atlas_kg/config.py)."""
import json

import pytest

from atlas_kg import config
from atlas_kg.config import ConfigError, configure, get_config, load_config, reload_config
from atlas_kg.confidence import Evidence, Sighting, SourceTrustRule, score
from atlas_kg.mcp_server import max_rows
from atlas_kg.traverse import Limits, blast_radius, exposure

DB = "ci:example:db01"
NOW = "2026-10-29"


@pytest.fixture(autouse=True)
def clean_config(monkeypatch, tmp_path):
    for k in list(__import__("os").environ):
        if k.startswith("ATLAS_") and k not in ("ATLAS_HOME",):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.chdir(tmp_path)          # no config/atlas.yaml in the working directory
    configure(reset=True)
    yield
    configure(reset=True)
    reload_config()


def test_builtin_defaults_match_previous_hardcoded_values():
    lim = Limits().clamp()
    assert (lim.max_hops, lim.max_visits, lim.max_fanout, lim.ru_budget, lim.time_limit_s) == (4, 300, 200, 3000.0, 10.0)
    assert Limits(max_hops=99).clamp().max_hops == 6
    assert max_rows() == 200
    ex = exposure.__defaults__  # defaults resolved at call time, checked below through behaviour
    assert get_config().defaults_for("exposure")["max_hops"] == 2
    assert get_config().defaults_for("change_review")["max_hops"] == 5
    assert get_config().defaults_for("identity_reach")["ru_budget"] == 4000.0


def test_example_file_equals_builtins():
    import pathlib
    root = pathlib.Path(__file__).resolve().parents[1]
    cfg = load_config(path=root / "config" / "atlas.example.yaml", environ={})
    assert cfg.to_dict() == config.BUILTIN


def test_file_then_env_then_runtime(monkeypatch, tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("defaults: {max_hops: 3}\nceilings: {max_hops: 5}\n")
    monkeypatch.setenv("ATLAS_CONFIG", str(f))
    reload_config()
    assert Limits().clamp().max_hops == 3
    assert Limits(max_hops=9).clamp().max_hops == 5
    monkeypatch.setenv("ATLAS_MAX_HOPS", "2")
    configure(reset=True)
    assert Limits().clamp().max_hops == 2
    configure({"defaults": {"max_hops": 4}})
    assert Limits().clamp().max_hops == 4


def test_default_path_config_atlas_yaml(tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "atlas.yaml").write_text(json.dumps({"defaults": {"max_visits": 50}}))
    reload_config()
    assert Limits().clamp().max_visits == 50


def test_production_clamps_to_ceiling_eval_allows_sweep():
    assert Limits(max_hops=10).clamp().max_hops == 6
    configure({"mode": "eval"})
    assert [Limits(max_hops=h).clamp().max_hops for h in (2, 4, 6, 8, 10)] == [2, 4, 6, 8, 10]
    assert Limits(max_hops=50).clamp().max_hops == 12          # eval safety stop
    configure({"mode": "eval", "eval_ceilings": {"max_hops": 20}})
    assert Limits(max_hops=50).clamp().max_hops == 20


def test_eval_mode_from_env(monkeypatch):
    monkeypatch.setenv("ATLAS_MODE", "eval")
    monkeypatch.setenv("ATLAS_CEILING_MAX_HOPS", "3")   # production ceiling ignored in eval mode
    reload_config()
    assert get_config().mode == "eval"
    assert Limits(max_hops=8).clamp().max_hops == 8


def test_ceilings_are_configurable_in_production():
    configure({"ceilings": {"max_hops": 3}})
    assert Limits(max_hops=6).clamp().max_hops == 3


def test_floors_still_apply():
    assert Limits(max_hops=0).clamp().max_hops == 1
    assert Limits(ru_budget=1).clamp().ru_budget == 10.0


def test_template_defaults_configurable_and_explicit_limits_keep_other_fields(db):
    configure({"templates": {"exposure": {"max_visits": 1}}})
    assert exposure(db.estate, as_of=NOW)["stopped"] == "max_visits"
    configure(reset=True)
    # an explicit Limits that sets only ru_budget still gets blast_radius defaults for the rest
    assert blast_radius(db.estate, DB, as_of=NOW, limits=Limits(ru_budget=5))["stopped"] == "ru_budget"
    configure({"defaults": {"max_hops": 1}})
    r = blast_radius(db.estate, DB, as_of=NOW)
    assert max(x["hop"] for x in r["impacted"]) == 1


def test_max_rows_configurable():
    configure({"defaults": {"max_rows": 5000}})
    assert max_rows() == 1000                    # production ceiling
    configure({"defaults": {"max_rows": 5000}, "mode": "eval"})
    assert max_rows() == 5000


def test_confidence_weights_configurable():
    trust = {"a": SourceTrustRule("a", 0.9, 30)}
    ev = Evidence([Sighting("a", "2026-10-01")], match_rule="weak")
    base = score(ev, trust, "2026-10-02")["confidence"]
    configure({"confidence": {"match_factor": {"weak": 1.0}}})
    assert score(ev, trust, "2026-10-02")["confidence"] > base
    configure({"confidence": {"band_high": 0.1, "band_medium": 0.05, "band_low": 0.01}})
    from atlas_kg.traverse import band_of
    assert band_of(0.3) == "high"


def test_bad_config_is_an_error(tmp_path, monkeypatch):
    with pytest.raises(ConfigError):
        load_config(environ={"ATLAS_CONFIG": str(tmp_path / "missing.yaml")})
    with pytest.raises(ConfigError):
        load_config(environ={"ATLAS_MODE": "staging"})
    with pytest.raises(ConfigError):
        load_config(environ={}, overrides={"defaults": {"max_hopz": 3}})
    with pytest.raises(ConfigError):
        load_config(environ={"ATLAS_MAX_HOPS": "many"})


def test_print_effective_config(capsys):
    assert config.main([]) == 0
    out = capsys.readouterr().out
    assert "max_hops: 4" in out and "mode: production" in out
