"""Compatibility imports: atlas_kg.* and thread_chart.* are the same modules."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"


def _env():
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def test_import_atlas_kg_submodule():
    import atlas_kg.cli as cli

    assert cli.__name__ in {"atlas_kg.cli", "thread_chart.cli"}
    assert hasattr(cli, "main")


def test_from_atlas_kg_import_sub():
    from atlas_kg import cli

    assert hasattr(cli, "main")


def test_from_atlas_kg_sub_import_name():
    from atlas_kg.cli import main

    assert callable(main)


def test_subpackage_aliases_including_nested():
    import atlas_kg.loaders.atlas as old_atlas
    import thread_chart.loaders.atlas as new_atlas
    from atlas_kg.templates import coverage_job
    from atlas_kg.loaders import registry

    assert old_atlas is new_atlas
    assert coverage_job is __import__("thread_chart.templates.coverage_job", fromlist=["coverage_job"])
    assert registry is __import__("thread_chart.loaders.registry", fromlist=["registry"])
    assert Path(old_atlas.__file__).name == "atlas.py"


def test_identity_atlas_kg_x_is_thread_chart_x():
    import atlas_kg
    import atlas_kg.cli
    import atlas_kg.loaders
    import atlas_kg.templates
    import thread_chart
    import thread_chart.cli
    import thread_chart.loaders
    import thread_chart.templates

    assert atlas_kg.cli is thread_chart.cli
    assert atlas_kg.loaders is thread_chart.loaders
    assert atlas_kg.templates is thread_chart.templates
    assert atlas_kg.SCHEMA_VERSION is thread_chart.SCHEMA_VERSION
    assert atlas_kg.cli.main is thread_chart.cli.main


def test_python_m_atlas_kg_config():
    proc = subprocess.run(
        [sys.executable, "-m", "atlas_kg.config"],
        capture_output=True,
        text=True,
        env=_env(),
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "max_hops" in proc.stdout


def test_python_m_thread_chart_config():
    proc = subprocess.run(
        [sys.executable, "-m", "thread_chart.config"],
        capture_output=True,
        text=True,
        env=_env(),
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "max_hops" in proc.stdout
