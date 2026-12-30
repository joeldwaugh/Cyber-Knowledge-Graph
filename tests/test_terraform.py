"""Terraform static checks (fmt + validate). Never runs plan or apply. Skipped if terraform is absent."""
import os
import pathlib
import re
import shutil
import subprocess

import pytest

TF = shutil.which("terraform") or (str(pathlib.Path.home() / ".local/bin/terraform")
                                   if (pathlib.Path.home() / ".local/bin/terraform").exists() else None)
DIR = pathlib.Path(__file__).resolve().parents[1] / "infra" / "terraform"

pytestmark = pytest.mark.skipif(TF is None, reason="terraform not installed")


def _run(*args):
    return subprocess.run([TF, *args], cwd=DIR, capture_output=True, text=True,
                          env={**os.environ, "TF_IN_AUTOMATION": "1"})


def test_fmt():
    r = _run("fmt", "-check", "-recursive")
    assert r.returncode == 0, r.stdout + r.stderr


def test_validate():
    if not (DIR / ".terraform").exists():
        r = _run("init", "-backend=false", "-input=false")
        assert r.returncode == 0, r.stdout + r.stderr
    r = _run("validate", "-no-color")
    assert r.returncode == 0, r.stdout + r.stderr


def test_no_keys_and_local_auth_off():
    text = "\n".join(p.read_text() for p in DIR.glob("*.tf"))
    assert re.search(r"local_authentication_enabled\s*=\s*false", text)
    assert re.search(r"shared_access_key_enabled\s*=\s*false", text)
    assert re.search(r'default_action\s*=\s*"Deny"', text)
    assert "primary_key" not in text and "connection_strings" not in text
