"""The LinkML spec is the single source of truth: generated artifacts are fresh, examples validate,
every label / path the code uses exists in the spec, and filtered paths are indexed."""
import importlib.util
import json
import pathlib
import subprocess
import sys

import pytest

from atlas_kg import mirror, schema_rules, traverse
from atlas_kg.schema_rules import SchemaViolation, validate_doc

from conftest import EX, ROOT


def test_generated_artifacts_are_fresh():
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "gen_artifacts.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_linkml_lint_has_no_errors():
    lint = pathlib.Path(sys.executable).parent / "linkml-lint"
    if not lint.exists():
        pytest.skip("linkml not installed (pip install -e .[dev])")
    r = subprocess.run([str(lint), "--ignore-warnings", str(ROOT / "schema" / "atlas-schema.yaml")],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_pydantic_models_import_and_validate():
    spec = importlib.util.spec_from_file_location("atlas_models", ROOT / "generated" / "atlas_models.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    doc = json.loads((EX / "estate-example.json").read_text())["documents"][0]
    obj = m.Compute(**{k: v for k, v in doc.items()})
    assert obj.confidence_band.value == "high" if hasattr(obj.confidence_band, "value") else obj.confidence_band == "high"


@pytest.mark.parametrize("name", ["estate-example.json", "tools-example.json"])
def test_examples_validate_and_are_labelled(name):
    data = json.loads((EX / name).read_text())
    assert data["_notice"].startswith("SYNTHETIC EXAMPLE DATA")
    for d in data["documents"]:
        validate_doc(d)


def test_rule_checks():
    good = json.loads((EX / "estate-example.json").read_text())["documents"]
    v = next(d for d in good if d["doc_type"] == "vertex")
    with pytest.raises(SchemaViolation, match="pk = id"):
        validate_doc({**v, "pk": "other"})
    with pytest.raises(SchemaViolation):
        validate_doc({k: x for k, x in v.items() if k != "confidence_band"})   # band required everywhere
    e = next(d for d in good if d["doc_type"] == "edge")
    with pytest.raises(SchemaViolation, match="derived-only"):
        validate_doc({**e, "label": "impacts"})
    with pytest.raises(SchemaViolation, match="may not point"):
        validate_doc({**e, "label": "member_of", "dst_label": "Compute"})
    with pytest.raises(SchemaViolation, match="credential"):
        validate_doc({**v, "sor_url": "https://x.example/?password=hunter2"})
    with pytest.raises(SchemaViolation):
        validate_doc({**v, "unexpected_field": 1})                              # closed schema


def test_spec_usage_matches_code():
    rules = schema_rules.edge_rules()
    assert traverse.USES_EDGE_LABELS <= set(rules), traverse.USES_EDGE_LABELS - set(rules)
    for c, paths in traverse.USES_FILTER_PATHS.items():
        idx = set(schema_rules.indexed_paths(c))
        assert paths <= idx, (c, paths - idx)
    for label, r in rules.items():
        if r.mirror:
            assert r.mirror in rules and rules[r.mirror].derived, label
        for cls in (r.domain | r.range) - {"*"}:
            assert cls in schema_rules.vertex_labels(), (label, cls)
    assert mirror.COPY_FIELDS


def test_index_policies_exclude_everything_else():
    for c in ("frameworks", "tools", "estate"):
        p = json.loads((ROOT / "infra" / "terraform" / "generated" / f"index-policy-{c}.json").read_text())
        assert {"path": "/*"} in p["excludedPaths"] and {"path": "/pk/?"} in p["includedPaths"]
