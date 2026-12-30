"""Chartthread schema identifier: dual-id read, canonical new output, frozen Terraform URLs."""
from __future__ import annotations

import copy
import json

import pytest
import yaml
from jsonschema import Draft202012Validator

from atlas_kg.schema_ids import (
    CHART_CANONICAL_ID,
    CHART_CANONICAL_PREFIX,
    CHART_LEGACY_ID,
    CHART_LEGACY_PREFIX,
    SchemaIdError,
    accept_json_schema,
    accept_linkml_spec,
    canonical_schema_id,
    output_schema_id,
    output_schema_prefix,
    schema_id_accepted,
    schema_prefix_accepted,
)
from atlas_kg.schema_rules import SchemaViolation, json_schema, spec, validate_doc

from conftest import EX, ROOT


def _example_vertex() -> dict:
    docs = json.loads((EX / "estate-example.json").read_text())["documents"]
    return next(d for d in docs if d["doc_type"] == "vertex")


def _validate_against(schema: dict, doc: dict) -> None:
    accept_json_schema(schema)
    name = doc["label"] if doc.get("doc_type") == "vertex" else {
        "edge": "Edge", "pointer": "FrameworkPointer", "shelf": "ShelfManifest",
        "change_set": "ChangeSet", "approval": "Approval",
    }.get(doc.get("doc_type"), "")
    sub = {"$schema": schema.get("$schema"), "$defs": schema["$defs"], "$ref": f"#/$defs/{name}"}
    Draft202012Validator(sub).validate(doc)


def test_packaged_schema_uses_canonical_identifier():
    assert spec()["id"] == CHART_CANONICAL_ID == output_schema_id()
    assert spec()["prefixes"]["atlas"] == CHART_CANONICAL_PREFIX == output_schema_prefix()
    assert json_schema()["$id"] == CHART_CANONICAL_ID
    source = yaml.safe_load((ROOT / "schema" / "atlas-schema.yaml").read_text())
    assert source["id"] == CHART_CANONICAL_ID
    assert source["prefixes"]["atlas"] == CHART_CANONICAL_PREFIX
    generated = json.loads((ROOT / "generated" / "atlas-schema.json").read_text())
    assert generated["$id"] == CHART_CANONICAL_ID
    packaged_yaml = yaml.safe_load((ROOT / "src" / "thread_chart" / "schema_data" / "atlas-schema.yaml").read_text())
    packaged_json = json.loads((ROOT / "src" / "thread_chart" / "schema_data" / "atlas-schema.json").read_text())
    assert packaged_yaml["id"] == CHART_CANONICAL_ID
    assert packaged_yaml["prefixes"]["atlas"] == CHART_CANONICAL_PREFIX
    assert packaged_json["$id"] == CHART_CANONICAL_ID


@pytest.mark.parametrize(
    "identifier,canonical",
    [
        (CHART_LEGACY_ID, CHART_CANONICAL_ID),
        (CHART_CANONICAL_ID, CHART_CANONICAL_ID),
        (CHART_LEGACY_PREFIX, CHART_CANONICAL_PREFIX),
        (CHART_CANONICAL_PREFIX, CHART_CANONICAL_PREFIX),
        (CHART_LEGACY_PREFIX + "Tool", CHART_CANONICAL_PREFIX + "Tool"),
        (CHART_CANONICAL_PREFIX + "Tool", CHART_CANONICAL_PREFIX + "Tool"),
    ],
)
def test_old_and_new_identifiers_resolve(identifier, canonical):
    assert canonical_schema_id(identifier) == canonical
    if identifier in {CHART_LEGACY_PREFIX, CHART_CANONICAL_PREFIX}:
        assert schema_prefix_accepted(identifier)
    elif identifier in {CHART_LEGACY_ID, CHART_CANONICAL_ID}:
        assert schema_id_accepted(identifier)


def test_old_id_schema_still_loads_and_validates():
    vertex = _example_vertex()
    legacy_spec = copy.deepcopy(spec())
    legacy_spec["id"] = CHART_LEGACY_ID
    legacy_spec["prefixes"]["atlas"] = CHART_LEGACY_PREFIX
    loaded = accept_linkml_spec(legacy_spec)
    assert loaded["id"] == CHART_LEGACY_ID
    assert loaded["prefixes"]["atlas"] == CHART_LEGACY_PREFIX

    legacy_json = copy.deepcopy(json_schema())
    legacy_json["$id"] = CHART_LEGACY_ID
    _validate_against(legacy_json, vertex)
    validate_doc(vertex)


def test_new_id_schema_loads_and_validates():
    vertex = _example_vertex()
    accept_linkml_spec(spec())
    _validate_against(json_schema(), vertex)
    validate_doc(vertex)


def test_unknown_schema_identifier_is_rejected():
    bad_spec = copy.deepcopy(spec())
    bad_spec["id"] = "https://example.invalid/schemas/chart"
    with pytest.raises(SchemaIdError, match="not an accepted"):
        accept_linkml_spec(bad_spec)

    bad_json = copy.deepcopy(json_schema())
    bad_json["$id"] = "https://example.invalid/schemas/chart"
    with pytest.raises(SchemaIdError, match="not an accepted"):
        accept_json_schema(bad_json)

    with pytest.raises(SchemaViolation):
        validate_doc({**_example_vertex(), "unexpected_field": 1})


def test_rbac_placeholder_urls_are_unchanged():
    text = (ROOT / "infra" / "terraform" / "rbac.tf").read_text()
    assert 'https://atlas-kg.example/roles/' in text
    assert 'https://atlas-kg.example/assignments/' in text
    assert CHART_CANONICAL_ID not in text
