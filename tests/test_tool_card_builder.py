"""Tool card builder and validator (atlas-tool-card)."""
import json
import pathlib

import pytest

from atlas_kg import tool_card_builder as B

ROOT = pathlib.Path(__file__).resolve().parents[1]

GOOD = """
card:
  id: tool:example:signin-logs
  domain: identity
  tool_name: example.signins.list
  status: candidate
  answers: [who signed in where and when]
  call_template: '{"user": "<user id>"}'
  valid_from: "2026-12-20"
links:
  - {label: emits, target: "ocsf@1.9.0:class:3002"}
  - {label: detects, target: "attack-ent@v20.0:T1078", how: sign-in events}
  - {label: tool_implements, target: "d3fend@1.6.0:D3-NTA"}
"""


def write(tmp_path, text, name="card.yaml"):
    p = tmp_path / name
    p.write_text(text)
    return p


def test_init_writes_valid_starter(tmp_path):
    out = tmp_path / "starter.yaml"
    assert B.main(["init", "--out", str(out), "--id", "tool:example:x", "--domain", "network"]) == 0
    assert B.main(["init", "--out", str(out)]) == 2          # refuses to overwrite
    rep = B.check_file(out, shelves="skip")
    assert rep.ok and len(rep.documents) == 4
    assert rep.documents[0]["pk"] == "tools:network"


def test_compile_fills_envelope_and_edges():
    import yaml
    docs = B.compile_card(yaml.safe_load(GOOD))
    card = docs[0]
    assert card["pk"] == "tools:identity" and card["label"] == "Tool" and card["tier"] == "T2"
    assert card["valid_to"] == "9999-12-31" and card["key"] == "example:signin-logs"
    labels = [d["label"] for d in docs[1:]]
    assert labels == ["emits", "tool_detects", "tool_implements"]
    assert docs[1]["dst_label"] == "OcsfClass" and docs[2]["dst_label"] == "AttackTechnique"
    assert docs[2]["props"] == {"how": "sign-in events"}
    assert all(d["pk"] == d["src_pk"] == "tools:identity" for d in docs[1:])
    rep = B.validate_documents(docs, shelves="skip")
    assert rep.ok, rep.errors


def test_compile_is_deterministic_and_round_trips(tmp_path):
    src = write(tmp_path, GOOD)
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    assert B.main(["compile", str(src), "--out", str(a), "--shelves", "skip"]) == 0
    assert B.main(["compile", str(a), "--out", str(b), "--shelves", "skip"]) == 0
    assert json.loads(a.read_text())["documents"] == json.loads(b.read_text())["documents"]
    assert B.main(["validate", str(b), "--shelves", "skip"]) == 0


def test_multiple_cards_in_one_file(tmp_path):
    text = "cards:\n  - card: {id: 'tool:example:a', domain: cloud, answers: [x]}\n" \
           "  - card: {id: 'tool:example:b', domain: cloud, answers: [y]}\n"
    docs = B.compile_card(B.load_file(write(tmp_path, text)))
    assert [d["id"] for d in docs] == ["tool:example:a", "tool:example:b"]


def test_synthetic_example_validates():
    rep = B.check_file(ROOT / "examples" / "synthetic" / "tools-example.json", shelves="skip")
    assert rep.ok, rep.errors


def test_guide_example_validates(tmp_path):
    import re
    guide = (ROOT / "docs" / "TOOL-CARD-AUTHORING.md").read_text()
    fence = chr(96) * 3
    block = re.findall(fence + r"yaml\n(.*?)" + fence, guide, re.S)[0]
    rep = B.check_file(write(tmp_path, block), shelves="skip")
    assert rep.ok, rep.errors


@pytest.mark.parametrize("bad, needle", [
    (GOOD.replace("domain: identity", "domain: Bad Domain"), "pk"),
    (GOOD.replace("status: candidate", "status: maybe"), "status"),
    (GOOD.replace("call_template: '{\"user\": \"<user id>\"}'", "call_template: 'password=hunter2example'"), "credential"),
    (GOOD.replace("label: emits", "label: runs_on"), "not one of"),
    (GOOD.replace("answers: [who signed in where and when]", "colour: blue"), "colour"),
    ("links: []\n", "card"),
])
def test_invalid_cards_fail(tmp_path, bad, needle, capsys):
    p = write(tmp_path, bad)
    assert B.main(["validate", str(p), "--shelves", "skip"]) == 1
    assert needle in capsys.readouterr().err


def test_compile_refuses_invalid(tmp_path):
    p = write(tmp_path, GOOD.replace("status: candidate", "status: maybe"))
    out = tmp_path / "o.json"
    assert B.main(["compile", str(p), "--out", str(out), "--shelves", "skip"]) == 1
    assert not out.exists()


def test_unpinned_shelf_is_an_error(tmp_path):
    p = write(tmp_path, GOOD.replace("attack-ent@v20.0:T1078", "attack-ent@v1.0:T1078"))
    assert B.check_file(p, shelves="skip").ok
    rep = B.check_file(p, shelves="auto")
    assert any("not a pinned shelf" in e for e in rep.errors)


def test_missing_shelf_files_warn_or_fail(tmp_path, monkeypatch):
    def missing(self, shelf):
        self._why[shelf] = "not downloaded"
        return None
    monkeypatch.setattr(B.ShelfIndex, "ids", missing)
    p = write(tmp_path, GOOD)
    rep = B.check_file(p, shelves="auto")
    assert rep.ok and len(rep.warnings) == 3
    rep = B.check_file(p, shelves="require")
    assert not rep.ok and len(rep.errors) == 3
    assert B.main(["validate", str(p), "--strict"]) == 1


def test_shelf_membership_checked_when_available(tmp_path, monkeypatch):
    known = {"ocsf@1.9.0": {"ocsf@1.9.0:class:3002"}, "attack-ent@v20.0": {"attack-ent@v20.0:T1078"},
             "d3fend@1.6.0": {"d3fend@1.6.0:D3-NTA"}}
    monkeypatch.setattr(B.ShelfIndex, "ids", lambda self, shelf: known.get(shelf, set()))
    assert B.check_file(write(tmp_path, GOOD)).ok
    rep = B.check_file(write(tmp_path, GOOD.replace("T1078", "T9999"), "bad.yaml"))
    assert any("does not exist on pinned shelf attack-ent@v20.0" in e for e in rep.errors)
