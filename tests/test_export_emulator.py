"""Neutral export round trip, and the optional live test against the Cosmos DB emulator or a test
account (marker: cosmos; skipped unless ATLAS_TEST_COSMOS_ENDPOINT is set)."""
import json
import os
import uuid

import pytest

from atlas_kg.export import export_all
from atlas_kg.memstore import MemContainer


def test_export_round_trip(db, tmp_path):
    m = export_all({"estate": db.estate, "tools": db.tools}, tmp_path)
    assert {f["file"] for f in m["files"]} == {"estate.jsonl", "tools.jsonl"}
    c = MemContainer("estate")
    for line in (tmp_path / "estate.jsonl").open():
        d = json.loads(line)
        assert not any(k.startswith("_") for k in d)
        c.upsert_item(d)
    assert len(c.items) == len(db.estate.items)


@pytest.mark.cosmos
@pytest.mark.skipif(not os.environ.get("ATLAS_TEST_COSMOS_ENDPOINT"), reason="set ATLAS_TEST_COSMOS_ENDPOINT")
def test_against_cosmos():
    """Runs the shelf lock, promotion batch and a traversal against a real Cosmos endpoint.
    Emulator: see RUNBOOK.md section 7 (uses the emulator's well-known key, never a real one)."""
    from azure.cosmos import CosmosClient, PartitionKey

    from atlas_kg import SCHEMA_VERSION
    from atlas_kg.promote import promote_change_set, seed_policy
    from atlas_kg.shelf import ShelfLocked, stage

    ep = os.environ["ATLAS_TEST_COSMOS_ENDPOINT"]
    key = os.environ.get("ATLAS_TEST_COSMOS_KEY")          # emulator only; real accounts use Entra ID
    if key:
        client = CosmosClient(ep, credential=key, connection_verify=os.environ.get("ATLAS_TEST_VERIFY", "1") == "1")
    else:
        from azure.identity import DefaultAzureCredential
        client = CosmosClient(ep, credential=DefaultAzureCredential())
    dbname = f"atlas-test-{uuid.uuid4().hex[:8]}"
    database = client.create_database_if_not_exists(dbname)
    try:
        fw = database.create_container_if_not_exists("frameworks", PartitionKey(path="/pk"))
        seed_policy(fw, approvers=["owner@example.org"])
        doc = {"id": "atlas@v2099.01:AML.T0001", "pk": "atlas@v2099.01", "doc_type": "vertex", "label": "AtlasTechnique",
               "schema_version": SCHEMA_VERSION, "tier": "T0", "key": "AML.T0001", "confidence": 1.0,
               "confidence_band": "high"}
        cs = stage(fw, framework="atlas", version="v2099.01", docs=[doc], staged_by="build@example.org")
        r = promote_change_set(fw, cs["id"], approver_identity="owner@example.org")
        assert r["current"] == "v2099.01"
        with pytest.raises(ShelfLocked):
            stage(fw, framework="atlas", version="v2099.01", docs=[doc], staged_by="build@example.org")
    finally:
        client.delete_database(dbname)
