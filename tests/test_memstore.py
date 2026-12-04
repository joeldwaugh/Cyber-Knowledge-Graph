"""The in-memory stand-in must behave like Cosmos where the code relies on it."""
import pytest
from azure.cosmos.exceptions import CosmosAccessConditionFailedError, CosmosBatchOperationError

from atlas_kg.memstore import MemContainer


@pytest.fixture()
def c():
    m = MemContainer("t")
    for i, (lbl, conf) in enumerate([("a", 0.9), ("b", 0.2), ("a", 0.5)]):
        m.upsert_item({"id": f"d{i}", "pk": "p1" if i < 2 else "p2", "label": lbl, "confidence": conf,
                       "tags": ["x"] if i == 0 else [], "props": {"k": i}})
    return m


def test_sql_subset(c):
    q = lambda s, p=None, pk=None: c.query_items(s, parameters=p, partition_key=pk)  # noqa: E731
    assert len(q("SELECT * FROM c WHERE c.label = 'a'")) == 2
    assert len(q("SELECT * FROM c WHERE c.label = 'a'", pk="p1")) == 1
    assert [r["id"] for r in q("SELECT c.id FROM c WHERE ARRAY_CONTAINS(@l, c.label) AND c.confidence >= 0.5",
                               [{"name": "@l", "value": ["a"]}])] == ["d0", "d2"]
    assert len(q("SELECT * FROM c WHERE NOT IS_DEFINED(c.missing)")) == 3
    assert len(q("SELECT * FROM c WHERE c.missing != 'x'")) == 0        # undefined never matches
    assert len(q("SELECT * FROM c WHERE c.props.k = 1 OR c.pk IN ('p2')")) == 2
    assert q("SELECT VALUE c.id FROM c WHERE ARRAY_CONTAINS(c.tags, 'x')") == ["d0"]
    assert len(q("SELECT TOP 1 * FROM c")) == 1


def test_patch_filter_and_etag(c):
    with pytest.raises(CosmosAccessConditionFailedError):
        c.patch_item("d0", "p1", [{"op": "set", "path": "/x", "value": 1}], filter_predicate="FROM c WHERE c.label = 'b'")
    d = c.read_item("d0", "p1")
    from azure.core import MatchConditions
    c.replace_item("d0", {**d, "x": 1}, etag=d["_etag"], match_condition=MatchConditions.IfNotModified)
    with pytest.raises(CosmosAccessConditionFailedError):
        c.replace_item("d0", {**d, "x": 2}, etag=d["_etag"], match_condition=MatchConditions.IfNotModified)


def test_batch_is_atomic(c):
    with pytest.raises(CosmosBatchOperationError) as e:
        c.execute_item_batch([("upsert", ({"id": "n1", "pk": "p1"},)), ("create", ({"id": "d0", "pk": "p1"},))], "p1")
    assert e.value.error_index == 1
    assert ("p1", "n1") not in c.items
