"""The thin store module (DESIGN 3.6). Every Cosmos call the templates make goes through here, so a
move to another store means rewriting this file, not the templates or the schema.

Auth: Microsoft Entra ID via DefaultAzureCredential (managed identity in Azure). Key auth is
disabled on the account (disableLocalAuth), so there is no key path in this code.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator, Sequence

from .config import get_config

# Batch sizes are configurable (config.py: store.frontier_chunk, store.read_chunk; built-in 50 and 100).


class BudgetExceeded(Exception):
    pass


class DeadlineExceeded(Exception):
    pass


@dataclass
class Budget:
    """RU budget for one answer, summed from x-ms-request-charge (OWASP API4 / LLM10)."""
    limit: float
    used: float = 0.0
    deadline: float | None = None  # time.monotonic() value

    def hook(self, headers: dict, _result: Any = None) -> None:
        self.used += float((headers or {}).get("x-ms-request-charge", 0) or 0)
        if self.used > self.limit:
            raise BudgetExceeded(f"RU budget {self.limit:.0f} exceeded ({self.used:.0f})")
        if self.deadline is not None:
            import time
            if time.monotonic() > self.deadline:
                raise DeadlineExceeded("time limit reached")


@dataclass
class Containers:
    frameworks: Any = None
    tools: Any = None
    estate: Any = None  # None when this deployment has no estate role (framework-only agents)
    leases: Any = None  # change-feed continuation tokens (mirror job only)
    database: str = "atlas"
    extra: dict = field(default_factory=dict)


def connect(endpoint: str | None = None, database: str | None = None, *, estate: bool | None = None,
            leases: bool = False, credential=None) -> Containers:
    """Open the containers with an Entra credential. Never uses account keys."""
    from azure.cosmos import CosmosClient
    from azure.identity import DefaultAzureCredential

    endpoint = endpoint or os.environ["ATLAS_COSMOS_ENDPOINT"]
    database = database or os.environ.get("ATLAS_COSMOS_DATABASE", "atlas")
    if estate is None:
        estate = os.environ.get("ATLAS_ENABLE_ESTATE", "false").lower() == "true"
    client = CosmosClient(endpoint, credential=credential or DefaultAzureCredential(),
                          user_agent_suffix="atlas-kg/0.1.0")
    db = client.get_database_client(database)
    return Containers(frameworks=db.get_container_client("frameworks"),
                      tools=db.get_container_client("tools"),
                      estate=db.get_container_client("estate") if estate else None,
                      leases=db.get_container_client("leases") if leases else None,
                      database=database)


def _chunks(seq: Sequence, n: int) -> Iterator[Sequence]:
    for i in range(0, len(seq), n):
        yield seq[i:i + n]


EDGE_FIELDS = ("c.id, c.src, c.src_pk, c.dst, c.dst_pk, c.dst_label, c.dst_name, c.dst_is_hub, c.dst_container, "
               "c.label, c.via, c.dep_type, c.confidence, c.confidence_band, c.props, c.valid_from, c.valid_to")


def out_edges(container, src_pks: Sequence[str], labels: Sequence[str], *, as_of: str, bands: Sequence[str],
              budget: Budget, extra: str = "", extra_params: Iterable[dict] = ()) -> Iterator[dict]:
    """Current out-edges stored in the given partitions. One parameterized query per chunk.
    One partition -> single-partition query. Several -> c.pk IN (...)."""
    extra_params = list(extra_params)
    pks = list(dict.fromkeys(src_pks))
    for chunk in _chunks(pks, int(get_config().store["frontier_chunk"])):
        names = [f"@p{i}" for i in range(len(chunk))]
        sql = (f"SELECT {EDGE_FIELDS} FROM c WHERE c.doc_type = 'edge' "
               "AND ARRAY_CONTAINS(@labels, c.label) "
               "AND c.valid_from <= @as_of AND c.valid_to > @as_of "
               "AND ARRAY_CONTAINS(@bands, c.confidence_band) "
               + ("AND c.pk = @p0 " if len(chunk) == 1 else f"AND c.pk IN ({', '.join(names)}) ")
               + extra)
        params = [{"name": n, "value": v} for n, v in zip(names, chunk)]
        params += [{"name": "@labels", "value": list(labels)}, {"name": "@as_of", "value": as_of},
                   {"name": "@bands", "value": list(bands)}] + extra_params
        kw = {"partition_key": chunk[0]} if len(chunk) == 1 else {"enable_cross_partition_query": True}
        yield from container.query_items(sql, parameters=params, response_hook=budget.hook, **kw)


def read_vertices(container, keys: Iterable[tuple[str, str]], budget: Budget) -> dict[str, dict]:
    """Bulk point reads (id, pk) -> {id: doc}; ~1 RU per 1 KB item."""
    out: dict[str, dict] = {}
    keys = list(dict.fromkeys(keys))
    for chunk in _chunks(keys, int(get_config().store["read_chunk"])):
        items = container.read_items(items=list(chunk))
        budget.hook(items.get_response_headers(), items)
        out.update({d["id"]: d for d in items})
    return out


def query(container, sql: str, params: dict[str, Any], budget: Budget, *, partition_key: str | None = None) -> list[dict]:
    """Parameterized query. Values are always passed as @parameters, never string-built."""
    p = [{"name": k if k.startswith("@") else f"@{k}", "value": v} for k, v in params.items()]
    kw = {"partition_key": partition_key} if partition_key is not None else {"enable_cross_partition_query": True}
    return list(container.query_items(sql, parameters=p, response_hook=budget.hook, **kw))


def execute_batch(container, ops: list, partition_key: str):
    """Transactional batch within one logical partition (<= 100 ops, 2 MB, 5 s)."""
    if len(ops) > 100:
        raise ValueError("a transactional batch holds at most 100 operations")
    return container.execute_item_batch(batch_operations=ops, partition_key=partition_key)
