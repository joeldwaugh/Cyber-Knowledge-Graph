"""Chartthread knowledge graph (Cosmos DB for NoSQL, vertex + edge documents).

No organisation data ships with this package. Public framework data is downloaded from the
publishers by tools/fetch_sources.py. Estate and tool data load only inside the organisation.
"""
from thread_chart._alias import install

install()

SCHEMA_VERSION = "schema@3.1.0"
LOADER_VERSION = "atlas-kg/0.1.0"
