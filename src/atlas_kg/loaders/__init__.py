"""Public framework loaders (T0) and crosswalk loaders (T1). Each loader reads ONLY the pinned
files fetched by tools/fetch_sources.py (official publisher sources, sources/sources.lock.yaml)
and returns schema-valid documents for one shelf or crosswalk partition. Writing and promotion
are separate steps (shelf.stage, promote.promote_change_set)."""
