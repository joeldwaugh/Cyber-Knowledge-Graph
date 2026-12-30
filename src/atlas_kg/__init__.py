"""Compatibility alias for :mod:`thread_chart`.

Importing ``atlas_kg`` installs a meta-path finder so ``atlas_kg.x`` and
``thread_chart.x`` are the same module object. The implementation lives in
``thread_chart``.
"""
from __future__ import annotations

from thread_chart._alias import install

install()

from thread_chart import LOADER_VERSION, SCHEMA_VERSION  # noqa: E402

__all__ = ["LOADER_VERSION", "SCHEMA_VERSION"]
