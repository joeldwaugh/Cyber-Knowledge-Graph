"""Schema identifier compatibility for the Chartthread namespace move.

Readers accept both the canonical THREAD identifier and the previous placeholder.
New output uses the canonical identifier. Signed and stored records keep the
identifier they were written with.
"""
from __future__ import annotations

CHART_LEGACY_ID = "https://atlas-kg.example/schema"
CHART_LEGACY_PREFIX = "https://atlas-kg.example/schema/"
CHART_CANONICAL_ID = "https://joelwaugh.pages.dev/schemas/thread/v1/chart/schema"
CHART_CANONICAL_PREFIX = "https://joelwaugh.pages.dev/schemas/thread/v1/chart/schema/"

_CANONICAL: dict[str, str] = {
    CHART_LEGACY_ID: CHART_CANONICAL_ID,
    CHART_CANONICAL_ID: CHART_CANONICAL_ID,
    CHART_LEGACY_PREFIX: CHART_CANONICAL_PREFIX,
    CHART_CANONICAL_PREFIX: CHART_CANONICAL_PREFIX,
}


class SchemaIdError(ValueError):
    """A schema identifier is missing or not one of the accepted Chartthread values."""


def canonical_schema_id(identifier: str) -> str:
    """Return the canonical identifier for a current or legacy Chartthread value."""
    if identifier in _CANONICAL:
        return _CANONICAL[identifier]
    if identifier.startswith(CHART_LEGACY_PREFIX):
        return CHART_CANONICAL_PREFIX + identifier[len(CHART_LEGACY_PREFIX):]
    if identifier.startswith(CHART_CANONICAL_PREFIX):
        return identifier
    raise SchemaIdError(f"unrecognised schema identifier: {identifier}")


def schema_id_accepted(identifier: str | None, canonical: str = CHART_CANONICAL_ID) -> bool:
    if not identifier:
        return False
    try:
        return canonical_schema_id(identifier) == canonical_schema_id(canonical)
    except SchemaIdError:
        return False


def schema_prefix_accepted(prefix: str | None) -> bool:
    return schema_id_accepted(prefix, CHART_CANONICAL_PREFIX)


def require_schema_id(identifier: str | None, *, label: str) -> str:
    """Accept a current or legacy identifier. Do not rewrite the value."""
    if not schema_id_accepted(identifier):
        raise SchemaIdError(f"{label} {identifier!r} is not an accepted Chartthread schema identifier")
    return identifier  # type: ignore[return-value]


def require_schema_prefix(prefix: str | None, *, label: str = "prefixes.atlas") -> str:
    if not schema_prefix_accepted(prefix):
        raise SchemaIdError(f"{label} {prefix!r} is not an accepted Chartthread schema prefix")
    return prefix  # type: ignore[return-value]


def output_schema_id() -> str:
    """Identifier written on new output."""
    return CHART_CANONICAL_ID


def output_schema_prefix() -> str:
    """Prefix written on new output."""
    return CHART_CANONICAL_PREFIX


def accept_linkml_spec(spec: dict) -> dict:
    """Accept a LinkML spec whose id and atlas prefix are current or legacy."""
    require_schema_id(spec.get("id"), label="LinkML schema id")
    require_schema_prefix((spec.get("prefixes") or {}).get("atlas"))
    return spec


def accept_json_schema(schema: dict) -> dict:
    """Accept a JSON Schema whose $id is current or legacy."""
    require_schema_id(schema.get("$id"), label="JSON Schema $id")
    return schema
