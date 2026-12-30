"""RFC 8785 canonicalization for shelf manifests."""
import math
import struct

import pytest
import rfc8785

from atlas_kg import SCHEMA_VERSION
from atlas_kg.ids import canonical, manifest_sha256
from atlas_kg.schema_rules import SchemaViolation


def tech(**kw):
    doc = {"id": "attack-ent@v19.2:T1", "pk": "attack-ent@v19.2", "doc_type": "vertex",
           "label": "AttackTechnique", "schema_version": SCHEMA_VERSION, "tier": "T0",
           "key": "T1", "name": "T1", "confidence": 1.0, "confidence_band": "high",
           "confidence_model": "publisher@1.0"}
    doc.update(kw)
    return doc


def ieee(hex_bits: str) -> float:
    return struct.unpack(">d", bytes.fromhex(hex_bits))[0]


# RFC 8785 Appendix B: IEEE 754 bits and the required JSON number serialization.
RFC8785_NUMBERS = [
    ("0000000000000000", b"0"),
    ("8000000000000000", b"0"),
    ("0000000000000001", b"5e-324"),
    ("8000000000000001", b"-5e-324"),
    ("7fefffffffffffff", b"1.7976931348623157e+308"),
    ("ffefffffffffffff", b"-1.7976931348623157e+308"),
    ("3eb0c6f7a0b5ed8d", b"0.000001"),
    ("41b3de4355555555", b"333333333.3333333"),
    ("becbf647612f3696", b"-0.0000033333333333333333"),
]


@pytest.mark.parametrize("hex_bits,expected", RFC8785_NUMBERS)
def test_rfc8785_appendix_b_number_vectors(hex_bits, expected):
    assert rfc8785.dumps(ieee(hex_bits)) == expected


def test_minus_zero_and_zero_canonicalize_identically():
    assert canonical(tech(confidence=-0.0)) == canonical(tech(confidence=0))
    assert canonical(tech(confidence=-0.0)) == canonical(tech(confidence=0.0))


def test_schema_integer_rejects_nonintegral_float_before_hash():
    with pytest.raises(SchemaViolation, match="corroboration"):
        canonical(tech(corroboration=1.5))
    with pytest.raises(SchemaViolation, match="corroboration"):
        manifest_sha256([tech(corroboration=1.5)])


@pytest.mark.parametrize("bad", [math.nan, math.inf, -math.inf])
def test_nan_and_infinity_are_rejected(bad):
    with pytest.raises(ValueError, match="non-finite|cannot canonicalize"):
        canonical(tech(confidence=bad))
