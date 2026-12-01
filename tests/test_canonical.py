import datetime as dt
import uuid
from decimal import Decimal

import pytest

from tamperlog import CanonicalizationError, Redacted, canonical_json, decode, encode


def test_key_order_does_not_change_bytes():
    assert canonical_json({"b": 1, "a": {"y": 2, "x": 1}}) == canonical_json({"a": {"x": 1, "y": 2}, "b": 1})


def test_compact_and_utf8():
    assert canonical_json({"name": "Zoë", "n": [1, 2]}) == '{"n":[1,2],"name":"Zoë"}'.encode()


@pytest.mark.parametrize("value", [
    Decimal("1234.50"), dt.datetime(2026, 12, 1, 9, 30, tzinfo=dt.timezone.utc),
    dt.date(2026, 12, 1), dt.time(9, 30), uuid.UUID(int=7), b"\x00\xffraw",
    frozenset({3, 1, 2}), {"nested": [Decimal("0.01"), None, True]},
])
def test_roundtrip_preserves_types(value):
    assert decode(encode(value)) == value
    assert type(decode(encode(value))) is type(value)


def test_decimal_scale_is_preserved():
    assert canonical_json(Decimal("1.5")) != canonical_json(Decimal("1.50"))


def test_types_are_distinguished():
    assert len({canonical_json(v) for v in [1, 1.0, True, "1", Decimal("1")]}) == 5


def test_set_order_is_canonical():
    assert canonical_json({3, 1, 2}) == canonical_json({2, 3, 1})


def test_dollar_keys_cannot_spoof_type_tags():
    spoof = {"$t": "decimal", "v": "1"}
    assert decode(encode(spoof)) == spoof
    assert canonical_json(spoof) != canonical_json(Decimal("1"))
    assert decode(encode({"$$x": 1})) == {"$$x": 1}


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), Decimal("NaN"), {1: "int key"}, object()])
def test_rejects_values_without_canonical_form(bad):
    with pytest.raises(CanonicalizationError):
        encode(bad)


def test_rejects_cycles():
    a = []
    a.append(a)
    with pytest.raises(CanonicalizationError):
        encode(a)


def test_redacted_roundtrip():
    assert decode(encode(Redacted("abc"))) == Redacted("abc")


def test_unknown_tag_rejected():
    with pytest.raises(CanonicalizationError):
        decode({"$t": "martian", "v": "x"})
