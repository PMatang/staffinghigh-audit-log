from decimal import Decimal

import pytest

from tamperlog import MISSING, DiffError, DiffOptions, FieldChange, Redacted, apply_changes, diff, render_path


def changes(before, after, **opts):
    fp = (lambda v: f"fp({v})") if opts.get("redact") else None
    return {(c.path_str, c.op, repr(c.old), repr(c.new)) for c in diff(before, after, DiffOptions(**opts), fp)}


def test_no_change_is_empty():
    rec = {"a": 1, "b": {"c": [1, 2]}}
    assert diff(rec, {"a": 1, "b": {"c": [1, 2]}}) == []


def test_scalar_change_add_remove():
    out = changes({"a": 1, "b": 2}, {"a": 9, "c": 3})
    assert out == {("a", "change", "1", "9"), ("b", "remove", "2", "<missing>"),
                   ("c", "add", "<missing>", "3")}


def test_nested_dict_paths():
    d = diff({"address": {"city": "Pune", "pin": "411001"}}, {"address": {"city": "Mumbai", "pin": "411001"}})
    assert d == [FieldChange(("address", "city"), "change", "Pune", "Mumbai")]
    assert d[0].path_str == "address.city"


def test_none_is_a_value_not_absence():
    assert changes({"a": None}, {}) == {("a", "remove", "None", "<missing>")}
    assert changes({"a": None}, {"a": 0}) == {("a", "change", "None", "0")}


@pytest.mark.parametrize("old,new", [(True, 1), (1, 1.0), (Decimal("1.5"), Decimal("1.50")), ("5", 5)])
def test_type_strict_comparison(old, new):
    assert len(diff({"x": old}, {"x": new})) == 1


def test_type_change_dict_to_scalar_is_single_change():
    assert changes({"a": {"b": 1}}, {"a": "flat"}) == {("a", "change", "{'b': 1}", "'flat'")}


def test_positional_list_diff():
    out = changes({"s": [1, 2, 3]}, {"s": [1, 5]})
    assert out == {("s[1]", "change", "2", "5"), ("s[2]", "remove", "3", "<missing>")}


def test_keyed_list_insert_in_middle_is_one_add():
    before = {"a": [{"id": "x", "v": 1}, {"id": "z", "v": 3}]}
    after = {"a": [{"id": "x", "v": 1}, {"id": "y", "v": 2}, {"id": "z", "v": 3}]}
    d = diff(before, after, DiffOptions(list_keys={"a": "id"}))
    assert [(c.path_str, c.op) for c in d] == [("a[id=y]", "add")]
    assert len(diff(before, after)) == 3  # positional diff is noisier (2 changes + 1 add)


def test_keyed_list_nested_change_and_remove():
    before = {"a": [{"id": 1, "rate": 10}, {"id": 2, "rate": 20}]}
    after = {"a": [{"id": 1, "rate": 11}]}
    d = diff(before, after, DiffOptions(list_keys={"a": "id"}))
    assert [(c.path_str, c.op) for c in d] == [("a[id=1].rate", "change"), ("a[id=2]", "remove")]


def test_keyed_list_duplicate_identity_falls_back_to_atomic():
    before = {"a": [{"id": 1}, {"id": 1}]}
    after = {"a": [{"id": 1}]}
    d = diff(before, after, DiffOptions(list_keys={"a": "id"}))
    assert [(c.path_str, c.op) for c in d] == [("a", "change")]


def test_create_and_delete_report_each_field():
    rec = {"a": 1, "b": 2}
    assert {c.op for c in diff(None, rec)} == {"add"} and len(diff(None, rec)) == 2
    assert {c.op for c in diff(rec, None)} == {"remove"} and len(diff(rec, None)) == 2
    assert diff(None, None) == []


def test_ignore_patterns_including_wildcards():
    before = {"updated_at": 1, "items": [{"etag": "a", "v": 1}]}
    after = {"updated_at": 2, "items": [{"etag": "b", "v": 1}]}
    assert diff(before, after, DiffOptions(ignore=["updated_at", "items.*.etag"])) == []


def test_ignore_strips_nested_fields_from_added_subtree():
    d = diff(None, {"meta": {"etag": "x", "v": 1}}, DiffOptions(ignore=["meta.etag"]))
    assert d[0].new == {"v": 1}


def test_redaction_on_change_and_inside_added_subtree():
    opts = DiffOptions(redact=["ssn", "bank.account_number"])
    fp = lambda v: f"fp:{v}"  # noqa: E731
    d = diff({"ssn": "111"}, {"ssn": "222"}, opts, fp)
    assert d == [FieldChange(("ssn",), "change", Redacted("fp:111"), Redacted("fp:222"))]
    d = diff(None, {"bank": {"account_number": "999", "name": "HDFC"}}, opts, fp)
    assert d[0].new == {"account_number": Redacted("fp:999"), "name": "HDFC"}


def test_double_star_redacts_anywhere():
    d = diff(None, {"a": {"b": {"ssn": "1"}}}, DiffOptions(redact=["**.ssn"]), lambda v: "h")
    assert d[0].new == {"b": {"ssn": Redacted("h")}}


def test_redaction_requires_fingerprint():
    with pytest.raises(DiffError):
        diff({}, {"ssn": 1}, DiffOptions(redact=["ssn"]))


def test_keys_with_dots_are_unambiguous():
    d = diff({"a.b": 1, "a": {"b": 1}}, {"a.b": 2, "a": {"b": 1}})
    assert d[0].path == ("a.b",)


def test_cycle_detected():
    a: dict = {}
    a["self"] = a
    b: dict = {}
    b["self"] = b
    with pytest.raises(DiffError):
        diff(a, b)


def test_depth_limit():
    deep_a = deep_b = None
    deep_a, deep_b = {"v": 1}, {"v": 2}
    for _ in range(80):
        deep_a, deep_b = {"n": deep_a}, {"n": deep_b}
    with pytest.raises(DiffError):
        diff(deep_a, deep_b)


def test_invalid_pattern():
    with pytest.raises(DiffError):
        DiffOptions(ignore=["a..b"])


def test_render_path():
    assert render_path(("rates", {"id": "R-7"}, "amount")) == "rates[id=R-7].amount"
    assert render_path(("skills", 2)) == "skills[2]"
    assert render_path(()) == "<root>"


@pytest.mark.parametrize("before,after,opts", [
    ({"a": 1, "s": [1, 2, 3, 4]}, {"a": 2, "s": [9], "n": {"x": 1}}, {}),
    ({"s": [1]}, {"s": [1, 2, 3]}, {}),
    ({"l": [{"id": 1, "v": 1}, {"id": 2, "v": 2}]}, {"l": [{"id": 3, "v": 3}, {"id": 1, "v": 5}]},
     {"list_keys": {"l": "id"}}),
    (None, {"a": {"b": [1, {"c": 2}]}}, {}),
])
def test_apply_changes_reproduces_after(before, after, opts):
    d = diff(before, after, DiffOptions(**opts))
    rebuilt = apply_changes(before, d)
    if opts.get("list_keys"):  # keyed lists rebuild by identity, not order
        rebuilt["l"].sort(key=lambda i: i["id"]), after["l"].sort(key=lambda i: i["id"])
    assert rebuilt == after


def test_missing_sentinel_is_falsy_and_repr():
    assert not MISSING and repr(MISSING) == "<missing>"
