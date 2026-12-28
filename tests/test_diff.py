"""Tests for recursive RFC 6901 JSON-tree diff engine."""

from __future__ import annotations

import pytest

from config_drift_detector.diff import DriftRecord, diff_configs
from config_drift_detector.model import InputError


def test_diff_no_changes_with_reordered_keys() -> None:
    baseline = {"b": 2, "a": {"y": True, "x": [1, 2]}}
    snapshot = {"a": {"x": [1, 2], "y": True}, "b": 2}
    assert diff_configs(baseline, snapshot) == []


def test_diff_rfc6901_escaping_and_sorting() -> None:
    baseline = {"a/b": 1, "m~n": "old", "k~1/z": "v1"}
    snapshot = {"a/b": 2, "m~n": "new", "k~1/z": "v2"}
    records = diff_configs(baseline, snapshot)
    assert records == [
        DriftRecord("/a~1b", "changed", 1, 2),
        DriftRecord("/k~01~1z", "changed", "v1", "v2"),
        DriftRecord("/m~0n", "changed", "old", "new"),
    ]


def test_diff_added_removed_and_changed() -> None:
    baseline = {"keep": 1, "drop": "bye", "change": "old"}
    snapshot = {"keep": 1, "add": "hi", "change": "new"}
    records = diff_configs(baseline, snapshot)
    assert records == [
        DriftRecord("/add", "added", None, "hi"),
        DriftRecord("/change", "changed", "old", "new"),
        DriftRecord("/drop", "removed", "bye", None),
    ]


def test_diff_distinguishes_removed_from_changed_to_null() -> None:
    baseline = {"a": "x", "b": "y"}
    snapshot = {"a": None}
    records = diff_configs(baseline, snapshot)
    assert records == [
        DriftRecord("/a", "changed", "x", None),
        DriftRecord("/b", "removed", "y", None),
    ]


def test_diff_lists_by_index() -> None:
    baseline = {"items": ["a", "b", "c"]}
    snapshot = {"items": ["a", "B"]}
    assert diff_configs(baseline, snapshot) == [
        DriftRecord("/items/1", "changed", "b", "B"),
        DriftRecord("/items/2", "removed", "c", None),
    ]

    assert diff_configs({"items": ["a"]}, {"items": ["a", "b"]}) == [
        DriftRecord("/items/1", "added", None, "b"),
    ]


@pytest.mark.parametrize(
    ("expected", "observed"),
    [
        (True, 1),
        (False, 0),
        (1, 1.0),
        (None, False),
        ({"a": 1}, [1]),
        (["a"], "a"),
    ],
)
def test_diff_strict_json_type_equality(expected: object, observed: object) -> None:
    records = diff_configs({"k": expected}, {"k": observed})
    assert records == [DriftRecord("/k", "changed", expected, observed)]


def test_diff_requires_object_roots() -> None:
    with pytest.raises(InputError, match="must be JSON objects"):
        diff_configs([], {})  # type: ignore[arg-type]
