"""Recursive JSON-tree drift engine keyed on RFC 6901 JSON Pointers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from config_drift_detector.model import InputError, join_pointer


@dataclass(frozen=True)
class DriftRecord:
    """Normalized configuration drift record."""

    pointer: str
    change_type: str  # "changed" | "removed" | "added"
    expected: Any
    observed: Any
    status: str | None = None
    severity: str | None = None
    drift_type: str | None = None
    severity_source: str | None = None
    accept_expired: bool = False
    accept_owner: str | None = None
    accept_expires_at: str | None = None


def _diff_values(
    expected: Any,
    observed: Any,
    pointer: str,
    records: list[DriftRecord],
) -> None:
    """Recursively compare expected baseline value against observed snapshot value."""
    if isinstance(expected, dict) and isinstance(observed, dict):
        all_keys = sorted(set(expected.keys()) | set(observed.keys()))
        for key in all_keys:
            child_pointer = join_pointer(pointer, key)
            in_expected = key in expected
            in_observed = key in observed
            if in_expected and not in_observed:
                records.append(
                    DriftRecord(
                        pointer=child_pointer,
                        change_type="removed",
                        expected=expected[key],
                        observed=None,
                    )
                )
            elif in_observed and not in_expected:
                records.append(
                    DriftRecord(
                        pointer=child_pointer,
                        change_type="added",
                        expected=None,
                        observed=observed[key],
                    )
                )
            else:
                _diff_values(expected[key], observed[key], child_pointer, records)
        return

    if isinstance(expected, list) and isinstance(observed, list):
        min_len = min(len(expected), len(observed))
        for index in range(min_len):
            _diff_values(
                expected[index],
                observed[index],
                join_pointer(pointer, index),
                records,
            )
        for index in range(min_len, len(expected)):
            records.append(
                DriftRecord(
                    pointer=join_pointer(pointer, index),
                    change_type="removed",
                    expected=expected[index],
                    observed=None,
                )
            )
        for index in range(min_len, len(observed)):
            records.append(
                DriftRecord(
                    pointer=join_pointer(pointer, index),
                    change_type="added",
                    expected=None,
                    observed=observed[index],
                )
            )
        return

    # Strict JSON type equality: prevents Python's True == 1 / False == 0 / 1 == 1.0.
    # Signed zero (-0.0 vs 0.0) compares equal under Python and RFC 8259 numeric semantics.
    if type(expected) is not type(observed) or expected != observed:
        records.append(
            DriftRecord(
                pointer=pointer,
                change_type="changed",
                expected=expected,
                observed=observed,
            )
        )


def diff_configs(
    baseline: dict[str, Any],
    snapshot: dict[str, Any],
) -> list[DriftRecord]:
    """Compute deterministically sorted drift records from baseline to snapshot."""
    if not isinstance(baseline, dict) or not isinstance(snapshot, dict):
        raise InputError("Both baseline and snapshot must be JSON objects")

    records: list[DriftRecord] = []
    try:
        _diff_values(baseline, snapshot, "", records)
    except RecursionError as exc:
        raise InputError("Configuration nesting exceeds recursion limit") from exc

    records.sort(key=lambda r: (r.pointer, r.change_type))
    return records
