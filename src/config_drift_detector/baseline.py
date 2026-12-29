"""Versioned baseline v1 schema loader, validator, and evaluator."""

from __future__ import annotations

import importlib.resources
import json
import math
import re
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from config_drift_detector.adapters import load_with_adapter
from config_drift_detector.diff import DriftRecord
from config_drift_detector.model import (
    _FORBIDDEN_KEYS,
    InputError,
    load_config_file,
    reject_credential_keys,
)

BASELINE_SCHEMA_FILENAME = "baseline-v1.schema.json"

# Strict ASCII digit ([0-9]) and end-of-string (\Z) patterns avoid Unicode digit
# acceptance (\d) and Python regex `$` matching before a trailing `\n`.
_BASELINE_VERSION_RE = re.compile(r"1(?:\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))?\Z")
_JSON_POINTER_RE = re.compile(r"(?:/(?:[^~/\r\n]|~[01])*)+\Z")
_ARRAY_INDEX_RE = re.compile(r"(?:0|[1-9][0-9]*)\Z")
_ISO_DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")


@dataclass(frozen=True)
class AcceptEntry:
    """Validated time-bounded accept-list entry for an approved deviation."""

    pointer: str
    has_expected: bool
    expected: Any
    has_observed: bool
    observed: Any
    owner: str
    justification: str
    expires_at: str
    expires_date: date


@dataclass(frozen=True)
class BaselineV1:
    """Validated versioned baseline v1 document."""

    baseline_version: str
    baseline_profile: str
    rules: dict[str, dict[str, Any]]
    accept_list: tuple[AcceptEntry, ...]
    description: str | None = None


def unescape_pointer_token(token: str) -> str:
    """Decode a single JSON Pointer reference token per RFC 6901.

    Order matters: ``~1`` must be replaced before ``~0`` so ``~01`` becomes ``~1``.
    """
    return token.replace("~1", "/").replace("~0", "~")


def is_json_number(value: Any) -> bool:
    """Return True if ``value`` is a finite JSON number (excluding booleans)."""
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def strict_json_equal(left: Any, right: Any) -> bool:
    """Deep JSON equality preserving strict type distinctions (True != 1, 1 != 1.0)."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        if left.keys() != right.keys():
            return False
        return all(strict_json_equal(left[k], right[k]) for k in left)
    if isinstance(left, list):
        if len(left) != len(right):
            return False
        return all(strict_json_equal(a, b) for a, b in zip(left, right))
    return bool(left == right)


def parse_iso_date(value: str, *, field_label: str = "date") -> date:
    """Strictly parse a ``YYYY-MM-DD`` calendar date with no trailing newline or spaces."""
    if not isinstance(value, str) or not _ISO_DATE_RE.fullmatch(value):
        raise InputError(f"Invalid {field_label}: expected strict YYYY-MM-DD string")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise InputError(
            f"Invalid {field_label}: {value!r} is not a real date"
        ) from exc


def today_utc() -> date:
    """Return the current UTC calendar date."""
    return datetime.now(timezone.utc).date()


def resolve_pointer(document: dict[str, Any], pointer: str) -> tuple[bool, Any]:
    """Resolve an RFC 6901 JSON Pointer inside ``document``.

    Returns ``(True, value)`` when found or ``(False, None)`` when absent.
    """
    if not _JSON_POINTER_RE.fullmatch(pointer):
        raise InputError(f"Invalid RFC 6901 JSON Pointer: {pointer!r}")

    current: Any = document
    for raw_token in pointer[1:].split("/"):
        token = unescape_pointer_token(raw_token)
        if isinstance(current, dict):
            if token not in current:
                return False, None
            current = current[token]
        elif isinstance(current, list):
            if not _ARRAY_INDEX_RE.fullmatch(token):
                return False, None
            index = int(token)
            if index >= len(current):
                return False, None
            current = current[index]
        else:
            return False, None
    return True, current


def _check_pointer_credential_tokens(pointer: str) -> str | None:
    """Return an error message if any decoded RFC 6901 token is a forbidden credential key."""
    for raw_token in pointer[1:].split("/"):
        token = unescape_pointer_token(raw_token)
        if token.casefold() in _FORBIDDEN_KEYS:
            return f"Credential field at {pointer} is not accepted"
    return None


def _schema_path() -> Path:
    """Locate baseline-v1.schema.json in an installed wheel or source checkout."""
    try:
        pkg_schema = (
            importlib.resources.files("config_drift_detector")
            / "schemas"
            / BASELINE_SCHEMA_FILENAME
        )
        if pkg_schema.is_file():
            return Path(str(pkg_schema))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_schema = (
        Path(__file__).resolve().parents[2] / "schemas" / BASELINE_SCHEMA_FILENAME
    )
    if repo_schema.is_file():
        return repo_schema

    raise FileNotFoundError(f"Could not locate schema {BASELINE_SCHEMA_FILENAME}")


def load_baseline_v1_schema() -> dict[str, Any]:
    """Load the bundled Draft 2020-12 baseline v1 JSON Schema."""
    return json.loads(_schema_path().read_text(encoding="utf-8"))


def _build_format_checker() -> FormatChecker:
    """Build a FormatChecker validating strict ``YYYY-MM-DD`` calendar dates."""
    checker = FormatChecker()

    @checker.checks("date", ValueError)
    def _check_date(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not _ISO_DATE_RE.fullmatch(value):
            return False
        try:
            date.fromisoformat(value)
        except ValueError:
            return False
        return True

    return checker


def validate_baseline(
    data: Any,
    schema: dict[str, Any] | None = None,
) -> list[str]:
    """Validate a candidate baseline object against baseline-v1 schema and strict guards.

    Returns a sorted list of error strings (empty when valid).
    """
    if not isinstance(data, dict):
        return ["$: baseline root must be a JSON object"]

    errors: list[str] = []

    try:
        reject_credential_keys(data)
    except InputError as exc:
        errors.append(f"$: {exc}")
        return sorted(errors)

    if "baseline_version" not in data:
        errors.append(
            "$: missing required 'baseline_version' field (expected '1' or semver '1.x.y')"
        )
    else:
        version_val = data["baseline_version"]
        if not isinstance(version_val, str) or not _BASELINE_VERSION_RE.fullmatch(
            version_val
        ):
            errors.append(
                f"baseline_version: unsupported or invalid version {version_val!r}; "
                "expected '1' or semver '1.x.y'"
            )

    resolved_schema = schema if schema is not None else load_baseline_v1_schema()
    validator = Draft202012Validator(
        resolved_schema, format_checker=_build_format_checker()
    )
    for err in validator.iter_errors(data):
        json_path = ".".join(str(part) for part in err.absolute_path) or "$"
        errors.append(f"{json_path}: {err.message}")

    profile = data.get("baseline_profile")
    if isinstance(profile, str) and not profile.strip():
        errors.append("baseline_profile: must not be blank whitespace")

    rules = data.get("rules")
    if isinstance(rules, dict):
        for pointer, rule in rules.items():
            if not isinstance(pointer, str) or not _JSON_POINTER_RE.fullmatch(pointer):
                errors.append(
                    f"rules.{pointer!r}: key must be a valid RFC 6901 JSON Pointer"
                )
            else:
                cred_err = _check_pointer_credential_tokens(pointer)
                if cred_err is not None:
                    errors.append(f"rules.{pointer!r}: {cred_err}")
            if not isinstance(rule, dict):
                continue
            has_min = "minimum" in rule
            has_max = "maximum" in rule
            if has_min and not is_json_number(rule["minimum"]):
                errors.append(f"rules.{pointer}.minimum: must be a finite JSON number")
            if has_max and not is_json_number(rule["maximum"]):
                errors.append(f"rules.{pointer}.maximum: must be a finite JSON number")
            if (
                has_min
                and has_max
                and is_json_number(rule["minimum"])
                and is_json_number(rule["maximum"])
                and rule["minimum"] > rule["maximum"]
            ):
                errors.append(
                    f"rules.{pointer}: minimum ({rule['minimum']}) must be <= "
                    f"maximum ({rule['maximum']})"
                )

    accept_list = data.get("accept_list")
    if isinstance(accept_list, list):
        for idx, entry in enumerate(accept_list):
            if not isinstance(entry, dict):
                continue
            pointer = entry.get("pointer")
            if isinstance(pointer, str):
                if not _JSON_POINTER_RE.fullmatch(pointer):
                    errors.append(
                        f"accept_list.{idx}.pointer: must be a valid RFC 6901 JSON Pointer"
                    )
                else:
                    cred_err = _check_pointer_credential_tokens(pointer)
                    if cred_err is not None:
                        errors.append(f"accept_list.{idx}.pointer: {cred_err}")
            for req_text in ("owner", "justification"):
                val = entry.get(req_text)
                if isinstance(val, str) and not val.strip():
                    errors.append(
                        f"accept_list.{idx}.{req_text}: must not be blank whitespace"
                    )
            expires_at = entry.get("expires_at")
            if isinstance(expires_at, str):
                try:
                    parse_iso_date(expires_at, field_label="expires_at")
                except InputError:
                    errors.append(
                        f"accept_list.{idx}.expires_at: must be a strict YYYY-MM-DD calendar date"
                    )

    return sorted(set(errors))


def parse_baseline_v1(data: dict[str, Any]) -> BaselineV1:
    """Validate and convert a raw JSON dict into a typed ``BaselineV1``."""
    errors = validate_baseline(data)
    if errors:
        version_errors = [err for err in errors if "baseline_version" in err]
        primary = version_errors[0] if version_errors else errors[0]
        raise InputError(f"Baseline validation failed: {primary}")

    accept_entries: list[AcceptEntry] = []
    for raw_entry in data.get("accept_list", []):
        expires_at = raw_entry["expires_at"]
        accept_entries.append(
            AcceptEntry(
                pointer=raw_entry["pointer"],
                has_expected="expected" in raw_entry,
                expected=raw_entry.get("expected"),
                has_observed="observed" in raw_entry,
                observed=raw_entry.get("observed"),
                owner=raw_entry["owner"],
                justification=raw_entry["justification"],
                expires_at=expires_at,
                expires_date=parse_iso_date(expires_at, field_label="expires_at"),
            )
        )

    return BaselineV1(
        baseline_version=data["baseline_version"],
        baseline_profile=data["baseline_profile"],
        rules=data["rules"],
        accept_list=tuple(accept_entries),
        description=data.get("description"),
    )


def load_baseline_file(
    path: str,
    *,
    source_label: str = "baseline",
    adapter_name: str | None = None,
) -> BaselineV1:
    """Load, strictly parse, and validate a versioned v1 baseline file (JSON/YAML) or stdin."""
    if adapter_name is not None:
        raw_obj = load_with_adapter(
            path, adapter_name=adapter_name, source_label=source_label
        )
    elif path != "-" and Path(path).suffix.casefold() in {".yaml", ".yml"}:
        raw_obj = load_with_adapter(
            path, adapter_name="yaml", source_label=source_label
        )
    else:
        raw_obj = load_config_file(path, source_label=source_label)
    return parse_baseline_v1(raw_obj)


def _rule_expected_summary(rule: dict[str, Any]) -> Any:
    """Build a deterministic ``expected`` representation for a baseline rule."""
    constraint_keys = [
        key for key in ("expected", "minimum", "maximum", "enum") if key in rule
    ]
    if constraint_keys == ["expected"]:
        return rule["expected"]
    return {key: rule[key] for key in sorted(constraint_keys)}


def _rule_satisfied(rule: dict[str, Any], observed: Any) -> bool:
    """Return True iff ``observed`` satisfies every constraint declared in ``rule``."""
    if "expected" in rule and not strict_json_equal(observed, rule["expected"]):
        return False
    if "minimum" in rule:
        if not is_json_number(observed) or observed < rule["minimum"]:
            return False
    if "maximum" in rule:
        if not is_json_number(observed) or observed > rule["maximum"]:
            return False
    if "enum" in rule:
        if not any(strict_json_equal(observed, item) for item in rule["enum"]):
            return False
    return True


def _accept_entry_matches(entry: AcceptEntry, record: DriftRecord) -> bool:
    """Return True if ``entry`` covers ``record`` by pointer and declared values."""
    if entry.pointer != record.pointer:
        return False
    if entry.has_expected and not strict_json_equal(entry.expected, record.expected):
        return False
    if entry.has_observed and not strict_json_equal(entry.observed, record.observed):
        return False
    return True


def expired_accept_entries(
    baseline: BaselineV1,
    *,
    as_of: date,
) -> list[AcceptEntry]:
    """Return expired accept-list entries ordered deterministically."""
    expired = [entry for entry in baseline.accept_list if entry.expires_date < as_of]
    expired.sort(
        key=lambda e: (e.pointer, e.expires_at, e.owner, e.justification),
    )
    return expired


def evaluate_baseline(
    baseline: BaselineV1,
    snapshot: dict[str, Any],
    *,
    as_of: date | None = None,
) -> list[DriftRecord]:
    """Evaluate a validated v1 baseline against a canonical snapshot dict.

    Active accept-list entries (``expires_at >= as_of``) suppress matching drift.
    Expired accept-list entries (``expires_at < as_of``) never suppress drift; they
    emit the drift record annotated with ``status="insufficient_evidence"`` and
    ``accept_expired=True``.
    """
    if not isinstance(snapshot, dict):
        raise InputError("Snapshot must be a JSON object")

    effective_date = today_utc() if as_of is None else as_of
    records: list[DriftRecord] = []

    for pointer in sorted(baseline.rules):
        rule = baseline.rules[pointer]
        found, observed = resolve_pointer(snapshot, pointer)
        expected_summary = _rule_expected_summary(rule)

        if not found:
            candidate = DriftRecord(
                pointer=pointer,
                change_type="removed",
                expected=expected_summary,
                observed=None,
            )
        elif not _rule_satisfied(rule, observed):
            candidate = DriftRecord(
                pointer=pointer,
                change_type="changed",
                expected=expected_summary,
                observed=observed,
            )
        else:
            continue

        matching = [
            entry
            for entry in baseline.accept_list
            if _accept_entry_matches(entry, candidate)
        ]
        if any(entry.expires_date >= effective_date for entry in matching):
            continue

        expired_matches = [
            entry for entry in matching if entry.expires_date < effective_date
        ]
        if expired_matches:
            chosen = max(
                expired_matches,
                key=lambda e: (e.expires_date, e.owner, e.justification),
            )
            records.append(
                DriftRecord(
                    pointer=candidate.pointer,
                    change_type=candidate.change_type,
                    expected=candidate.expected,
                    observed=candidate.observed,
                    status="insufficient_evidence",
                    accept_expired=True,
                    accept_owner=chosen.owner,
                    accept_expires_at=chosen.expires_at,
                )
            )
        else:
            records.append(candidate)

    records.sort(key=lambda r: (r.pointer, r.change_type))
    return records
