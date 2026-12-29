"""Versioned baseline v1 schema loader, validator, severity resolver, and evaluator."""

from __future__ import annotations

import importlib.resources
import json
import math
import re
from dataclasses import dataclass
from datetime import date, datetime, timezone
from fractions import Fraction
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from config_drift_detector.adapters import load_with_adapter
from config_drift_detector.diff import DriftRecord
from config_drift_detector.model import (
    _FORBIDDEN_KEYS,
    InputError,
    _reject_disallowed_unicode,
    has_disallowed_unicode,
    join_pointer,
    load_config_file,
    reject_credential_keys,
)

BASELINE_SCHEMA_FILENAME = "baseline-v1.schema.json"

VALID_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_VALID_SEVERITIES_SET = frozenset(VALID_SEVERITIES)

DRIFT_TYPE_CHANGED_VALUE = "changed-value"
DRIFT_TYPE_REMOVED_CONTROL = "removed-control"
DRIFT_TYPE_ADDED_CONTROL = "added-control"
DRIFT_TYPE_UNAPPROVED_VALUE = "unapproved-value"
DRIFT_TYPE_INSUFFICIENT_EVIDENCE = "insufficient_evidence"

DRIFT_TYPES: tuple[str, ...] = (
    DRIFT_TYPE_CHANGED_VALUE,
    DRIFT_TYPE_REMOVED_CONTROL,
    DRIFT_TYPE_ADDED_CONTROL,
    DRIFT_TYPE_UNAPPROVED_VALUE,
    DRIFT_TYPE_INSUFFICIENT_EVIDENCE,
)
_DRIFT_TYPES_SET = frozenset(DRIFT_TYPES)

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
    severity_map: dict[str, str]
    accept_list: tuple[AcceptEntry, ...]
    report_added_controls: bool = False
    description: str | None = None


def unescape_pointer_token(token: str) -> str:
    """Decode a single JSON Pointer reference token per RFC 6901.

    Order matters: ``~1`` must be replaced before ``~0`` so ``~01`` becomes ``~1``.
    """
    return token.replace("~1", "/").replace("~0", "~")


def is_json_number(value: Any) -> bool:
    """Return True if ``value`` is a finite JSON number (excluding booleans)."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    return False


def _compare_json_numbers(left: int | float, right: int | float) -> int:
    """Exact ordering of two finite JSON numbers without int-to-float OverflowError."""
    if type(left) is type(right):
        return -1 if left < right else (1 if left > right else 0)
    # Mixed arbitrary-precision int and finite float: compare exactly via Fraction.
    lf = Fraction(left)
    rf = Fraction(right)
    return -1 if lf < rf else (1 if lf > rf else 0)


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
    if (
        not isinstance(value, str)
        or has_disallowed_unicode(value)
        or not _ISO_DATE_RE.fullmatch(value)
    ):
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
        if has_disallowed_unicode(value) or not _ISO_DATE_RE.fullmatch(value):
            return False
        try:
            date.fromisoformat(value)
        except ValueError:
            return False
        return True

    return checker


def _validate_severity_value(value: Any, *, field_path: str, errors: list[str]) -> None:
    """Strictly validate a single severity string against the Envelope v0 enum."""
    if not isinstance(value, str) or has_disallowed_unicode(value):
        errors.append(
            f"{field_path}: must be one of {', '.join(VALID_SEVERITIES)} "
            "(no control or format characters)"
        )
        return
    if value not in _VALID_SEVERITIES_SET:
        errors.append(
            f"{field_path}: invalid severity {value!r}; "
            f"expected one of {', '.join(VALID_SEVERITIES)}"
        )


def _validate_severity_map(
    raw_map: Any,
    *,
    field_path: str,
    require_all: bool,
    errors: list[str],
) -> None:
    """Strictly validate a top-level or per-rule ``severity_map`` mapping."""
    if not isinstance(raw_map, dict):
        errors.append(
            f"{field_path}: must be an object mapping drift types to severity"
        )
        return
    if require_all:
        for drift_type in DRIFT_TYPES:
            if drift_type not in raw_map:
                errors.append(
                    f"{field_path}: missing required drift type {drift_type!r}"
                )
    elif not raw_map:
        errors.append(f"{field_path}: must declare at least one drift type mapping")
    for key, val in raw_map.items():
        if not isinstance(key, str) or key not in _DRIFT_TYPES_SET:
            errors.append(
                f"{field_path}.{key!r}: unknown drift type; "
                f"expected one of {', '.join(DRIFT_TYPES)}"
            )
            continue
        _validate_severity_value(val, field_path=f"{field_path}.{key}", errors=errors)


def resolve_severity(
    baseline: BaselineV1,
    pointer: str,
    drift_type: str,
) -> tuple[str, str]:
    """Resolve ``(severity, severity_source)`` strictly from the baseline.

    Precedence (most specific wins):
    1. ``rule.severity_map[drift_type]`` -> ``"rule.severity_map"``
    2. ``rule.severity`` -> ``"rule.severity"``
    3. ``baseline.severity_map[drift_type]`` -> ``"baseline.severity_map"``

    Never falls back to a hardcoded tool default.
    """
    if drift_type not in _DRIFT_TYPES_SET:
        raise InputError(f"Unknown drift type for severity resolution: {drift_type!r}")

    rule = baseline.rules.get(pointer)
    if isinstance(rule, dict):
        rule_map = rule.get("severity_map")
        if isinstance(rule_map, dict) and drift_type in rule_map:
            sev = rule_map[drift_type]
            if isinstance(sev, str) and sev in _VALID_SEVERITIES_SET:
                return sev, "rule.severity_map"
            raise InputError(
                f"Invalid rule severity_map entry at {pointer!r} for {drift_type!r}"
            )
        if "severity" in rule:
            sev = rule["severity"]
            if isinstance(sev, str) and sev in _VALID_SEVERITIES_SET:
                return sev, "rule.severity"
            raise InputError(f"Invalid rule severity at {pointer!r}")

    if drift_type in baseline.severity_map:
        sev = baseline.severity_map[drift_type]
        if isinstance(sev, str) and sev in _VALID_SEVERITIES_SET:
            return sev, "baseline.severity_map"

    raise InputError(
        f"Missing baseline severity mapping for pointer {pointer!r} and drift type {drift_type!r}"
    )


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
        _reject_disallowed_unicode(data)
    except InputError as exc:
        errors.append(f"$: {exc}")
        return sorted(errors)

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

    if "severity_map" not in data:
        errors.append(
            "$: missing required 'severity_map' field mapping all drift types "
            f"({', '.join(DRIFT_TYPES)}) to severity levels"
        )
    else:
        _validate_severity_map(
            data["severity_map"],
            field_path="severity_map",
            require_all=True,
            errors=errors,
        )

    if "report_added_controls" in data and not isinstance(
        data["report_added_controls"], bool
    ):
        errors.append("report_added_controls: must be a boolean")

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

    description = data.get("description")
    if isinstance(description, str) and not description.strip():
        errors.append("description: must not be blank whitespace")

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
            if "severity" in rule:
                _validate_severity_value(
                    rule["severity"],
                    field_path=f"rules.{pointer}.severity",
                    errors=errors,
                )
            if "severity_map" in rule:
                _validate_severity_map(
                    rule["severity_map"],
                    field_path=f"rules.{pointer}.severity_map",
                    require_all=False,
                    errors=errors,
                )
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
                and _compare_json_numbers(rule["minimum"], rule["maximum"]) > 0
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
        severity_map=dict(data["severity_map"]),
        accept_list=tuple(accept_entries),
        report_added_controls=bool(data.get("report_added_controls", False)),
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


def _classify_rule_violation(
    rule: dict[str, Any],
    observed: Any,
) -> tuple[str | None, str | None]:
    """Return ``(drift_type, status)`` when ``rule`` is violated, or ``(None, None)``."""
    # Numeric bound rules require a finite JSON number; any other type is unparseable evidence.
    if ("minimum" in rule or "maximum" in rule) and not is_json_number(observed):
        return DRIFT_TYPE_INSUFFICIENT_EVIDENCE, "insufficient_evidence"

    expected_ok = "expected" not in rule or strict_json_equal(
        observed, rule["expected"]
    )
    min_ok = (
        "minimum" not in rule or _compare_json_numbers(observed, rule["minimum"]) >= 0
    )
    max_ok = (
        "maximum" not in rule or _compare_json_numbers(observed, rule["maximum"]) <= 0
    )
    enum_ok = "enum" not in rule or any(
        strict_json_equal(observed, item) for item in rule["enum"]
    )

    if expected_ok and min_ok and max_ok and enum_ok:
        return None, None
    if not enum_ok:
        return DRIFT_TYPE_UNAPPROVED_VALUE, None
    return DRIFT_TYPE_CHANGED_VALUE, None


def _accept_entry_matches(entry: AcceptEntry, record: DriftRecord) -> bool:
    """Return True if ``entry`` covers ``record`` by pointer and declared values."""
    if entry.pointer != record.pointer:
        return False
    if entry.has_expected and not strict_json_equal(entry.expected, record.expected):
        return False
    if entry.has_observed and not strict_json_equal(entry.observed, record.observed):
        return False
    return True


def _apply_accept_list(
    candidate: DriftRecord,
    accept_list: tuple[AcceptEntry, ...],
    effective_date: date,
) -> DriftRecord | None:
    """Apply active suppression or expired ``insufficient_evidence`` annotation."""
    matching = [
        entry for entry in accept_list if _accept_entry_matches(entry, candidate)
    ]
    if any(entry.expires_date >= effective_date for entry in matching):
        return None

    expired_matches = [
        entry for entry in matching if entry.expires_date < effective_date
    ]
    if expired_matches:
        chosen = max(
            expired_matches,
            key=lambda e: (e.expires_date, e.owner, e.justification),
        )
        return DriftRecord(
            pointer=candidate.pointer,
            change_type=candidate.change_type,
            expected=candidate.expected,
            observed=candidate.observed,
            status="insufficient_evidence",
            severity=candidate.severity,
            drift_type=candidate.drift_type,
            severity_source=candidate.severity_source,
            accept_expired=True,
            accept_owner=chosen.owner,
            accept_expires_at=chosen.expires_at,
        )
    return candidate


def _build_rule_ancestors(rules: dict[str, dict[str, Any]]) -> set[str]:
    """Precompute every proper ancestor RFC 6901 pointer for ``rules``."""
    ancestors: set[str] = set()
    for pointer in rules:
        tokens = pointer[1:].split("/")
        prefix = ""
        for token in tokens[:-1]:
            prefix = f"{prefix}/{token}"
            ancestors.add(prefix)
    return ancestors


def _collect_added_controls(
    snapshot: dict[str, Any],
    rules: dict[str, dict[str, Any]],
) -> list[tuple[str, Any]]:
    """Iteratively collect uncovered snapshot pointers as ``(pointer, value)`` pairs."""
    rule_ancestors = _build_rule_ancestors(rules)
    added: list[tuple[str, Any]] = []
    stack: list[tuple[str, Any]] = []

    for key in sorted(snapshot.keys(), reverse=True):
        stack.append((join_pointer("", key), snapshot[key]))

    while stack:
        pointer, value = stack.pop()
        if pointer in rules:
            continue
        if pointer in rule_ancestors:
            if isinstance(value, dict):
                for key in sorted(value.keys(), reverse=True):
                    stack.append((join_pointer(pointer, key), value[key]))
                continue
            if isinstance(value, list):
                for index in range(len(value) - 1, -1, -1):
                    stack.append((join_pointer(pointer, index), value[index]))
                continue
        added.append((pointer, value))

    return added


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

    - Every emitted drift record carries a baseline-derived ``severity`` and
      ``severity_source`` (never hardcoded tool defaults).
    - Missing rule pointers emit ``change_type="removed"``,
      ``drift_type="removed-control"``, and ``status="insufficient_evidence"``.
    - Numeric rules receiving non-numeric/boolean/non-finite evidence emit
      ``drift_type="insufficient_evidence"`` and ``status="insufficient_evidence"``.
    - Enum violations emit ``drift_type="unapproved-value"``; other value/bound
      violations emit ``drift_type="changed-value"``.
    - When ``baseline.report_added_controls`` is True, uncovered snapshot keys emit
      ``change_type="added"`` and ``drift_type="added-control"``.
    - Active accept-list entries (``expires_at >= as_of``) suppress matching drift.
    - Expired accept-list entries (``expires_at < as_of``) never suppress drift; they
      annotate the finding with ``status="insufficient_evidence"`` and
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
            drift_type = DRIFT_TYPE_REMOVED_CONTROL
            severity, severity_source = resolve_severity(baseline, pointer, drift_type)
            candidate = DriftRecord(
                pointer=pointer,
                change_type="removed",
                expected=expected_summary,
                observed=None,
                status="insufficient_evidence",
                severity=severity,
                drift_type=drift_type,
                severity_source=severity_source,
            )
        else:
            drift_type_opt, status = _classify_rule_violation(rule, observed)
            if drift_type_opt is None:
                continue
            severity, severity_source = resolve_severity(
                baseline, pointer, drift_type_opt
            )
            candidate = DriftRecord(
                pointer=pointer,
                change_type="changed",
                expected=expected_summary,
                observed=observed,
                status=status,
                severity=severity,
                drift_type=drift_type_opt,
                severity_source=severity_source,
            )

        resolved_record = _apply_accept_list(
            candidate, baseline.accept_list, effective_date
        )
        if resolved_record is not None:
            records.append(resolved_record)

    if baseline.report_added_controls:
        for pointer, observed in _collect_added_controls(snapshot, baseline.rules):
            severity, severity_source = resolve_severity(
                baseline, pointer, DRIFT_TYPE_ADDED_CONTROL
            )
            candidate = DriftRecord(
                pointer=pointer,
                change_type="added",
                expected=None,
                observed=observed,
                severity=severity,
                drift_type=DRIFT_TYPE_ADDED_CONTROL,
                severity_source=severity_source,
            )
            resolved_record = _apply_accept_list(
                candidate, baseline.accept_list, effective_date
            )
            if resolved_record is not None:
                records.append(resolved_record)

    records.sort(key=lambda r: (r.pointer, r.change_type))
    return records
