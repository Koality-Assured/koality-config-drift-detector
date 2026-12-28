"""Findings envelope v0 emitter, hashing, validation, and serialization."""

from __future__ import annotations

import hashlib
import importlib.resources
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from config_drift_detector import (
    DIALECT_VERSION,
    ENGINE_NAME,
    ENVELOPE_VERSION,
    OUTPUT_DIALECT,
    PACK_NAME,
    PACK_VERSION,
    __version__,
)
from config_drift_detector.diff import DriftRecord
from config_drift_detector.model import InputError

SCHEMA_FILENAME = "findings-envelope-v0.schema.json"
DEFAULT_INGESTED_AT = "1970-01-01T00:00:00Z"
DEFAULT_SEVERITY = "medium"
DEFAULT_CONFIDENCE = "high"

_LOCATION_HASH_FIELDS = (
    "path",
    "start_line",
    "start_column",
    "end_line",
    "purl",
    "method",
    "endpoint",
)


def sha256_hex(text: str) -> str:
    """Return lowercase SHA-256 hex digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(obj: Any) -> str:
    """Serialize an object to compact canonical RFC 8259 JSON for hashing."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def serialize_envelope(envelope: dict[str, Any]) -> str:
    """Serialize an envelope deterministically: sorted keys, 2-space indent, LF, trailing newline."""
    return (
        json.dumps(
            envelope,
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).replace("\r\n", "\n")


def normalize_rfc3339_utc(value: str) -> str:
    """Validate an RFC 3339 timestamp with timezone and return canonical UTC ending in 'Z'."""
    if not isinstance(value, str):
        raise InputError("Timestamp must be a string")
    raw = value.strip()
    if not raw or ("T" not in raw and "t" not in raw):
        raise InputError(f"Invalid RFC 3339 timestamp: {value!r}")

    iso_candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        parsed = datetime.fromisoformat(iso_candidate)
    except ValueError as exc:
        raise InputError(f"Invalid RFC 3339 timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        raise InputError(f"Timestamp must include a timezone designator: {value!r}")

    utc_dt = parsed.astimezone(timezone.utc)
    if utc_dt.microsecond:
        frac = f"{utc_dt.microsecond:06d}".rstrip("0")
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{frac}Z"
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_location_path(raw_path: str) -> str:
    """Normalize a snapshot path for ``location.path`` without fabricating line numbers."""
    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
        raise InputError("Snapshot path must be a non-empty string without null bytes")
    if raw_path == "-":
        return "stdin"
    return raw_path.replace("\\", "/")


def compute_evidence_hash(record: DriftRecord) -> str:
    """Compute SHA-256 hex digest over the normalized drift record payload."""
    payload = {
        "change_type": record.change_type,
        "expected": record.expected,
        "observed": record.observed,
        "pointer": record.pointer,
    }
    return sha256_hex(canonical_json(payload))


def compute_finding_id(
    *,
    scanner_name: str,
    rule_id: str,
    rule_version: str | None,
    location: dict[str, Any],
    evidence_hash: str,
) -> str:
    """Compute deterministic finding_id matching the envelope v0 contract.

    Hash inputs: (scanner.name, rule_id, rule_version, normalized location, evidence_hash).
    Strictly excludes timestamps, ext_* fields, scanner.version, message, severity,
    confidence, and fingerprint.
    """
    normalized_location = {
        key: location[key]
        for key in _LOCATION_HASH_FIELDS
        if key in location and location[key] is not None
    }
    payload = {
        "evidence_hash": evidence_hash,
        "location": normalized_location,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "scanner_name": scanner_name,
    }
    return sha256_hex(canonical_json(payload))


def _schema_path() -> Path:
    """Locate the vendored findings-envelope-v0 JSON schema in wheel or source checkout."""
    try:
        pkg_schema = (
            importlib.resources.files("config_drift_detector")
            / "schemas"
            / SCHEMA_FILENAME
        )
        if pkg_schema.is_file():
            return Path(str(pkg_schema))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_schema = Path(__file__).resolve().parents[2] / "schemas" / SCHEMA_FILENAME
    if repo_schema.is_file():
        return repo_schema

    raise FileNotFoundError(f"Could not locate vendored schema {SCHEMA_FILENAME}")


def load_envelope_v0_schema() -> dict[str, Any]:
    """Load the vendored Draft 2020-12 findings envelope v0 schema."""
    return json.loads(_schema_path().read_text(encoding="utf-8"))


def _build_format_checker() -> FormatChecker:
    """Build a FormatChecker that validates RFC 3339 date-time without optional extras."""
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        normalize_rfc3339_utc(value)
        return True

    return checker


def validate_envelope(
    data: Any,
    schema: dict[str, Any] | None = None,
) -> list[str]:
    """Validate an envelope dict against the vendored v0 schema.

    Returns a sorted list of human-readable validation errors (empty if valid).
    """
    resolved_schema = schema if schema is not None else load_envelope_v0_schema()
    validator = Draft202012Validator(
        resolved_schema, format_checker=_build_format_checker()
    )
    errors: list[str] = []
    for err in validator.iter_errors(data):
        json_path = ".".join(str(part) for part in err.absolute_path) or "$"
        errors.append(f"{json_path}: {err.message}")
    return sorted(errors)


def build_envelope(
    records: list[DriftRecord],
    *,
    snapshot_path: str,
    ingested_at: str | None = None,
) -> dict[str, Any]:
    """Convert drift records into a validated findings envelope v0 dict."""
    location_path = normalize_location_path(snapshot_path)
    normalized_ingested_at = (
        DEFAULT_INGESTED_AT
        if ingested_at is None
        else normalize_rfc3339_utc(ingested_at)
    )

    findings: list[dict[str, Any]] = []
    for record in records:
        rule_id = f"config-drift.{record.change_type}"
        rule_version = __version__
        location: dict[str, Any] = {"path": location_path}
        evidence_hash = compute_evidence_hash(record)
        finding_id = compute_finding_id(
            scanner_name=ENGINE_NAME,
            rule_id=rule_id,
            rule_version=rule_version,
            location=location,
            evidence_hash=evidence_hash,
        )
        findings.append(
            {
                "confidence": DEFAULT_CONFIDENCE,
                "envelope_version": ENVELOPE_VERSION,
                "evidence_hash": evidence_hash,
                "ext_drift_change_type": record.change_type,
                "ext_drift_expected": record.expected,
                "ext_drift_observed": record.observed,
                "ext_drift_pointer": record.pointer,
                "finding_id": finding_id,
                "location": location,
                "message": (
                    f"Configuration drift ({record.change_type}) at {record.pointer}"
                ),
                "rule_id": rule_id,
                "rule_version": rule_version,
                "scanner": {
                    "dialect_version": DIALECT_VERSION,
                    "name": ENGINE_NAME,
                    "output_dialect": OUTPUT_DIALECT,
                    "version": __version__,
                },
                "severity": DEFAULT_SEVERITY,
                "timestamps": {
                    "ingested_at": normalized_ingested_at,
                },
            }
        )

    findings.sort(
        key=lambda f: (
            f["ext_drift_pointer"],
            f["ext_drift_change_type"],
            f["finding_id"],
        )
    )

    envelope: dict[str, Any] = {
        "engine": {
            "name": ENGINE_NAME,
            "version": __version__,
        },
        "envelope_version": ENVELOPE_VERSION,
        "findings": findings,
        "pack": {
            "name": PACK_NAME,
            "version": PACK_VERSION,
        },
    }

    errors = validate_envelope(envelope)
    if errors:
        raise InputError(f"Generated envelope failed schema validation: {errors[0]}")
    return envelope
