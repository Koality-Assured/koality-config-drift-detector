"""Findings envelope v0 emitter, hashing, validation, and serialization."""

from __future__ import annotations

import hashlib
import importlib.resources
import json
import re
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
from config_drift_detector.model import InputError, has_disallowed_unicode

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

# Strict ASCII digit ([0-9]) and end-of-string (\Z) patterns avoid Unicode digit
# acceptance (\d) and Python regex `$` matching before a trailing `\n`.
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_EXT_KEY_RE = re.compile(r"ext_[a-z0-9]+_[a-z0-9_]+\Z")
_RFC3339_INPUT_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:[Zz]|[+-][0-9]{2}:[0-9]{2})\Z"
)
_RFC3339_UTC_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z\Z"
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
    if has_disallowed_unicode(value) or not _RFC3339_INPUT_RE.fullmatch(value):
        raise InputError("Invalid RFC 3339 timestamp")

    iso_candidate = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        parsed = datetime.fromisoformat(iso_candidate)
    except ValueError as exc:
        raise InputError("Invalid RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise InputError("Timestamp must include a timezone designator")

    try:
        utc_dt = parsed.astimezone(timezone.utc)
    except OverflowError as exc:
        raise InputError("Timestamp is out of representable UTC range") from exc
    if utc_dt.microsecond:
        frac = f"{utc_dt.microsecond:06d}".rstrip("0")
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{frac}Z"
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_location_path(raw_path: str) -> str:
    """Normalize a snapshot path for ``location.path`` without fabricating line numbers."""
    if (
        not isinstance(raw_path, str)
        or has_disallowed_unicode(raw_path)
        or not raw_path.strip()
    ):
        raise InputError(
            "Snapshot path must be a non-empty string without control or format characters"
        )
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

    # Strict Python checks closing jsonschema/re `$`-before-`\n` gaps and cross-field rules.
    if isinstance(data, dict):
        for key in data:
            if (
                isinstance(key, str)
                and key.startswith("ext_")
                and not _EXT_KEY_RE.fullmatch(key)
            ):
                errors.append(f"{key!r}: extension key does not match strict pattern")
        findings = data.get("findings")
        if isinstance(findings, list):
            for idx, finding in enumerate(findings):
                if not isinstance(finding, dict):
                    continue
                for key in finding:
                    if (
                        isinstance(key, str)
                        and key.startswith("ext_")
                        and not _EXT_KEY_RE.fullmatch(key)
                    ):
                        errors.append(
                            f"findings.{idx}.{key!r}: extension key does not match strict pattern"
                        )
                for hash_field in ("finding_id", "evidence_hash"):
                    hash_val = finding.get(hash_field)
                    if isinstance(hash_val, str) and not _SHA256_RE.fullmatch(hash_val):
                        errors.append(
                            f"findings.{idx}.{hash_field}: must be exactly 64 lowercase hex characters"
                        )
                timestamps = finding.get("timestamps")
                if isinstance(timestamps, dict):
                    for ts_field in ("ingested_at", "scan_time"):
                        if ts_field not in timestamps:
                            continue
                        ts_val = timestamps[ts_field]
                        if not isinstance(ts_val, str) or not _RFC3339_UTC_RE.fullmatch(
                            ts_val
                        ):
                            errors.append(
                                f"findings.{idx}.timestamps.{ts_field}: "
                                "must be a strict RFC 3339 UTC timestamp with no trailing newline"
                            )
                location = finding.get("location")
                if isinstance(location, dict):
                    start_line = location.get("start_line")
                    end_line = location.get("end_line")
                    if (
                        isinstance(start_line, int)
                        and not isinstance(start_line, bool)
                        and isinstance(end_line, int)
                        and not isinstance(end_line, bool)
                        and end_line < start_line
                    ):
                        errors.append(
                            f"findings.{idx}.location.end_line: "
                            f"end_line ({end_line}) must be >= start_line ({start_line})"
                        )
    return sorted(errors)


def build_envelope(
    records: list[DriftRecord],
    *,
    snapshot_path: str,
    ingested_at: str | None = None,
    baseline_version: str | None = None,
    baseline_profile: str | None = None,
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
        message = f"Configuration drift ({record.change_type}) at {record.pointer}"
        if record.accept_expired:
            message = (
                f"{message} (expired accept-list entry for {record.accept_owner}, "
                f"expired {record.accept_expires_at})"
            )
        if record.severity is not None:
            severity = record.severity
        elif record.drift_type is None:
            # Legacy Slice 0 --raw tree diff mode (no versioned baseline).
            severity = DEFAULT_SEVERITY
        else:
            raise InputError(
                f"Drift record at {record.pointer!r} is missing a baseline-derived severity"
            )
        finding: dict[str, Any] = {
            "confidence": DEFAULT_CONFIDENCE,
            "envelope_version": ENVELOPE_VERSION,
            "evidence_hash": evidence_hash,
            "ext_drift_change_type": record.change_type,
            "ext_drift_expected": record.expected,
            "ext_drift_observed": record.observed,
            "ext_drift_pointer": record.pointer,
            "finding_id": finding_id,
            "location": location,
            "message": message,
            "rule_id": rule_id,
            "rule_version": rule_version,
            "scanner": {
                "dialect_version": DIALECT_VERSION,
                "name": ENGINE_NAME,
                "output_dialect": OUTPUT_DIALECT,
                "version": __version__,
            },
            "severity": severity,
            "timestamps": {
                "ingested_at": normalized_ingested_at,
            },
        }
        if record.drift_type is not None:
            finding["ext_drift_type"] = record.drift_type
        if record.severity_source is not None:
            finding["ext_drift_severity_source"] = record.severity_source
        if record.status is not None:
            finding["ext_drift_status"] = record.status
        if record.accept_expired:
            finding["ext_drift_accept_expired"] = True
        if record.accept_owner is not None:
            finding["ext_drift_accept_owner"] = record.accept_owner
        if record.accept_expires_at is not None:
            finding["ext_drift_accept_expires_at"] = record.accept_expires_at
        findings.append(finding)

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
    if baseline_version is not None:
        envelope["ext_drift_baseline_version"] = baseline_version
    if baseline_profile is not None:
        envelope["ext_drift_baseline_profile"] = baseline_profile

    errors = validate_envelope(envelope)
    if errors:
        raise InputError(f"Generated envelope failed schema validation: {errors[0]}")
    return envelope
