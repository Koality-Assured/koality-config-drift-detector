"""Windows/GPO and host-security JSON adapter ported from ai-router scripts/windows-security.

Normalizes Active Directory, Group Policy, Windows host-security, and advanced audit-policy
JSON exports into the canonical config model while preserving the reference evaluator
semantics (candidate-path alias precedence, required-setting and audit-policy normalization,
``unknown`` / ``insufficient_evidence`` semantics, reference severities, and credential-key
rejection).

Legacy reachability quirk: ``reject_credential_keys`` forbids any object key matching
``password`` (case-insensitive), so legacy ``group_policy.password.*`` exports fail closed
with exit code 2. Operators must emit password policy controls under
``group_policy.password_policy.*``, ``password_policy.*``, ``controls.*``, or ``domain.*``.
"""

from __future__ import annotations

import copy
import math
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any, Iterable, Sequence

from config_drift_detector.diff import DriftRecord
from config_drift_detector.envelope import normalize_rfc3339_utc
from config_drift_detector.model import (
    InputError,
    join_pointer,
    read_utf8_source,
    reject_credential_keys,
    strict_json_loads,
)

# Default-deny nondeterministic timestamp handling: ONLY these explicitly declared
# capture-time paths are validated (timezone-aware RFC 3339) and stripped at load.
# All other timestamp-like fields (e.g., last_modified, when_changed) remain visible.
ALLOWED_TIMESTAMP_PATHS: tuple[tuple[str, ...], ...] = (
    ("captured_at",),
    ("exported_at",),
    ("generated_at",),
    ("timestamp",),
    ("metadata", "captured_at"),
    ("metadata", "exported_at"),
    ("metadata", "generated_at"),
    ("metadata", "timestamp"),
)

_WINDOWS_GPO_CAPTURE_GUIDANCE = (
    "Export a single UTF-8 RFC 8259 JSON object for AD/GPO, host-security, or combined "
    "Windows settings with no credentials (note: group_policy.password.* is rejected by "
    "reject_credential_keys; use group_policy.password_policy.*, password_policy.*, "
    "controls.*, or domain.*). Only allow-listed capture-time fields "
    "(captured_at, exported_at, generated_at, timestamp, and metadata.* equivalents) are "
    "validated and stripped; all other timestamp fields are preserved (default-deny). "
    "Invoke explicitly with --adapter windows-gpo (see docs/ADAPTERS.md)."
)

_REQUIRED_STRINGS = frozenset({"required", "enabled", "enforced"})


@dataclass(frozen=True)
class ControlSpec:
    """Ported reference control definition from scripts/windows-security/."""

    control_id: str
    section: str  # "ad" | "host" | "audit"
    canonical_path: tuple[str, ...]
    candidate_paths: tuple[tuple[str, ...], ...]
    default_source: str
    kind: str  # "number" | "bool" | "required" | "audit"
    severity: str  # "high" | "medium"
    expected: Any
    minimum: int | float | None = None
    maximum: int | float | None = None
    audit_category: str | None = None
    audit_subcategory: str | None = None

    @property
    def pointer(self) -> str:
        ptr = ""
        for token in self.canonical_path:
            ptr = join_pointer(ptr, token)
        return ptr


def _ad_candidate_paths(
    name: str, *nested: str, aliases: Sequence[str] = ()
) -> tuple[tuple[str, ...], ...]:
    """Mirror evaluate_ad_gpo_snapshot._candidate_paths exact precedence order."""
    paths: list[tuple[str, ...]] = [("controls", name)]
    if nested:
        leaves = (name, *aliases)
        paths.extend(("group_policy", *nested, leaf) for leaf in leaves)
        paths.extend((*nested, leaf) for leaf in leaves)
    else:
        paths.append(("group_policy", name))
    paths.append(("domain", name))
    return tuple(paths)


def _host_setting_paths(name: str) -> tuple[tuple[str, ...], ...]:
    """Mirror evaluate_host_security._setting_paths exact precedence order."""
    return (
        ("controls", name),
        ("security_options", name),
        ("settings", name),
    )


AD_GPO_CONTROLS: tuple[ControlSpec, ...] = (
    ControlSpec(
        control_id="ad.password_min_length",
        section="ad",
        canonical_path=("ad", "password_min_length"),
        candidate_paths=_ad_candidate_paths(
            "password_min_length", "password_policy", aliases=("min_length",)
        ),
        default_source="group_policy.password_policy.min_length",
        kind="number",
        severity="medium",
        expected={"minimum": 14},
        minimum=14,
    ),
    ControlSpec(
        control_id="ad.password_history_count",
        section="ad",
        canonical_path=("ad", "password_history_count"),
        candidate_paths=_ad_candidate_paths(
            "password_history_count", "password_policy", aliases=("history_count",)
        ),
        default_source="group_policy.password_policy.history_count",
        kind="number",
        severity="medium",
        expected={"minimum": 24},
        minimum=24,
    ),
    ControlSpec(
        control_id="ad.account_lockout_threshold",
        section="ad",
        canonical_path=("ad", "account_lockout_threshold"),
        candidate_paths=_ad_candidate_paths(
            "account_lockout_threshold", "account_lockout"
        ),
        default_source="group_policy.account_lockout.threshold",
        kind="number",
        severity="medium",
        expected={"minimum": 1, "maximum": 10},
        minimum=1,
        maximum=10,
    ),
    ControlSpec(
        control_id="ad.account_lockout_duration_minutes",
        section="ad",
        canonical_path=("ad", "account_lockout_duration_minutes"),
        candidate_paths=_ad_candidate_paths(
            "account_lockout_duration_minutes", "account_lockout"
        ),
        default_source="group_policy.account_lockout.duration_minutes",
        kind="number",
        severity="medium",
        expected={"minimum": 15},
        minimum=15,
    ),
    ControlSpec(
        control_id="ad.recycle_bin_enabled",
        section="ad",
        canonical_path=("ad", "recycle_bin_enabled"),
        candidate_paths=_ad_candidate_paths("recycle_bin_enabled"),
        default_source="domain.recycle_bin_enabled",
        kind="bool",
        severity="medium",
        expected=True,
    ),
    ControlSpec(
        control_id="ad.protected_users_group_present",
        section="ad",
        canonical_path=("ad", "protected_users_group_present"),
        candidate_paths=_ad_candidate_paths("protected_users_group_present"),
        default_source="domain.protected_users_group_present",
        kind="bool",
        severity="medium",
        expected=True,
    ),
    ControlSpec(
        control_id="ad.sysvol_dfrs_enabled",
        section="ad",
        canonical_path=("ad", "sysvol_dfrs_enabled"),
        candidate_paths=_ad_candidate_paths("sysvol_dfrs_enabled"),
        default_source="group_policy.sysvol_dfrs_enabled",
        kind="bool",
        severity="medium",
        expected=True,
    ),
    ControlSpec(
        control_id="ad.windows_laps_enabled",
        section="ad",
        canonical_path=("ad", "windows_laps_enabled"),
        candidate_paths=_ad_candidate_paths("windows_laps_enabled"),
        default_source="group_policy.windows_laps_enabled",
        kind="bool",
        severity="medium",
        expected=True,
    ),
    ControlSpec(
        control_id="ad.ldap_signing",
        section="ad",
        canonical_path=("ad", "ldap_signing"),
        candidate_paths=_ad_candidate_paths("ldap_signing"),
        default_source="group_policy.ldap_signing",
        kind="required",
        severity="high",
        expected="required or enabled",
    ),
    ControlSpec(
        control_id="ad.ldap_channel_binding",
        section="ad",
        canonical_path=("ad", "ldap_channel_binding"),
        candidate_paths=_ad_candidate_paths("ldap_channel_binding"),
        default_source="group_policy.ldap_channel_binding",
        kind="required",
        severity="high",
        expected="required or enabled",
    ),
    ControlSpec(
        control_id="ad.smb_signing",
        section="ad",
        canonical_path=("ad", "smb_signing"),
        candidate_paths=_ad_candidate_paths("smb_signing"),
        default_source="group_policy.smb_signing",
        kind="required",
        severity="high",
        expected="required or enabled",
    ),
    ControlSpec(
        control_id="ad.ntlm_restriction",
        section="ad",
        canonical_path=("ad", "ntlm_restriction"),
        candidate_paths=_ad_candidate_paths("ntlm_restriction"),
        default_source="group_policy.ntlm_restriction",
        kind="required",
        severity="high",
        expected="required or enabled",
    ),
)

HOST_SECURITY_CONTROLS: tuple[ControlSpec, ...] = tuple(
    ControlSpec(
        control_id=control_id,
        section="host",
        canonical_path=("host", control_id.removeprefix("host.")),
        candidate_paths=_host_setting_paths(name),
        default_source=default_source,
        kind="bool",
        severity=severity,
        expected=True,
    )
    for name, control_id, default_source, severity in (
        (
            "firewall_domain_enabled",
            "host.firewall_domain",
            "security_options.firewall_domain_enabled",
            "high",
        ),
        (
            "firewall_private_enabled",
            "host.firewall_private",
            "security_options.firewall_private_enabled",
            "high",
        ),
        (
            "firewall_public_enabled",
            "host.firewall_public",
            "security_options.firewall_public_enabled",
            "high",
        ),
        (
            "defender_realtime_monitoring",
            "host.defender_realtime_monitoring",
            "security_options.defender_realtime_monitoring",
            "high",
        ),
        (
            "uac_enabled",
            "host.uac_enabled",
            "security_options.uac_enabled",
            "medium",
        ),
        (
            "uac_admin_approval_mode",
            "host.uac_admin_approval_mode",
            "security_options.uac_admin_approval_mode",
            "high",
        ),
        (
            "lsa_protection_enabled",
            "host.lsa_protection",
            "security_options.lsa_protection_enabled",
            "high",
        ),
        (
            "credential_guard_enabled",
            "host.credential_guard",
            "security_options.credential_guard_enabled",
            "high",
        ),
        (
            "smb1_disabled",
            "host.smb1_disabled",
            "security_options.smb1_disabled",
            "high",
        ),
        (
            "smb_signing_required",
            "host.smb_signing",
            "security_options.smb_signing_required",
            "high",
        ),
    )
)

AUDIT_POLICY_CONTROLS: tuple[ControlSpec, ...] = tuple(
    ControlSpec(
        control_id=f"audit.{category}.{subcategory}",
        section="audit",
        canonical_path=("audit", category, subcategory),
        candidate_paths=(),
        default_source=f"audit_policy.{category}.{subcategory}",
        kind="audit",
        severity="high",
        expected=expected,
        audit_category=category,
        audit_subcategory=subcategory,
    )
    for category, subcategory, expected in (
        ("Account Logon", "Credential Validation", "success and failure"),
        ("Logon/Logoff", "Logon", "success and failure"),
        ("Logon/Logoff", "Account Lockout", "failure"),
        ("Account Management", "User Account Management", "success and failure"),
        ("Policy Change", "Audit Policy Change", "success and failure"),
        ("Detailed Tracking", "Process Creation", "success"),
    )
)

WINDOWS_GPO_CONTROLS: tuple[ControlSpec, ...] = (
    *AD_GPO_CONTROLS,
    *HOST_SECURITY_CONTROLS,
    *AUDIT_POLICY_CONTROLS,
)

CONTROL_SPECS_BY_POINTER: dict[str, ControlSpec] = {
    spec.pointer: spec for spec in WINDOWS_GPO_CONTROLS
}


def _lookup(value: Any, *path: str | int) -> tuple[bool, Any]:
    """Return nested value distinguishing an absent key from JSON ``null``."""
    current = value
    for part in path:
        if isinstance(current, dict) and isinstance(part, str) and part in current:
            current = current[part]
        elif (
            isinstance(current, list)
            and isinstance(part, int)
            and 0 <= part < len(current)
        ):
            current = current[part]
        else:
            return False, None
    return True, current


def _first_present(
    value: Any, paths: Iterable[Sequence[str | int]]
) -> tuple[bool, Any, str]:
    """Return the first present candidate path in stable caller-provided order."""
    for path in paths:
        present, candidate = _lookup(value, *path)
        if present:
            return True, candidate, ".".join(str(part) for part in path)
    return False, None, ""


def _policy_value(
    snapshot: dict[str, Any], category: str, subcategory: str
) -> tuple[bool, Any, str, tuple[str, ...] | None]:
    """Mirror evaluate_host_security._policy_value case-insensitive lookup."""
    present, policy, policy_source = _first_present(
        snapshot, [("audit_policy",), ("controls", "audit_policy")]
    )
    if not present or not isinstance(policy, dict):
        return False, None, f"audit_policy.{category}.{subcategory}", None
    base_path = tuple(policy_source.split("."))
    category_entry = next(
        (
            (key, value)
            for key, value in policy.items()
            if str(key).casefold() == category.casefold()
        ),
        None,
    )
    if category_entry is None or not isinstance(category_entry[1], dict):
        return False, None, f"audit_policy.{category}.{subcategory}", None
    cat_key, category_value = category_entry
    for sub_key, value in category_value.items():
        if str(sub_key).casefold() == subcategory.casefold():
            return (
                True,
                value,
                f"audit_policy.{category}.{sub_key}",
                (*base_path, str(cat_key), str(sub_key)),
            )
    return False, None, f"audit_policy.{category}.{subcategory}", None


def normalize_audit_value(value: Any) -> str | None:
    """Normalize an audit policy setting string or Success/Failure list.

    Returns ``None`` when ``value`` is not a recognized string or list shape.
    """
    if isinstance(value, str):
        return value.strip().casefold().replace("&", "and")
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        parts = {item.strip().casefold() for item in value}
        if parts == {"success", "failure"}:
            return "success and failure"
        if len(parts) == 1:
            return next(iter(parts))
    return None


def _normalize_control_value(spec: ControlSpec, value: Any) -> Any:
    """Normalize valid string/list forms while preserving invalid types verbatim."""
    if spec.kind == "required" and isinstance(value, str):
        return value.strip().casefold()
    if spec.kind == "audit":
        normalized = normalize_audit_value(value)
        if normalized is not None:
            return normalized
    return copy.deepcopy(value)


def _set_nested(target: dict[str, Any], path: tuple[str, ...], value: Any) -> None:
    cursor = target
    for key in path[:-1]:
        nxt = cursor.get(key)
        if not isinstance(nxt, dict):
            nxt = {}
            cursor[key] = nxt
        cursor = nxt
    cursor[path[-1]] = value


def _delete_path_if_present(target: dict[str, Any], path: tuple[str, ...]) -> None:
    """Delete a leaf path and prune any ancestor dict that becomes empty."""
    if not path:
        return
    parents: list[tuple[dict[str, Any], str]] = []
    cursor: Any = target
    for key in path[:-1]:
        if not isinstance(cursor, dict) or key not in cursor:
            return
        parents.append((cursor, key))
        cursor = cursor[key]
    if not isinstance(cursor, dict) or path[-1] not in cursor:
        return
    del cursor[path[-1]]
    for parent, key in reversed(parents):
        child = parent.get(key)
        if isinstance(child, dict) and not child:
            del parent[key]
        else:
            break


def _has_allowlisted_timestamp(
    snapshot: dict[str, Any], path: tuple[str, ...]
) -> tuple[bool, Any]:
    return _lookup(snapshot, *path)


def normalize_windows_gpo_snapshot(raw_snapshot: dict[str, Any]) -> dict[str, Any]:
    """Normalize a validated Windows/GPO/host-security JSON object into canonical form.

    - Allow-listed capture-time fields (``ALLOWED_TIMESTAMP_PATHS``) are validated as
      timezone-aware RFC 3339 timestamps and stripped for deterministic re-captures.
    - All other fields (including non-allow-listed timestamps such as ``last_modified``)
      are preserved under ``unmapped`` rather than silently dropped (default-deny).
    - Known AD/GPO, host-security, and audit-policy controls resolve in exact reference
      candidate-path order into ``ad``, ``host``, and ``audit`` sections.
    - Absent controls remain absent so downstream evaluation reports missing evidence.
    """
    if not isinstance(raw_snapshot, dict):
        raise InputError("Windows/GPO snapshot root must be a JSON object")
    reject_credential_keys(raw_snapshot)

    remaining = copy.deepcopy(raw_snapshot)

    for ts_path in ALLOWED_TIMESTAMP_PATHS:
        present, ts_value = _has_allowlisted_timestamp(remaining, ts_path)
        if present:
            field_name = ".".join(ts_path)
            if not isinstance(ts_value, str):
                raise InputError(
                    f"Allow-listed timestamp field {field_name!r} must be an "
                    "RFC 3339 string with timezone"
                )
            try:
                normalize_rfc3339_utc(ts_value)
            except InputError as exc:
                raise InputError(f"{exc} at {field_name!r}") from exc
            _delete_path_if_present(remaining, ts_path)

    canonical: dict[str, Any] = {}

    for spec in (*AD_GPO_CONTROLS, *HOST_SECURITY_CONTROLS):
        present, raw_value, _source = _first_present(raw_snapshot, spec.candidate_paths)
        if present:
            _set_nested(
                canonical,
                spec.canonical_path,
                _normalize_control_value(spec, raw_value),
            )
        # Drop all recognized candidate/alias paths from unmapped (including shadowed aliases).
        for candidate in spec.candidate_paths:
            _delete_path_if_present(remaining, candidate)

    for spec in AUDIT_POLICY_CONTROLS:
        assert spec.audit_category is not None and spec.audit_subcategory is not None
        present, raw_value, _source, found_path = _policy_value(
            raw_snapshot, spec.audit_category, spec.audit_subcategory
        )
        if present:
            _set_nested(
                canonical,
                spec.canonical_path,
                _normalize_control_value(spec, raw_value),
            )
            if found_path is not None:
                _delete_path_if_present(remaining, found_path)

    if remaining:
        canonical["unmapped"] = remaining

    return canonical


def _is_finite_json_number(value: Any) -> bool:
    """Return True for arbitrary-precision ints (not bool) and finite floats."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    return False


def _compare_numbers(left: int | float, right: int | float) -> int:
    """Exact numeric comparison avoiding int-to-float OverflowError on huge ints."""
    if type(left) is type(right):
        return -1 if left < right else (1 if left > right else 0)
    lf = Fraction(left)
    rf = Fraction(right)
    return -1 if lf < rf else (1 if lf > rf else 0)


def is_valid_evidence_value(spec: ControlSpec, value: Any) -> bool:
    """Return True iff ``value`` has a valid type for ``spec`` (otherwise ``unknown``)."""
    if spec.kind == "number":
        return _is_finite_json_number(value)
    if spec.kind == "bool":
        return isinstance(value, bool)
    if spec.kind == "required":
        return isinstance(value, (bool, str))
    if spec.kind == "audit":
        return normalize_audit_value(value) is not None
    return True


def _check_control(raw_snapshot: dict[str, Any], spec: ControlSpec) -> dict[str, Any]:
    """Evaluate one ported control against a raw snapshot with reference semantics."""
    if spec.kind == "audit":
        assert spec.audit_category is not None and spec.audit_subcategory is not None
        present, observed, source, _found_path = _policy_value(
            raw_snapshot, spec.audit_category, spec.audit_subcategory
        )
    else:
        present, observed, found_source = _first_present(
            raw_snapshot, spec.candidate_paths
        )
        source = found_source or spec.default_source

    passed: bool | None
    message = ""
    if not present:
        passed = None
        message = "no evidence supplied in the fixture"
    elif spec.kind == "number":
        if isinstance(observed, bool) or not isinstance(observed, (int, float)):
            passed = None
            message = "fixture value must be a number"
        elif isinstance(observed, float) and not math.isfinite(observed):
            passed = None
            message = "fixture value must be a finite number"
        else:
            passed = (
                spec.minimum is None or _compare_numbers(observed, spec.minimum) >= 0
            ) and (
                spec.maximum is None or _compare_numbers(observed, spec.maximum) <= 0
            )
            if not passed:
                message = "value is outside the expected baseline"
    elif spec.kind == "bool":
        if not isinstance(observed, bool):
            passed = None
            message = "fixture value must be a JSON boolean"
        else:
            passed = observed
            if not passed:
                message = "setting is disabled"
    elif spec.kind == "required":
        if not isinstance(observed, (bool, str)):
            passed = None
            message = "fixture value must be a boolean or a required/enabled string"
        else:
            normalized = (
                observed.strip().casefold() if isinstance(observed, str) else ""
            )
            passed = observed is True or normalized in _REQUIRED_STRINGS
            if not passed:
                message = "setting is not required or enabled"
    elif spec.kind == "audit":
        normalized_audit = normalize_audit_value(observed)
        if normalized_audit is None:
            passed = None
            message = (
                "audit value must be a string or a list of Success/Failure strings"
            )
        else:
            passed = normalized_audit == spec.expected
            if not passed:
                message = (
                    f"audit setting is {normalized_audit!r}, "
                    f"not the required {spec.expected!r}"
                )
    else:
        raise InputError(f"Unsupported control kind: {spec.kind!r}")

    status = "pass" if passed is True else "fail" if passed is False else "unknown"
    record: dict[str, Any] = {
        "control": spec.control_id,
        "status": status,
        "severity": spec.severity,
        "expected": spec.expected,
        "observed": observed if present else None,
        "source": source,
    }
    if passed is not True:
        record["message"] = message
    return record


def evaluate_windows_gpo_controls(
    raw_snapshot: dict[str, Any],
    *,
    profile: str = "all",
) -> tuple[dict[str, Any], int]:
    """Evaluate raw snapshot against ported reference control specs for parity checks.

    ``profile`` selects ``"ad"`` (12 AD/GPO controls), ``"host"`` (16 host/audit controls),
    or ``"all"`` (all 28 controls).
    """
    if not isinstance(raw_snapshot, dict):
        raise InputError("Windows/GPO snapshot root must be a JSON object")
    reject_credential_keys(raw_snapshot)
    if profile == "ad":
        specs = AD_GPO_CONTROLS
    elif profile == "host":
        specs = (*HOST_SECURITY_CONTROLS, *AUDIT_POLICY_CONTROLS)
    elif profile == "all":
        specs = WINDOWS_GPO_CONTROLS
    else:
        raise InputError(f"Unknown Windows/GPO evaluation profile: {profile!r}")

    checks = [_check_control(raw_snapshot, spec) for spec in specs]
    failures = [c for c in checks if c["status"] == "fail"]
    unknowns = [c for c in checks if c["status"] == "unknown"]
    if failures:
        status = "non_compliant"
    elif unknowns:
        status = "insufficient_evidence"
    else:
        status = "compliant"

    report = {
        "status": status,
        "ok": status == "compliant",
        "summary": {
            "controls_evaluated": len(checks),
            "passed": sum(c["status"] == "pass" for c in checks),
            "failed": len(failures),
            "unknown": len(unknowns),
        },
        "checks": checks,
    }
    return report, 0 if status == "compliant" else 1


def annotate_windows_gpo_records(
    records: list[DriftRecord],
    *,
    baseline: Any | None = None,
) -> list[DriftRecord]:
    """Propagate ``insufficient_evidence`` while preserving baseline-derived severities.

    - Missing controls (``change_type == "removed"``) retain ``drift_type="removed-control"``
      and receive ``status = "insufficient_evidence"``, mirroring reference ``unknown`` status.
    - Present controls with invalid evidence value types are reclassified to
      ``drift_type = "insufficient_evidence"`` and ``status = "insufficient_evidence"``;
      when ``baseline`` is supplied, severity is re-resolved from the baseline for
      ``"insufficient_evidence"`` (never overwritten with hardcoded ``ControlSpec.severity``).
    - Existing baseline-derived ``severity`` and ``severity_source`` values and
      ``accept_expired`` annotations are preserved.
    """
    from config_drift_detector.baseline import (
        DRIFT_TYPE_INSUFFICIENT_EVIDENCE,
        resolve_severity,
    )

    annotated: list[DriftRecord] = []
    for record in records:
        spec = CONTROL_SPECS_BY_POINTER.get(record.pointer)
        if spec is None:
            annotated.append(record)
            continue

        status = record.status
        drift_type = record.drift_type
        severity = record.severity
        severity_source = record.severity_source

        if record.change_type == "removed":
            status = "insufficient_evidence"
        elif not is_valid_evidence_value(spec, record.observed):
            if baseline is None:
                raise InputError(
                    f"baseline is required to reclassify windows-gpo control "
                    f"{record.pointer!r} to insufficient_evidence"
                )
            status = "insufficient_evidence"
            drift_type = DRIFT_TYPE_INSUFFICIENT_EVIDENCE
            severity, severity_source = resolve_severity(
                baseline, record.pointer, DRIFT_TYPE_INSUFFICIENT_EVIDENCE
            )

        if severity is None:
            if baseline is not None and drift_type is not None:
                severity, severity_source = resolve_severity(
                    baseline, record.pointer, drift_type
                )
            else:
                raise InputError(
                    f"Missing baseline-derived severity for windows-gpo control {record.pointer!r}"
                )

        annotated.append(
            DriftRecord(
                pointer=record.pointer,
                change_type=record.change_type,
                expected=record.expected,
                observed=record.observed,
                status=status,
                severity=severity,
                drift_type=drift_type,
                severity_source=severity_source,
                accept_expired=record.accept_expired,
                accept_owner=record.accept_owner,
                accept_expires_at=record.accept_expires_at,
            )
        )
    return annotated


class WindowsGpoAdapter:
    """Strict JSON adapter for Windows/GPO/host-security exports."""

    name: str = "windows-gpo"
    extensions: tuple[str, ...] = ()
    capture_guidance: str = _WINDOWS_GPO_CAPTURE_GUIDANCE
    allowed_timestamp_fields: tuple[str, ...] = tuple(
        ".".join(path) for path in ALLOWED_TIMESTAMP_PATHS
    )

    def parse(self, raw: str, *, source_label: str = "input") -> dict[str, Any]:
        raw_obj = strict_json_loads(raw, source_label=source_label)
        return normalize_windows_gpo_snapshot(raw_obj)

    def load(self, path: str | Path, *, source_label: str = "input") -> dict[str, Any]:
        raw = read_utf8_source(path, source_label=source_label)
        return self.parse(raw, source_label=source_label)
