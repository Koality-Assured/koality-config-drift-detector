"""Parity and hardening tests for the Slice 2 ``windows-gpo`` adapter port.

All fixtures are 100% synthetic (no real hostnames, domains, SIDs, or secrets).
The reference oracle functions below faithfully reproduce the exact check
semantics and severities of ``ai-router`` ``scripts/windows-security/``
(``_common.py``, ``evaluate_ad_gpo_snapshot.py``, and ``evaluate_host_security.py``)
so parity tests run identically offline in CI without cross-repo dependencies.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable, Sequence

import pytest

from config_drift_detector.adapters import get_adapter
from config_drift_detector.baseline import load_baseline_file, parse_baseline_v1
from config_drift_detector.envelope import validate_envelope
from config_drift_detector.model import MAX_JSON_DEPTH, InputError
from config_drift_detector.windows_gpo import (
    AD_GPO_CONTROLS,
    ALLOWED_TIMESTAMP_PATHS,
    AUDIT_POLICY_CONTROLS,
    CONTROL_SPECS_BY_POINTER,
    HOST_SECURITY_CONTROLS,
    WindowsGpoAdapter,
    evaluate_windows_gpo_controls,
    normalize_windows_gpo_snapshot,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "tests" / "fixtures"
WIN_TEMPLATE = REPO_ROOT / "examples" / "windows-gpo-baseline-template.json"


# ---------------------------------------------------------------------------
# Self-contained reference oracle matching scripts/windows-security/
# ---------------------------------------------------------------------------


def _ref_lookup(value: Any, *path: str | int) -> tuple[bool, Any]:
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


def _ref_first_present(
    value: Any, paths: Iterable[Sequence[str | int]]
) -> tuple[bool, Any, str]:
    for path in paths:
        present, candidate = _ref_lookup(value, *path)
        if present:
            return True, candidate, ".".join(str(part) for part in path)
    return False, None, ""


def _ref_ad_paths(
    name: str, *nested: str, aliases: Sequence[str] = ()
) -> list[tuple[str, ...]]:
    paths: list[tuple[str, ...]] = [("controls", name)]
    if nested:
        leaves = (name, *aliases)
        paths.extend(("group_policy", *nested, leaf) for leaf in leaves)
        paths.extend((*nested, leaf) for leaf in leaves)
    else:
        paths.append(("group_policy", name))
    paths.append(("domain", name))
    return paths


def _ref_eval_ad(snapshot: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], int]:
    checks: dict[str, dict[str, Any]] = {}

    def add(control: str, passed: bool | None, severity: str, source: str) -> None:
        status = "pass" if passed is True else "fail" if passed is False else "unknown"
        checks[control] = {"status": status, "severity": severity, "source": source}

    for control, name, nested, aliases, default_src, minimum, maximum in (
        (
            "ad.password_min_length",
            "password_min_length",
            "password_policy",
            ("min_length",),
            "group_policy.password_policy.min_length",
            14,
            None,
        ),
        (
            "ad.password_history_count",
            "password_history_count",
            "password_policy",
            ("history_count",),
            "group_policy.password_policy.history_count",
            24,
            None,
        ),
        (
            "ad.account_lockout_threshold",
            "account_lockout_threshold",
            "account_lockout",
            (),
            "group_policy.account_lockout.threshold",
            1,
            10,
        ),
        (
            "ad.account_lockout_duration_minutes",
            "account_lockout_duration_minutes",
            "account_lockout",
            (),
            "group_policy.account_lockout.duration_minutes",
            15,
            None,
        ),
    ):
        present, observed, src = _ref_first_present(
            snapshot, _ref_ad_paths(name, nested, aliases=aliases)
        )
        if (
            not present
            or isinstance(observed, bool)
            or not isinstance(observed, (int, float))
        ):
            passed: bool | None = None
        else:
            passed = (minimum is None or observed >= minimum) and (
                maximum is None or observed <= maximum
            )
        add(control, passed, "medium", src or default_src)

    for name, default_src in (
        ("recycle_bin_enabled", "domain.recycle_bin_enabled"),
        ("protected_users_group_present", "domain.protected_users_group_present"),
        ("sysvol_dfrs_enabled", "group_policy.sysvol_dfrs_enabled"),
        ("windows_laps_enabled", "group_policy.windows_laps_enabled"),
    ):
        present, observed, src = _ref_first_present(snapshot, _ref_ad_paths(name))
        passed = observed if present and isinstance(observed, bool) else None
        add(f"ad.{name}", passed, "medium", src or default_src)

    for name, default_src in (
        ("ldap_signing", "group_policy.ldap_signing"),
        ("ldap_channel_binding", "group_policy.ldap_channel_binding"),
        ("smb_signing", "group_policy.smb_signing"),
        ("ntlm_restriction", "group_policy.ntlm_restriction"),
    ):
        present, observed, src = _ref_first_present(snapshot, _ref_ad_paths(name))
        if not present or not isinstance(observed, (bool, str)):
            passed = None
        else:
            norm = observed.strip().casefold() if isinstance(observed, str) else ""
            passed = observed is True or norm in {"required", "enabled", "enforced"}
        add(f"ad.{name}", passed, "high", src or default_src)

    exit_code = 0 if all(c["status"] == "pass" for c in checks.values()) else 1
    return checks, exit_code


def _ref_eval_host(snapshot: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], int]:
    checks: dict[str, dict[str, Any]] = {}

    for name, control, default_src, severity in (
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
        ("uac_enabled", "host.uac_enabled", "security_options.uac_enabled", "medium"),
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
    ):
        present, observed, src = _ref_first_present(
            snapshot,
            [("controls", name), ("security_options", name), ("settings", name)],
        )
        passed: bool | None = (
            observed if present and isinstance(observed, bool) else None
        )
        status = "pass" if passed is True else "fail" if passed is False else "unknown"
        checks[control] = {
            "status": status,
            "severity": severity,
            "source": src or default_src,
        }

    for category, subcategory, expected in (
        ("Account Logon", "Credential Validation", "success and failure"),
        ("Logon/Logoff", "Logon", "success and failure"),
        ("Logon/Logoff", "Account Lockout", "failure"),
        ("Account Management", "User Account Management", "success and failure"),
        ("Policy Change", "Audit Policy Change", "success and failure"),
        ("Detailed Tracking", "Process Creation", "success"),
    ):
        present, policy, _ = _ref_first_present(
            snapshot, [("audit_policy",), ("controls", "audit_policy")]
        )
        found = False
        observed = None
        source = f"audit_policy.{category}.{subcategory}"
        if present and isinstance(policy, dict):
            cat_val = next(
                (
                    v
                    for k, v in policy.items()
                    if str(k).casefold() == category.casefold()
                ),
                None,
            )
            if isinstance(cat_val, dict):
                for key, val in cat_val.items():
                    if str(key).casefold() == subcategory.casefold():
                        found = True
                        observed = val
                        source = f"audit_policy.{category}.{key}"
                        break
        norm: str | None = None
        if isinstance(observed, str):
            norm = observed.strip().casefold().replace("&", "and")
        elif isinstance(observed, list) and all(isinstance(i, str) for i in observed):
            parts = {i.strip().casefold() for i in observed}
            if parts == {"success", "failure"}:
                norm = "success and failure"
            elif len(parts) == 1:
                norm = next(iter(parts))
        if not found or norm is None:
            passed = None
        else:
            passed = norm == expected
        status = "pass" if passed is True else "fail" if passed is False else "unknown"
        checks[f"audit.{category}.{subcategory}"] = {
            "status": status,
            "severity": "high",
            "source": source,
        }

    exit_code = 0 if all(c["status"] == "pass" for c in checks.values()) else 1
    return checks, exit_code


def _run_cbdd(
    *args: str,
    stdin_bytes: bytes | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "config_drift_detector.cli", *args],
        input=stdin_bytes,
        capture_output=True,
        check=False,
        env=env,
    )


def _write_subset_baseline(path: Path, section_prefixes: tuple[str, ...]) -> Path:
    full = json.loads(WIN_TEMPLATE.read_text(encoding="utf-8"))
    subset = {
        "baseline_version": full["baseline_version"],
        "baseline_profile": "synthetic-parity-subset",
        "severity_map": full["severity_map"],
        "rules": {
            ptr: rule
            for ptr, rule in full["rules"].items()
            if ptr.startswith(section_prefixes)
        },
        "accept_list": [],
    }
    path.write_text(json.dumps(subset), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Registry, template, and parity tests
# ---------------------------------------------------------------------------


def test_windows_gpo_adapter_registered_and_template_valid() -> None:
    adapter = get_adapter("windows-gpo")
    assert isinstance(adapter, WindowsGpoAdapter)
    assert adapter.name == "windows-gpo"
    assert adapter.extensions == ()
    assert adapter.allowed_timestamp_fields
    assert "group_policy.password" in adapter.capture_guidance

    baseline = load_baseline_file(str(WIN_TEMPLATE))
    assert baseline.baseline_version == "1.0.0"
    assert baseline.baseline_profile == "example-windows-gpo-synthetic"
    assert len(baseline.rules) == 28
    assert set(baseline.rules) == set(CONTROL_SPECS_BY_POINTER)
    assert len(AD_GPO_CONTROLS) == 12
    assert len(HOST_SECURITY_CONTROLS) == 10
    assert len(AUDIT_POLICY_CONTROLS) == 6


@pytest.mark.parametrize(
    "fixture_name",
    ["windows_ad_gpo_compliant.json", "windows_ad_gpo_drift.json"],
)
def test_parity_ad_gpo_fixtures_match_reference_and_cli_envelope(
    fixture_name: str, tmp_path: Path
) -> None:
    fixture_path = FIXTURES / fixture_name
    raw = json.loads(fixture_path.read_text(encoding="utf-8"))

    ref_checks, ref_exit = _ref_eval_ad(raw)
    ported_report, ported_exit = evaluate_windows_gpo_controls(raw, profile="ad")
    assert ported_exit == ref_exit
    ported_by_control = {c["control"]: c for c in ported_report["checks"]}
    assert set(ported_by_control) == set(ref_checks)
    for control_id, expected in ref_checks.items():
        actual = ported_by_control[control_id]
        assert actual["status"] == expected["status"], control_id
        assert actual["severity"] == expected["severity"], control_id
        assert actual["source"] == expected["source"], control_id

    ad_baseline = _write_subset_baseline(tmp_path / "ad_base.json", ("/ad/",))
    res = _run_cbdd(
        "detect",
        str(fixture_path),
        "--adapter",
        "windows-gpo",
        "--baseline",
        str(ad_baseline),
    )
    assert res.returncode == ref_exit
    assert res.stderr == b""
    assert b"\r" not in res.stdout
    env = json.loads(res.stdout.decode("utf-8"))
    assert validate_envelope(env) == []

    # Verify per-finding status & severity parity against reference oracle.
    expected_nonpass = {
        spec.pointer: ref_checks[spec.control_id]
        for spec in AD_GPO_CONTROLS
        if ref_checks[spec.control_id]["status"] != "pass"
    }
    findings_by_ptr = {f["ext_drift_pointer"]: f for f in env["findings"]}
    assert set(findings_by_ptr) == set(expected_nonpass)
    for pointer, ref_item in expected_nonpass.items():
        finding = findings_by_ptr[pointer]
        assert finding["severity"] == ref_item["severity"], pointer
        if ref_item["status"] == "unknown":
            assert finding["ext_drift_status"] == "insufficient_evidence", pointer
        else:
            assert "ext_drift_status" not in finding, pointer


@pytest.mark.parametrize(
    "fixture_name",
    ["windows_host_compliant.json", "windows_host_drift.json"],
)
def test_parity_host_security_fixtures_match_reference_and_cli_envelope(
    fixture_name: str, tmp_path: Path
) -> None:
    fixture_path = FIXTURES / fixture_name
    raw = json.loads(fixture_path.read_text(encoding="utf-8"))

    ref_checks, ref_exit = _ref_eval_host(raw)
    ported_report, ported_exit = evaluate_windows_gpo_controls(raw, profile="host")
    assert ported_exit == ref_exit
    ported_by_control = {c["control"]: c for c in ported_report["checks"]}
    assert set(ported_by_control) == set(ref_checks)
    for control_id, expected in ref_checks.items():
        actual = ported_by_control[control_id]
        assert actual["status"] == expected["status"], control_id
        assert actual["severity"] == expected["severity"], control_id
        assert actual["source"] == expected["source"], control_id

    host_baseline = _write_subset_baseline(
        tmp_path / "host_base.json", ("/host/", "/audit/")
    )
    res = _run_cbdd(
        "detect",
        str(fixture_path),
        "--adapter",
        "windows-gpo",
        "--baseline",
        str(host_baseline),
    )
    assert res.returncode == ref_exit
    assert res.stderr == b""
    assert b"\r" not in res.stdout
    env = json.loads(res.stdout.decode("utf-8"))
    assert validate_envelope(env) == []

    expected_nonpass = {
        spec.pointer: ref_checks[spec.control_id]
        for spec in (*HOST_SECURITY_CONTROLS, *AUDIT_POLICY_CONTROLS)
        if ref_checks[spec.control_id]["status"] != "pass"
    }
    findings_by_ptr = {f["ext_drift_pointer"]: f for f in env["findings"]}
    assert set(findings_by_ptr) == set(expected_nonpass)
    for pointer, ref_item in expected_nonpass.items():
        finding = findings_by_ptr[pointer]
        assert finding["severity"] == ref_item["severity"], pointer
        if ref_item["status"] == "unknown":
            assert finding["ext_drift_status"] == "insufficient_evidence", pointer
        else:
            assert "ext_drift_status" not in finding, pointer


def test_combined_ad_and_host_snapshot_cli_byte_identical(tmp_path: Path) -> None:
    ad_raw = json.loads((FIXTURES / "windows_ad_gpo_compliant.json").read_text("utf-8"))
    host_raw = json.loads((FIXTURES / "windows_host_compliant.json").read_text("utf-8"))
    combined = {**ad_raw, **host_raw}
    snap_path = tmp_path / "combined.json"
    snap_path.write_text(json.dumps(combined), encoding="utf-8")

    res1 = _run_cbdd(
        "detect",
        str(snap_path),
        "--adapter",
        "windows-gpo",
        "--baseline",
        str(WIN_TEMPLATE),
    )
    res2 = _run_cbdd(
        "detect",
        str(snap_path),
        "--adapter",
        "windows-gpo",
        "--baseline",
        str(WIN_TEMPLATE),
    )
    assert res1.returncode == 0
    assert res1.stdout == res2.stdout
    assert b"\r" not in res1.stdout
    env = json.loads(res1.stdout.decode("utf-8"))
    assert validate_envelope(env) == []
    assert env["findings"] == []

    # Empty snapshot triggers insufficient_evidence across all 28 controls.
    empty = tmp_path / "empty.json"
    empty.write_text("{}", encoding="utf-8")
    res_empty = _run_cbdd(
        "detect",
        str(empty),
        "--adapter",
        "windows-gpo",
        "--baseline",
        str(WIN_TEMPLATE),
    )
    assert res_empty.returncode == 1
    env_empty = json.loads(res_empty.stdout.decode("utf-8"))
    assert validate_envelope(env_empty) == []
    assert len(env_empty["findings"]) == 28
    assert all(
        f["ext_drift_status"] == "insufficient_evidence" for f in env_empty["findings"]
    )
    assert all(f["ext_drift_change_type"] == "removed" for f in env_empty["findings"])


def test_candidate_path_alias_precedence_and_normalization() -> None:
    # controls.* beats group_policy.password_policy.* which beats password_policy.* and domain.*
    snap_controls_wins = {
        "controls": {"password_min_length": 16, "ldap_signing": "  EnFoRcEd  "},
        "group_policy": {
            "password_policy": {"min_length": 8},
            "ldap_signing": "disabled",
        },
        "password_policy": {"min_length": 4},
        "domain": {"password_min_length": 2},
    }
    norm = normalize_windows_gpo_snapshot(snap_controls_wins)
    assert norm == {
        "ad": {
            "ldap_signing": "enforced",
            "password_min_length": 16,
        }
    }

    # Short aliases vs canonical names under group_policy.password_policy
    snap_gp_canonical = {
        "group_policy": {
            "password_policy": {
                "password_min_length": 14,
                "min_length": 8,
                "password_history_count": 24,
                "history_count": 10,
            }
        }
    }
    rep, _ = evaluate_windows_gpo_controls(snap_gp_canonical, profile="ad")
    by_ctrl = {c["control"]: c for c in rep["checks"]}
    assert by_ctrl["ad.password_min_length"]["status"] == "pass"
    assert (
        by_ctrl["ad.password_min_length"]["source"]
        == "group_policy.password_policy.password_min_length"
    )
    assert by_ctrl["ad.password_history_count"]["status"] == "pass"
    assert (
        by_ctrl["ad.password_history_count"]["source"]
        == "group_policy.password_policy.password_history_count"
    )

    # Top-level password_policy alias fallback
    snap_top_alias = {"password_policy": {"min_length": 15, "history_count": 24}}
    rep2, _ = evaluate_windows_gpo_controls(snap_top_alias, profile="ad")
    by_ctrl2 = {c["control"]: c for c in rep2["checks"]}
    assert by_ctrl2["ad.password_min_length"]["source"] == "password_policy.min_length"
    assert (
        by_ctrl2["ad.password_history_count"]["source"]
        == "password_policy.history_count"
    )

    # Case-insensitive audit_policy lookup & JSON null preserved as present (unknown)
    snap_case = {
        "audit_policy": {
            "logon/logoff": {"LOGON": ["Failure", "Success"]},
        },
        "controls": {"recycle_bin_enabled": None},
    }
    norm_case = normalize_windows_gpo_snapshot(snap_case)
    assert norm_case == {
        "ad": {"recycle_bin_enabled": None},
        "audit": {"Logon/Logoff": {"Logon": "success and failure"}},
    }

    # Empty top-level audit_policy does NOT fall through to controls.audit_policy (parity!)
    snap_shadow = {
        "audit_policy": {},
        "controls": {
            "audit_policy": {"Logon/Logoff": {"Logon": "Success and Failure"}}
        },
    }
    ref_host, _ = _ref_eval_host(snap_shadow)
    ported_host, _ = evaluate_windows_gpo_controls(snap_shadow, profile="host")
    ported_by_ctrl = {c["control"]: c for c in ported_host["checks"]}
    assert ref_host["audit.Logon/Logoff.Logon"]["status"] == "unknown"
    assert ported_by_ctrl["audit.Logon/Logoff.Logon"]["status"] == "unknown"


def test_timestamp_allowlist_default_deny_and_byte_identical_recapture(
    tmp_path: Path,
) -> None:
    base_snap = json.loads(
        (FIXTURES / "windows_ad_gpo_compliant.json").read_text("utf-8")
    )

    # Allow-listed timestamps normalize away -> byte-identical envelope across captures.
    snap_a = dict(base_snap, captured_at="2026-12-29T01:00:00Z")
    snap_b = dict(
        base_snap,
        captured_at="2026-12-30T23:59:59+05:30",
        metadata={"exported_at": "2026-12-30T18:29:59Z"},
    )
    path_a = tmp_path / "snap_a.json"
    path_b = tmp_path / "snap_b.json"
    path_a.write_text(json.dumps(snap_a), encoding="utf-8")
    path_b.write_text(json.dumps(snap_b), encoding="utf-8")

    ad_base = _write_subset_baseline(tmp_path / "ad_base.json", ("/ad/",))
    res_a = _run_cbdd(
        "detect",
        "-",
        "--adapter",
        "windows-gpo",
        "--baseline",
        str(ad_base),
        stdin_bytes=path_a.read_bytes(),
    )
    res_b = _run_cbdd(
        "detect",
        "-",
        "--adapter",
        "windows-gpo",
        "--baseline",
        str(ad_base),
        stdin_bytes=path_b.read_bytes(),
    )
    assert res_a.returncode == 0
    assert res_b.returncode == 0
    assert res_a.stdout == res_b.stdout

    # Non-allow-listed timestamps MUST remain visible under unmapped (default-deny).
    snap_unlisted = dict(
        base_snap,
        last_modified="2026-12-29T12:00:00Z",
        when_changed="2026-12-29T12:00:00Z",
        metadata={"run_id": "synthetic-run-1"},
    )
    norm = normalize_windows_gpo_snapshot(snap_unlisted)
    assert norm["unmapped"] == {
        "last_modified": "2026-12-29T12:00:00Z",
        "metadata": {"run_id": "synthetic-run-1"},
        "when_changed": "2026-12-29T12:00:00Z",
    }

    # Invalid allow-listed timestamps fail closed with InputError / exit 2 without echoing value.
    adapter = WindowsGpoAdapter()
    for path_tuple in ALLOWED_TIMESTAMP_PATHS[:2]:
        bad_val = "2026-12-29T12:00:00"  # naive timestamp
        bad = {path_tuple[0]: bad_val}
        with pytest.raises(InputError) as exc_info:
            adapter.parse(json.dumps(bad))
        assert path_tuple[0] in str(exc_info.value)
        assert bad_val not in str(exc_info.value)
        bad_type = {path_tuple[0]: 12345}
        with pytest.raises(InputError):
            adapter.parse(json.dumps(bad_type))

    # UTC overflow and non-RFC-3339 / Arabic-Indic timestamps exit 2 via CLI (never exit 1).
    for ts_label, bad_ts in (
        ("overflow_high", "9999-12-31T23:59:59-05:00"),
        ("overflow_low", "0001-01-01T00:00:00+05:00"),
        ("arabic_indic", "\u0662\u0660\u0662\u0666-12-29T12:00:00Z"),
        ("no_colon_offset", "2026-12-29T12:00:00+0500"),
    ):
        bad_file = tmp_path / f"ts_{ts_label}.json"
        bad_file.write_text(json.dumps({**base_snap, "captured_at": bad_ts}), "utf-8")
        res_ts = _run_cbdd(
            "detect",
            str(bad_file),
            "--adapter",
            "windows-gpo",
            "--baseline",
            str(ad_base),
        )
        assert res_ts.returncode == 2, f"{ts_label} returned {res_ts.returncode}"
        assert bad_ts.encode("utf-8") not in res_ts.stderr
        err_ts = json.loads(res_ts.stderr.decode("utf-8"))
        assert err_ts["ok"] is False
        assert "captured_at" in err_ts["error"]

    res_ingested_overflow = _run_cbdd(
        "detect",
        str(FIXTURES / "windows_ad_gpo_compliant.json"),
        "--adapter",
        "windows-gpo",
        "--baseline",
        str(ad_base),
        "--ingested-at",
        "9999-12-31T23:59:59-05:00",
    )
    assert res_ingested_overflow.returncode == 2
    assert b"9999-12-31T23:59:59-05:00" not in res_ingested_overflow.stderr
    assert json.loads(res_ingested_overflow.stderr.decode("utf-8"))["ok"] is False


def test_credential_guard_and_legacy_group_policy_password_quirk(
    tmp_path: Path,
) -> None:
    sentinel = "SYNTHETIC-WIN-CRED-99999"
    cases = (
        (
            {"group_policy": {"password": {"min_length": 14}}},
            "/group_policy/password",
        ),
        (
            {"controls": {"secret": sentinel}},
            "/controls/secret",
        ),
        (
            {"domain": {"accounts": [{"password": sentinel}]}},
            "/domain/accounts/0/password",
        ),
    )
    out_file = tmp_path / "must_not_exist.json"
    for payload, expected_ptr in cases:
        # Direct API calls must also reject credential keys without echoing raw values.
        with pytest.raises(InputError) as norm_exc:
            normalize_windows_gpo_snapshot(payload)
        assert sentinel not in str(norm_exc.value)
        assert expected_ptr in str(norm_exc.value)

        with pytest.raises(InputError) as eval_exc:
            evaluate_windows_gpo_controls(payload, profile="ad")
        assert sentinel not in str(eval_exc.value)
        assert expected_ptr in str(eval_exc.value)

        bad_file = tmp_path / "cred.json"
        bad_file.write_text(json.dumps(payload), encoding="utf-8")
        res = _run_cbdd(
            "detect",
            str(bad_file),
            "--adapter",
            "windows-gpo",
            "--baseline",
            str(WIN_TEMPLATE),
            "--out",
            str(out_file),
        )
        assert res.returncode == 2
        assert not out_file.exists()
        assert sentinel.encode("utf-8") not in res.stderr
        err = json.loads(res.stderr.decode("utf-8"))
        assert err["ok"] is False
        assert expected_ptr in err["error"]


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        (
            "dup_key",
            b'{"domain": {"recycle_bin_enabled": true, "recycle_bin_enabled": false}}',
        ),
        ("nan", b'{"controls": {"password_min_length": NaN}}'),
        ("inf", b'{"controls": {"password_min_length": Infinity}}'),
        ("overflow", b'{"controls": {"password_min_length": 1e999}}'),
        ("lone_surrogate", b'{"controls": {"ldap_signing": "\\uD800"}}'),
        (
            "depth",
            ('{"a":' * (MAX_JSON_DEPTH + 2) + "1" + "}" * (MAX_JSON_DEPTH + 2)).encode(
                "utf-8"
            ),
        ),
        ("huge_int", b'{"controls": {"password_min_length": ' + b"9" * 5000 + b"}}"),
        ("utf8_bom", b'\xef\xbb\xbf{"controls": {}}'),
        ("control_char", b'{"controls": {"ldap_signing": "req\x07uired"}}'),
        ("invalid_utf8", b'{"controls": "\xff\xfe"}'),
        ("array_root", b"[]"),
    ],
)
def test_windows_gpo_strict_json_hardening_exit_2(
    label: str, payload: bytes, tmp_path: Path
) -> None:
    bad_file = tmp_path / f"{label}.json"
    bad_file.write_bytes(payload)
    res = _run_cbdd(
        "detect",
        str(bad_file),
        "--adapter",
        "windows-gpo",
        "--baseline",
        str(WIN_TEMPLATE),
    )
    assert res.returncode == 2, f"{label} returned {res.returncode}"
    assert res.stdout == b""
    assert json.loads(res.stderr.decode("utf-8"))["ok"] is False


def test_windows_gpo_binary_utf8_lf_under_cp1252(tmp_path: Path) -> None:
    baseline = tmp_path / "uni_base.json"
    baseline.write_text(
        json.dumps(
            {
                "baseline_version": "1.0.0",
                "baseline_profile": "synthetic-unicode",
                "severity_map": {
                    "changed-value": "medium",
                    "removed-control": "high",
                    "added-control": "low",
                    "unapproved-value": "high",
                    "insufficient_evidence": "medium",
                },
                "rules": {
                    "/ad/ldap_signing": {"expected": "caf\u00e9-\u65e5\u672c\u8a9e"}
                },
            }
        ),
        encoding="utf-8",
    )
    snap = tmp_path / "uni_snap.json"
    snap.write_text(
        json.dumps({"controls": {"ldap_signing": "h\u00e9llo-\u2014"}}),
        encoding="utf-8",
    )
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "cp1252"
    res = _run_cbdd(
        "detect",
        str(snap),
        "--adapter",
        "windows-gpo",
        "--baseline",
        str(baseline),
        env=env,
    )
    assert res.returncode == 1
    assert res.stderr == b""
    assert b"\r" not in res.stdout
    assert "caf\u00e9-\u65e5\u672c\u8a9e".encode("utf-8") in res.stdout
    assert "h\u00e9llo-\u2014".encode("utf-8") in res.stdout


@pytest.mark.skipif(os.name != "nt", reason="NTFS junctions are Windows-only")
def test_windows_gpo_rejects_ntfs_junction_exit_2(tmp_path: Path) -> None:
    import _winapi

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    snap = real_dir / "snap.json"
    snap.write_text(
        (FIXTURES / "windows_ad_gpo_compliant.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    junction_dir = tmp_path / "junction_dir"
    _winapi.CreateJunction(str(real_dir), str(junction_dir))

    res = _run_cbdd(
        "detect",
        str(junction_dir / "snap.json"),
        "--adapter",
        "windows-gpo",
        "--baseline",
        str(WIN_TEMPLATE),
    )
    assert res.returncode == 2
    err = json.loads(res.stderr.decode("utf-8"))
    assert err["ok"] is False
    assert "symlink or reparse point" in err["error"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink check")
def test_windows_gpo_rejects_symlink_exit_2(tmp_path: Path) -> None:
    target = tmp_path / "real.json"
    target.write_text(
        (FIXTURES / "windows_ad_gpo_compliant.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    link = tmp_path / "link.json"
    link.symlink_to(target)

    res = _run_cbdd(
        "detect",
        str(link),
        "--adapter",
        "windows-gpo",
        "--baseline",
        str(WIN_TEMPLATE),
    )
    assert res.returncode == 2
    err = json.loads(res.stderr.decode("utf-8"))
    assert err["ok"] is False
    assert "symlink or reparse point" in err["error"]


def test_windows_gpo_accept_list_and_custom_baseline_rule(tmp_path: Path) -> None:
    # Consumer overrides password_min_length to 16; snapshot has 14 -> drift (not hardcoded 14).
    custom_doc = {
        "baseline_version": "1.0.0",
        "baseline_profile": "synthetic-custom-org-profile",
        "severity_map": {
            "changed-value": "medium",
            "removed-control": "high",
            "added-control": "low",
            "unapproved-value": "high",
            "insufficient_evidence": "medium",
        },
        "rules": {
            "/ad/password_min_length": {"minimum": 16},
        },
        "accept_list": [
            {
                "pointer": "/ad/password_min_length",
                "observed": 14,
                "owner": "example-ad-team",
                "justification": "Synthetic temporary exception for migration window.",
                "expires_at": "2027-06-30",
            }
        ],
    }
    custom_base = parse_baseline_v1(custom_doc)
    assert custom_base.baseline_profile == "synthetic-custom-org-profile"
    base_file = tmp_path / "custom_base.json"
    base_file.write_text(json.dumps(custom_doc), encoding="utf-8")

    # Active accept-list suppresses matching drift -> exit 0, empty findings.
    res_active = _run_cbdd(
        "detect",
        str(FIXTURES / "windows_ad_gpo_compliant.json"),
        "--adapter",
        "windows-gpo",
        "--baseline",
        str(base_file),
        "--as-of",
        "2026-12-29",
    )
    assert res_active.returncode == 0
    env_active = json.loads(res_active.stdout.decode("utf-8"))
    assert validate_envelope(env_active) == []
    assert env_active["findings"] == []

    # Expired accept-list emits finding flagged insufficient_evidence -> exit 1.
    res_expired = _run_cbdd(
        "detect",
        str(FIXTURES / "windows_ad_gpo_compliant.json"),
        "--adapter",
        "windows-gpo",
        "--baseline",
        str(base_file),
        "--as-of",
        "2027-07-01",
    )
    assert res_expired.returncode == 1
    env_expired = json.loads(res_expired.stdout.decode("utf-8"))
    assert validate_envelope(env_expired) == []
    assert len(env_expired["findings"]) == 1
    finding = env_expired["findings"][0]
    assert finding["ext_drift_pointer"] == "/ad/password_min_length"
    assert finding["severity"] == "medium"
    assert finding["ext_drift_status"] == "insufficient_evidence"
    assert finding["ext_drift_accept_expired"] is True
    assert finding["ext_drift_accept_owner"] == "example-ad-team"
    assert finding["ext_drift_accept_expires_at"] == "2027-06-30"
