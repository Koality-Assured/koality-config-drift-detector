"""Comprehensive tests for Slice 3 baseline-derived severity and Wave 1 hardening."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from datetime import date
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from config_drift_detector.adapters import strict_yaml_loads
from config_drift_detector.baseline import (
    DRIFT_TYPES,
    VALID_SEVERITIES,
    evaluate_baseline,
    load_baseline_file,
    parse_baseline_v1,
    resolve_severity,
    validate_baseline,
)
from config_drift_detector.diff import DriftRecord
from config_drift_detector.envelope import (
    build_envelope,
    validate_envelope,
)
from config_drift_detector.model import (
    InputError,
    atomic_write_bytes,
    check_output_collision,
    read_utf8_source,
    strict_json_loads,
    validate_safe_path_string,
)
from config_drift_detector.windows_gpo import (
    annotate_windows_gpo_records,
    normalize_windows_gpo_snapshot,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "tests" / "fixtures"
GOLDEN_SEVERITY = REPO_ROOT / "tests" / "golden" / "severity_classified.envelope.json"
WIN_TEMPLATE = REPO_ROOT / "examples" / "windows-gpo-baseline-template.json"


def _run_cbdd(
    *args: str,
    cwd: Path | None = None,
    stdin_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "config_drift_detector.cli", *args],
        cwd=cwd,
        input=stdin_bytes,
        capture_output=True,
        check=False,
    )


def _base_severity_map(**overrides: str) -> dict[str, str]:
    mapping = {
        "changed-value": "medium",
        "removed-control": "high",
        "added-control": "low",
        "unapproved-value": "high",
        "insufficient_evidence": "info",
    }
    mapping.update(overrides)
    return mapping


def _baseline_doc(
    rules: dict[str, Any],
    *,
    severity_map: dict[str, Any] | None = None,
    report_added_controls: bool = False,
    accept_list: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "baseline_version": "1.0.0",
        "baseline_profile": "synthetic-severity-test",
        "severity_map": _base_severity_map() if severity_map is None else severity_map,
        "rules": rules,
    }
    if report_added_controls:
        doc["report_added_controls"] = True
    if accept_list is not None:
        doc["accept_list"] = accept_list
    return doc


# ---------------------------------------------------------------------------
# Severity-mapping table & baseline schema validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("severity", VALID_SEVERITIES)
def test_schema_accepts_all_envelope_v0_severities(severity: str) -> None:
    doc = _baseline_doc(
        {"/k": {"expected": 1, "severity": severity}},
        severity_map={dt: severity for dt in DRIFT_TYPES},
    )
    assert validate_baseline(doc) == []


def test_schema_rejects_missing_or_incomplete_severity_map(tmp_path: Path) -> None:
    missing = _baseline_doc({"/k": {"expected": 1}})
    del missing["severity_map"]
    errors = validate_baseline(missing)
    assert errors
    assert any("severity_map" in e for e in errors)

    bad_file = tmp_path / "missing_sev.json"
    bad_file.write_text(json.dumps(missing), encoding="utf-8")
    res = _run_cbdd("validate-baseline", str(bad_file))
    assert res.returncode == 2
    assert "severity_map" in json.loads(res.stderr.decode("utf-8"))["error"]

    for omitted_key in DRIFT_TYPES:
        partial_map = _base_severity_map()
        del partial_map[omitted_key]
        partial_doc = _baseline_doc({"/k": {"expected": 1}}, severity_map=partial_map)
        errs = validate_baseline(partial_doc)
        assert errs, f"missing {omitted_key} was not rejected"
        assert any(omitted_key in e for e in errs)


@pytest.mark.parametrize(
    "bad_severity",
    [
        "urgent",
        "HIGH",
        "warn",
        "",
        "medium\n",
        "high ",
        "low\u200b",
        "critical\u202e",
        123,
        True,
        None,
    ],
)
def test_schema_rejects_invalid_severity_values(bad_severity: Any) -> None:
    doc_top = _baseline_doc(
        {"/k": {"expected": 1}},
        severity_map=_base_severity_map(**{"changed-value": bad_severity}),
    )
    assert validate_baseline(doc_top)

    doc_rule = _baseline_doc({"/k": {"expected": 1, "severity": bad_severity}})
    assert validate_baseline(doc_rule)

    doc_rule_map = _baseline_doc(
        {"/k": {"expected": 1, "severity_map": {"changed-value": bad_severity}}}
    )
    assert validate_baseline(doc_rule_map)


def test_schema_rejects_unknown_drift_types_empty_rule_map_and_bad_report_flag() -> (
    None
):
    unknown_top = _baseline_doc(
        {"/k": {"expected": 1}},
        severity_map={**_base_severity_map(), "extra-type": "low"},
    )
    assert validate_baseline(unknown_top)

    unknown_rule = _baseline_doc(
        {"/k": {"expected": 1, "severity_map": {"bogus": "low"}}}
    )
    assert validate_baseline(unknown_rule)

    empty_rule_map = _baseline_doc({"/k": {"expected": 1, "severity_map": {}}})
    assert validate_baseline(empty_rule_map)

    bad_flag = _baseline_doc({"/k": {"expected": 1}})
    bad_flag["report_added_controls"] = "yes"
    assert validate_baseline(bad_flag)


# ---------------------------------------------------------------------------
# All 5 drift types, precedence, and insufficient_evidence propagation
# ---------------------------------------------------------------------------


def test_severity_mapping_table_all_five_drift_types_and_precedence() -> None:
    baseline = parse_baseline_v1(
        _baseline_doc(
            {
                "/changed_default": {"expected": "a"},
                "/changed_rule": {"expected": "a", "severity": "low"},
                "/changed_rule_map": {
                    "expected": "a",
                    "severity": "low",
                    "severity_map": {"changed-value": "critical"},
                },
                "/missing_default": {"expected": "present"},
                "/missing_rule_map": {
                    "expected": "present",
                    "severity_map": {"removed-control": "critical"},
                },
                "/enum_val": {"enum": ["strict", "audit"]},
                "/enum_override": {"enum": ["strict"], "severity": "low"},
                "/num_bad_type": {"minimum": 1, "maximum": 10},
                "/num_bad_override": {
                    "minimum": 1,
                    "severity_map": {"insufficient_evidence": "critical"},
                },
            },
            severity_map=_base_severity_map(
                **{
                    "changed-value": "medium",
                    "removed-control": "high",
                    "added-control": "low",
                    "unapproved-value": "high",
                    "insufficient_evidence": "info",
                }
            ),
            report_added_controls=True,
        )
    )
    snapshot = {
        "changed_default": "b",
        "changed_rule": "b",
        "changed_rule_map": "b",
        # missing_default & missing_rule_map absent
        "enum_val": "off",
        "enum_override": "off",
        "num_bad_type": "five",
        "num_bad_override": True,  # bool is not a JSON number -> insufficient_evidence
        "unexpected_leaf": 42,
    }
    records = evaluate_baseline(baseline, snapshot, as_of=date(2026, 12, 29))
    by_ptr = {r.pointer: r for r in records}

    expected_table = {
        "/changed_default": (
            "changed",
            "changed-value",
            "medium",
            "baseline.severity_map",
            None,
        ),
        "/changed_rule": ("changed", "changed-value", "low", "rule.severity", None),
        "/changed_rule_map": (
            "changed",
            "changed-value",
            "critical",
            "rule.severity_map",
            None,
        ),
        "/missing_default": (
            "removed",
            "removed-control",
            "high",
            "baseline.severity_map",
            "insufficient_evidence",
        ),
        "/missing_rule_map": (
            "removed",
            "removed-control",
            "critical",
            "rule.severity_map",
            "insufficient_evidence",
        ),
        "/enum_val": (
            "changed",
            "unapproved-value",
            "high",
            "baseline.severity_map",
            None,
        ),
        "/enum_override": ("changed", "unapproved-value", "low", "rule.severity", None),
        "/num_bad_type": (
            "changed",
            "insufficient_evidence",
            "info",
            "baseline.severity_map",
            "insufficient_evidence",
        ),
        "/num_bad_override": (
            "changed",
            "insufficient_evidence",
            "critical",
            "rule.severity_map",
            "insufficient_evidence",
        ),
        "/unexpected_leaf": (
            "added",
            "added-control",
            "low",
            "baseline.severity_map",
            None,
        ),
    }
    assert set(by_ptr) == set(expected_table)
    for ptr, (change, dtype, sev, source, status) in expected_table.items():
        rec = by_ptr[ptr]
        assert (
            rec.change_type,
            rec.drift_type,
            rec.severity,
            rec.severity_source,
            rec.status,
        ) == (change, dtype, sev, source, status), ptr

    envelope = build_envelope(
        records,
        snapshot_path="synthetic.json",
        baseline_version=baseline.baseline_version,
        baseline_profile=baseline.baseline_profile,
    )
    assert validate_envelope(envelope) == []
    for finding in envelope["findings"]:
        ptr = finding["ext_drift_pointer"]
        _, dtype, sev, source, status = expected_table[ptr]
        assert finding["severity"] == sev
        assert finding["ext_drift_type"] == dtype
        assert finding["ext_drift_severity_source"] == source
        if status is not None:
            assert finding["ext_drift_status"] == status
        else:
            assert "ext_drift_status" not in finding


def test_different_baselines_give_different_severities_for_same_drift_generic_and_windows_gpo(
    tmp_path: Path,
) -> None:
    # 1. Generic JSON/YAML: identical snapshot, two baselines -> different severities,
    #    SAME finding_id and evidence_hash.
    snap = tmp_path / "snap.json"
    snap.write_text(json.dumps({"enabled": False, "mode": "off"}), encoding="utf-8")

    base_a = tmp_path / "base_a.json"
    base_b = tmp_path / "base_b.json"
    base_a.write_text(
        json.dumps(
            _baseline_doc(
                {
                    "/enabled": {"expected": True, "severity": "low"},
                    "/mode": {"enum": ["strict"], "severity": "info"},
                }
            )
        ),
        encoding="utf-8",
    )
    base_b.write_text(
        json.dumps(
            _baseline_doc(
                {
                    "/enabled": {"expected": True, "severity": "critical"},
                    "/mode": {"enum": ["strict"], "severity": "high"},
                }
            )
        ),
        encoding="utf-8",
    )
    res_a = _run_cbdd("detect", str(snap), "--baseline", str(base_a))
    res_b = _run_cbdd("detect", str(snap), "--baseline", str(base_b))
    assert res_a.returncode == 1 and res_b.returncode == 1
    env_a = json.loads(res_a.stdout.decode("utf-8"))
    env_b = json.loads(res_b.stdout.decode("utf-8"))
    assert validate_envelope(env_a) == []
    assert validate_envelope(env_b) == []
    fa = {f["ext_drift_pointer"]: f for f in env_a["findings"]}
    fb = {f["ext_drift_pointer"]: f for f in env_b["findings"]}
    assert (fa["/enabled"]["severity"], fb["/enabled"]["severity"]) == (
        "low",
        "critical",
    )
    assert (fa["/mode"]["severity"], fb["/mode"]["severity"]) == ("info", "high")
    assert fa["/enabled"]["finding_id"] == fb["/enabled"]["finding_id"]
    assert fa["/enabled"]["evidence_hash"] == fb["/enabled"]["evidence_hash"]

    # 2. windows-gpo: overrides MUST NOT be clobbered by hardcoded ControlSpec.severity!
    win_snap = tmp_path / "win_snap.json"
    win_snap.write_text(
        json.dumps(
            {
                "controls": {
                    "ldap_signing": "disabled",
                    "smb_signing": 123,  # invalid type -> insufficient_evidence
                    "password_min_length": 8,
                }
            }
        ),
        encoding="utf-8",
    )
    win_base_low = tmp_path / "win_low.json"
    win_base_crit = tmp_path / "win_crit.json"
    win_rules_low = {
        "/ad/ldap_signing": {
            "enum": [True, "required", "enabled", "enforced"],
            "severity": "low",
        },
        "/ad/smb_signing": {
            "enum": [True, "required", "enabled", "enforced"],
            "severity_map": {"insufficient_evidence": "info"},
        },
        "/ad/password_min_length": {"minimum": 14, "severity": "info"},
    }
    win_rules_crit = {
        "/ad/ldap_signing": {
            "enum": [True, "required", "enabled", "enforced"],
            "severity": "critical",
        },
        "/ad/smb_signing": {
            "enum": [True, "required", "enabled", "enforced"],
            "severity_map": {"insufficient_evidence": "critical"},
        },
        "/ad/password_min_length": {"minimum": 14, "severity": "high"},
    }
    win_base_low.write_text(json.dumps(_baseline_doc(win_rules_low)), encoding="utf-8")
    win_base_crit.write_text(
        json.dumps(_baseline_doc(win_rules_crit)), encoding="utf-8"
    )

    wr_low = _run_cbdd(
        "detect",
        str(win_snap),
        "--adapter",
        "windows-gpo",
        "--baseline",
        str(win_base_low),
    )
    wr_crit = _run_cbdd(
        "detect",
        str(win_snap),
        "--adapter",
        "windows-gpo",
        "--baseline",
        str(win_base_crit),
    )
    assert wr_low.returncode == 1 and wr_crit.returncode == 1
    w_low = {
        f["ext_drift_pointer"]: f
        for f in json.loads(wr_low.stdout.decode("utf-8"))["findings"]
    }
    w_crit = {
        f["ext_drift_pointer"]: f
        for f in json.loads(wr_crit.stdout.decode("utf-8"))["findings"]
    }
    assert (
        w_low["/ad/ldap_signing"]["severity"],
        w_crit["/ad/ldap_signing"]["severity"],
    ) == ("low", "critical")
    assert (
        w_low["/ad/smb_signing"]["severity"],
        w_crit["/ad/smb_signing"]["severity"],
    ) == ("info", "critical")
    assert w_low["/ad/smb_signing"]["ext_drift_type"] == "insufficient_evidence"
    assert w_low["/ad/smb_signing"]["ext_drift_status"] == "insufficient_evidence"
    assert w_low["/ad/smb_signing"]["ext_drift_severity_source"] == "rule.severity_map"
    assert (
        w_low["/ad/password_min_length"]["severity"],
        w_crit["/ad/password_min_length"]["severity"],
    ) == ("info", "high")
    assert (
        w_low["/ad/ldap_signing"]["finding_id"]
        == w_crit["/ad/ldap_signing"]["finding_id"]
    )


def test_added_controls_subtree_and_accept_list() -> None:
    baseline = parse_baseline_v1(
        _baseline_doc(
            {
                "/annotations/app~1tier": {"expected": "backend"},
                "/nested": {"expected": {"a": 1}},
            },
            report_added_controls=True,
            accept_list=[
                {
                    "pointer": "/annotations/approved_extra",
                    "observed": "ok",
                    "owner": "platform",
                    "justification": "Synthetic approved extra key",
                    "expires_at": "2027-06-30",
                }
            ],
        )
    )
    snapshot = {
        "annotations": {
            "app/tier": "backend",
            "approved_extra": "ok",
            "unapproved_extra": "nope",
        },
        "nested": {"a": 1},  # covered rule -> NOT reported as added
        "whole_extra": {"x": 1, "y": 2},
    }
    active = evaluate_baseline(baseline, snapshot, as_of=date(2026, 12, 29))
    assert {r.pointer for r in active} == {
        "/annotations/unapproved_extra",
        "/whole_extra",
    }
    assert all(r.drift_type == "added-control" for r in active)
    assert all(r.severity == "low" for r in active)

    expired = evaluate_baseline(baseline, snapshot, as_of=date(2027, 7, 1))
    by_ptr = {r.pointer: r for r in expired}
    assert "/annotations/approved_extra" in by_ptr
    assert by_ptr["/annotations/approved_extra"].status == "insufficient_evidence"
    assert by_ptr["/annotations/approved_extra"].accept_expired is True
    assert by_ptr["/annotations/approved_extra"].drift_type == "added-control"


def test_fail_closed_no_hardcoded_severity_fallback() -> None:
    baseline = parse_baseline_v1(_baseline_doc({"/k": {"expected": 1}}))
    with pytest.raises(InputError, match="Unknown drift type"):
        resolve_severity(baseline, "/k", "not-a-type")

    with pytest.raises(InputError, match="missing a baseline-derived severity"):
        build_envelope(
            [DriftRecord("/k", "changed", 1, 2, drift_type="changed-value")],
            snapshot_path="snap.json",
        )

    with pytest.raises(InputError, match="Missing baseline-derived severity"):
        annotate_windows_gpo_records(
            [
                DriftRecord(
                    "/ad/ldap_signing",
                    "changed",
                    "required",
                    "off",
                    drift_type="unapproved-value",
                )
            ]
        )


def test_golden_severity_classified_envelope_and_determinism() -> None:
    snap_rel = "tests/fixtures/snapshot_severity_golden.json"
    base_rel = "tests/fixtures/baseline_severity_golden.json"

    res1 = _run_cbdd("detect", snap_rel, "--baseline", base_rel, cwd=REPO_ROOT)
    res2 = _run_cbdd("detect", snap_rel, "--baseline", base_rel, cwd=REPO_ROOT)
    assert res1.returncode == 1
    assert res2.returncode == 1
    assert res1.stdout == res2.stdout
    assert b"\r" not in res1.stdout

    env = json.loads(res1.stdout.decode("utf-8"))
    assert validate_envelope(env) == []
    assert res1.stdout == GOLDEN_SEVERITY.read_bytes()

    by_ptr = {f["ext_drift_pointer"]: f for f in env["findings"]}
    assert set(by_ptr) == {
        "/annotations/app~1tier",
        "/annotations/extra_note",
        "/enabled",
        "/missing_control",
        "/mode",
        "/retries",
    }
    assert by_ptr["/annotations/app~1tier"]["severity"] == "low"
    assert by_ptr["/annotations/extra_note"]["ext_drift_type"] == "added-control"
    assert by_ptr["/enabled"]["severity"] == "critical"
    assert by_ptr["/missing_control"]["ext_drift_type"] == "removed-control"
    assert by_ptr["/missing_control"]["ext_drift_status"] == "insufficient_evidence"
    assert by_ptr["/mode"]["ext_drift_type"] == "unapproved-value"
    assert by_ptr["/retries"]["ext_drift_type"] == "insufficient_evidence"
    assert by_ptr["/retries"]["ext_drift_status"] == "insufficient_evidence"
    assert by_ptr["/retries"]["severity"] == "info"


# ---------------------------------------------------------------------------
# Wave 1 hardening invariants
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "bad_char"),
    [
        ("c0_bel", "\x07"),
        ("c0_esc", "\x1b"),
        ("del", "\x7f"),
        ("c1_nel", "\x85"),
        ("c1_csi", "\x9b"),
        ("cf_zwsp", "\u200b"),
        ("cf_rlo", "\u202e"),
        ("cf_bom_mid", "\ufeff"),
        ("line_sep", "\u2028"),
        ("para_sep", "\u2029"),
    ],
)
def test_disallowed_unicode_rejected_in_json_yaml_and_baseline(
    label: str, bad_char: str
) -> None:
    payload = json.dumps({"note": f"abc{bad_char}def"})
    with pytest.raises(InputError):
        strict_json_loads(payload)

    with pytest.raises(InputError):
        strict_yaml_loads(f'note: "abc{bad_char}def"\n')

    doc = _baseline_doc({"/k": {"expected": "ok"}})
    doc["baseline_profile"] = f"  {bad_char}profile  "
    assert validate_baseline(doc), f"{label} was accepted in baseline_profile"

    with pytest.raises(InputError):
        validate_safe_path_string(f"snap{bad_char}.json")


def test_strict_json_rejects_leading_bom() -> None:
    with pytest.raises(InputError, match="UTF-8 BOM"):
        strict_json_loads('\ufeff{"a": 1}')


@pytest.mark.parametrize(
    "bad_path",
    [
        "D:relative.json",
        "dir/file.json:stream",
        "dir/sub/",
        "dir/sub\\",
        "NUL",
        "CON.json",
        "dir/COM1/snap.json",
        "lpt9.txt",
        "COM\u00b2.json",
        "aux .json",
        "",
    ],
)
def test_validate_safe_path_string_rejects_unsafe_forms(bad_path: str) -> None:
    with pytest.raises(InputError):
        validate_safe_path_string(bad_path)


@pytest.mark.skipif(os.name != "nt", reason="Windows-only rooted-without-drive check")
@pytest.mark.parametrize(
    "bad_path", [r"\rooted.json", "/rooted.json", r"\\server\share\f.json"]
)
def test_validate_safe_path_string_rejects_windows_rooted_without_drive(
    bad_path: str,
) -> None:
    with pytest.raises(InputError):
        validate_safe_path_string(bad_path)


@pytest.mark.skipif(os.name != "nt", reason="NTFS junctions are Windows-only")
def test_junction_prefix_traversal_both_raw_and_collapsed_blocked(
    tmp_path: Path,
) -> None:
    import _winapi

    real_dir = tmp_path / "real_dir"
    outside_dir = tmp_path / "outside_dir"
    real_dir.mkdir()
    outside_dir.mkdir()
    outside_file = outside_dir / "target.json"
    outside_file.write_text('{"a": 1}', encoding="utf-8")
    inside_file = real_dir / "inside.json"
    inside_file.write_text('{"a": 2}', encoding="utf-8")

    junc_dir = tmp_path / "junc_dir"
    _winapi.CreateJunction(str(real_dir), str(junc_dir))

    # Attack 1: junc_dir\..\outside_dir\target.json (raw prefix has junction; normpath collapses it).
    raw_traversal = str(junc_dir) + r"\..\outside_dir\target.json"
    with pytest.raises(InputError, match="symlink or reparse point"):
        read_utf8_source(raw_traversal, source_label="snapshot")

    # Attack 2: no_such_dir\..\junc_dir\inside.json (Win32 collapses no_such_dir\.. -> hits junction).
    collapsed_traversal = str(tmp_path / "no_such_dir") + r"\..\junc_dir\inside.json"
    with pytest.raises(InputError, match="symlink or reparse point"):
        read_utf8_source(collapsed_traversal, source_label="snapshot")


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink prefix check")
def test_posix_symlink_prefix_raw_and_collapsed_blocked(tmp_path: Path) -> None:
    real_dir = tmp_path / "real_dir"
    outside_dir = tmp_path / "outside_dir"
    real_dir.mkdir()
    outside_dir.mkdir()
    (outside_dir / "target.json").write_text('{"a": 1}', encoding="utf-8")
    (real_dir / "inside.json").write_text('{"a": 2}', encoding="utf-8")
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)

    with pytest.raises(InputError, match="symlink or reparse point"):
        read_utf8_source(
            f"{sym_dir}/../outside_dir/target.json", source_label="snapshot"
        )

    with pytest.raises(InputError, match="symlink or reparse point"):
        read_utf8_source(
            f"{tmp_path}/no_such_dir/../sym_dir/inside.json", source_label="snapshot"
        )


def test_read_utf8_source_size_cap(tmp_path: Path) -> None:
    big = tmp_path / "big.json"
    big.write_text("{" + " " * 2048 + "}", encoding="utf-8")
    with pytest.raises(InputError, match="maximum allowed size"):
        read_utf8_source(big, source_label="snapshot", max_bytes=128)


def test_output_collision_and_atomic_write(tmp_path: Path) -> None:
    inp = tmp_path / "input.json"
    inp.write_text('{"k": 1}', encoding="utf-8")
    with pytest.raises(InputError, match="overwrite input file"):
        check_output_collision(inp, [inp])

    base = tmp_path / "base.json"
    base.write_text(
        json.dumps(_baseline_doc({"/k": {"expected": 2}})), encoding="utf-8"
    )
    res_col = _run_cbdd("detect", str(inp), "--baseline", str(base), "--out", str(inp))
    assert res_col.returncode == 2
    assert inp.read_text(encoding="utf-8") == '{"k": 1}'

    out = tmp_path / "out.json"
    out.write_bytes(b"old")
    if os.name != "nt":
        os.chmod(out, 0o640)
    atomic_write_bytes(out, b'{"ok": true}\n')
    assert out.read_bytes() == b'{"ok": true}\n'
    if os.name != "nt":
        assert stat.S_IMODE(out.stat().st_mode) == 0o640


def test_cli_unexpected_value_type_overflow_recursion_exit_2(tmp_path: Path) -> None:
    from config_drift_detector import cli

    snap = tmp_path / "snap.json"
    base = tmp_path / "base.json"
    snap.write_text('{"k": 1}', encoding="utf-8")
    base.write_text(
        json.dumps(_baseline_doc({"/k": {"expected": 1}})), encoding="utf-8"
    )

    for exc_cls in (ValueError, TypeError, OverflowError, RecursionError):
        with patch(
            "config_drift_detector.cli.evaluate_baseline", side_effect=exc_cls("boom")
        ):
            rc = cli.main(["detect", str(snap), "--baseline", str(base)])
        assert rc == 2, f"{exc_cls.__name__} escaped to exit {rc}"


def test_windows_gpo_normalize_preserves_smoke() -> None:
    raw = {"controls": {"ldap_signing": "  Required  "}}
    assert normalize_windows_gpo_snapshot(raw) == {"ad": {"ldap_signing": "required"}}
    assert load_baseline_file(str(WIN_TEMPLATE)).baseline_version == "1.0.0"


# ---------------------------------------------------------------------------
# Round 1 review regression tests
# ---------------------------------------------------------------------------


def test_check_output_collision_validates_before_realpath_or_lstat(
    tmp_path: Path,
) -> None:
    inp = tmp_path / "snap.json"
    inp.write_text("{}", encoding="utf-8")
    unsafe_outputs = ["D:rel.json", "out.json:stream", "1:stream", "COM0.json"]
    if os.name == "nt":
        unsafe_outputs.extend(
            [r"\\attacker.invalid\share\out.json", "foo.json.", "foo.json "]
        )
    with (
        patch(
            "config_drift_detector.model.os.path.realpath",
            side_effect=AssertionError("realpath must not run on unsafe output path"),
        ),
        patch(
            "config_drift_detector.model.os.lstat",
            side_effect=AssertionError("lstat must not run on unsafe output path"),
        ),
    ):
        for bad_out in unsafe_outputs:
            with pytest.raises(InputError):
                check_output_collision(bad_out, [inp])


def test_arbitrary_precision_int_no_overflow_in_baseline_and_windows_gpo() -> None:
    from config_drift_detector.baseline import is_json_number
    from config_drift_detector.windows_gpo import (
        AD_GPO_CONTROLS,
        evaluate_windows_gpo_controls,
        is_valid_evidence_value,
    )

    huge = 10**400
    neg_huge = -(10**400)
    assert is_json_number(huge) is True
    assert is_json_number(neg_huge) is True
    assert is_json_number(True) is False
    assert is_json_number(float("inf")) is False

    # Baseline schema + evaluation with mixed huge int and float bounds (zero OverflowError).
    doc = _baseline_doc(
        {
            "/big_min": {"minimum": huge},
            "/big_max": {"minimum": 14.5, "maximum": huge},
            "/small_max": {"maximum": 100.5},
        }
    )
    assert validate_baseline(doc) == []
    baseline = parse_baseline_v1(doc)
    records = evaluate_baseline(
        baseline,
        {"big_min": huge, "big_max": huge, "small_max": huge},
        as_of=date(2026, 12, 29),
    )
    by_ptr = {r.pointer: r for r in records}
    assert set(by_ptr) == {"/small_max"}
    assert by_ptr["/small_max"].drift_type == "changed-value"
    assert by_ptr["/small_max"].status is None

    # Inverted huge int vs float bound must fail validation cleanly, not raise OverflowError.
    inverted = _baseline_doc({"/x": {"minimum": huge, "maximum": 1.5}})
    assert any("minimum" in err for err in validate_baseline(inverted))

    # windows-gpo helpers & evaluator accept arbitrary-precision ints cleanly.
    num_spec = next(spec for spec in AD_GPO_CONTROLS if spec.kind == "number")
    assert is_valid_evidence_value(num_spec, huge) is True
    report, _ = evaluate_windows_gpo_controls(
        {"controls": {"password_min_length": huge, "account_lockout_threshold": huge}},
        profile="ad",
    )
    by_ctrl = {c["control"]: c for c in report["checks"]}
    assert by_ctrl["ad.password_min_length"]["status"] == "pass"
    assert by_ctrl["ad.account_lockout_threshold"]["status"] == "fail"


@pytest.mark.parametrize(
    "bad_ts",
    ["9999-12-31T23:59:59-05:00", "0001-01-01T00:00:00+05:00"],
)
def test_yaml_timestamp_overflow_raises_input_error(bad_ts: str) -> None:
    with pytest.raises(InputError, match="UTC range"):
        strict_yaml_loads(f"captured_at: {bad_ts}\n")


@pytest.mark.parametrize(
    "bad_path",
    ["1:stream", "\u00e9:stream", "COM0.json", "LPT0.json", "CLOCK$"],
)
def test_validate_safe_path_string_round1_additions(bad_path: str) -> None:
    with pytest.raises(InputError):
        validate_safe_path_string(bad_path)


@pytest.mark.skipif(os.name != "nt", reason="Windows trailing space/dot alias hazard")
@pytest.mark.parametrize("bad_path", ["foo.json.", "foo.json ", r"dir \snap.json"])
def test_validate_safe_path_string_windows_trailing_space_or_dot(
    bad_path: str,
) -> None:
    with pytest.raises(InputError):
        validate_safe_path_string(bad_path)


def test_windows_gpo_reclassify_requires_baseline() -> None:
    rec = DriftRecord(
        "/ad/smb_signing",
        "changed",
        "required",
        123,  # invalid shape -> triggers reclassification
        severity="high",
        drift_type="unapproved-value",
        severity_source="baseline.severity_map",
    )
    with pytest.raises(InputError, match="baseline is required"):
        annotate_windows_gpo_records([rec], baseline=None)


def test_reject_disallowed_unicode_escapes_pointer_in_error() -> None:
    from config_drift_detector.model import _reject_disallowed_unicode

    with pytest.raises(InputError) as exc_info:
        _reject_disallowed_unicode({"bad\u202ekey": "val"})
    msg = str(exc_info.value)
    assert "\u202e" not in msg
    assert "\\u202e" in msg
