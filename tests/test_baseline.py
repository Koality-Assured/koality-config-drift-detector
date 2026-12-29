"""Tests for Slice 1 versioned baseline v1 schema, evaluator, accept-lists, and CLI."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from config_drift_detector.baseline import (
    evaluate_baseline,
    load_baseline_file,
    load_baseline_v1_schema,
    parse_baseline_v1,
    resolve_pointer,
    strict_json_equal,
    validate_baseline,
)
from config_drift_detector.envelope import validate_envelope
from config_drift_detector.model import InputError

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "tests" / "fixtures"
EXAMPLE_TEMPLATE = REPO_ROOT / "examples" / "baseline-template.json"


def _run_cbdd(
    *args: str, stdin_bytes: bytes | None = None
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "config_drift_detector.cli", *args],
        input=stdin_bytes,
        capture_output=True,
        check=False,
    )


def _valid_baseline(**overrides: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "baseline_version": "1.0.0",
        "baseline_profile": "synthetic-unit-test-profile",
        "severity_map": {
            "changed-value": "medium",
            "removed-control": "high",
            "added-control": "low",
            "unapproved-value": "high",
            "insufficient_evidence": "medium",
        },
        "rules": {
            "/annotations/app~1tier": {"expected": "backend"},
            "/enabled": {"expected": True},
            "/ports/https": {"enum": [443, 8443]},
            "/retries": {"minimum": 1, "maximum": 5},
        },
    }
    doc.update(overrides)
    return doc


def test_example_template_validates_cleanly() -> None:
    schema = load_baseline_v1_schema()
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"

    baseline = load_baseline_file(str(EXAMPLE_TEMPLATE))
    assert baseline.baseline_version == "1.0.0"
    assert baseline.baseline_profile == "example-generic-app-config-synthetic"
    assert len(baseline.rules) == 4
    assert len(baseline.accept_list) == 1


@pytest.mark.parametrize("version", ["1", "1.0.0", "1.2.3", "1.10.0"])
def test_baseline_accepts_major_version_1(version: str) -> None:
    assert validate_baseline(_valid_baseline(baseline_version=version)) == []


@pytest.mark.parametrize(
    "bad_version",
    [
        "0.1.0",
        "2",
        "2.0.0",
        "1.0",
        "1.01.0",
        "1.0.0-alpha",
        "1.0.0\n",
        "1.1\u0660.0",
        1,
        None,
    ],
)
def test_baseline_rejects_unsupported_or_invalid_versions(bad_version: Any) -> None:
    errors = validate_baseline(_valid_baseline(baseline_version=bad_version))
    assert errors
    assert any("baseline_version" in err for err in errors)


def test_baseline_rejects_unversioned_and_missing_required_fields() -> None:
    unversioned = _valid_baseline()
    del unversioned["baseline_version"]
    assert any("baseline_version" in e for e in validate_baseline(unversioned))

    no_profile = _valid_baseline()
    del no_profile["baseline_profile"]
    assert any("baseline_profile" in e for e in validate_baseline(no_profile))

    blank_profile = _valid_baseline(baseline_profile="   ")
    assert any("baseline_profile" in e for e in validate_baseline(blank_profile))

    no_rules = _valid_baseline()
    del no_rules["rules"]
    assert any("rules" in e for e in validate_baseline(no_rules))


def test_baseline_rejects_unknown_properties_and_bad_constraints() -> None:
    extra = _valid_baseline(unknown_field="nope")
    assert validate_baseline(extra)

    empty_rule = _valid_baseline(rules={"/a": {}})
    assert validate_baseline(empty_rule)

    inverted_bounds = _valid_baseline(rules={"/r": {"minimum": 10, "maximum": 2}})
    assert any("minimum" in e for e in validate_baseline(inverted_bounds))

    bool_min = _valid_baseline(rules={"/r": {"minimum": True}})
    assert validate_baseline(bool_min)

    empty_enum = _valid_baseline(rules={"/r": {"enum": []}})
    assert validate_baseline(empty_enum)

    dup_enum = _valid_baseline(rules={"/r": {"enum": [1, 1]}})
    assert validate_baseline(dup_enum)


@pytest.mark.parametrize(
    "bad_pointer",
    ["no-leading-slash", "/bad~2escape", "/trailing~", "/newline\n", "/a\r/b", ""],
)
def test_baseline_rejects_invalid_rfc6901_pointers(bad_pointer: str) -> None:
    errors = validate_baseline(_valid_baseline(rules={bad_pointer: {"expected": 1}}))
    assert errors


def test_baseline_rejects_invalid_accept_list_entries() -> None:
    base_entry = {
        "pointer": "/retries",
        "observed": 10,
        "owner": "platform",
        "justification": "Load test bump",
        "expires_at": "2027-01-31",
    }

    for missing_field in ("pointer", "owner", "justification", "expires_at"):
        bad = dict(base_entry)
        del bad[missing_field]
        assert validate_baseline(_valid_baseline(accept_list=[bad]))

    blank_just = dict(base_entry, justification="   ")
    assert any(
        "justification" in e
        for e in validate_baseline(_valid_baseline(accept_list=[blank_just]))
    )

    no_match_val = {
        "pointer": "/retries",
        "owner": "platform",
        "justification": "Missing expected/observed",
        "expires_at": "2027-01-31",
    }
    assert validate_baseline(_valid_baseline(accept_list=[no_match_val]))

    for bad_date in (
        "2027-02-30",
        "2027-13-01",
        "2027-01-31\n",
        "2027-01-3\u0661",
        "2027-1-5",
        "soon",
    ):
        bad = dict(base_entry, expires_at=bad_date)
        assert any(
            "expires_at" in e
            for e in validate_baseline(_valid_baseline(accept_list=[bad]))
        )

    extra_field = dict(base_entry, extra="not-allowed")
    assert validate_baseline(_valid_baseline(accept_list=[extra_field]))


def test_baseline_credential_guard_rejects_keys_and_pointer_tokens() -> None:
    sentinel = "SYNTHETIC-BASELINE-SECRET-42"

    in_expected = _valid_baseline(rules={"/svc": {"expected": {"api_key": sentinel}}})
    errors = validate_baseline(in_expected)
    assert errors
    assert sentinel not in " ".join(errors)
    assert "/api_key" in " ".join(errors)

    in_pointer = _valid_baseline(rules={"/db/password": {"expected": "policy-x"}})
    errors_ptr = validate_baseline(in_pointer)
    assert errors_ptr
    assert "/db/password" in " ".join(errors_ptr)

    in_accept_ptr = _valid_baseline(
        accept_list=[
            {
                "pointer": "/auth/client_secret",
                "observed": "x",
                "owner": "sec",
                "justification": "nope",
                "expires_at": "2027-01-01",
            }
        ]
    )
    errors_acc = validate_baseline(in_accept_ptr)
    assert errors_acc
    assert "/auth/client_secret" in " ".join(errors_acc)


def test_strict_json_equal_and_resolve_pointer() -> None:
    assert strict_json_equal({"a": True, "b": [1, "x"]}, {"a": True, "b": [1, "x"]})
    assert not strict_json_equal({"a": True}, {"a": 1})
    assert not strict_json_equal([1], [1.0])
    assert not strict_json_equal(False, 0)

    doc = {"a/b": {"m~n": [10, 20]}, "meta~1/key": "v1"}
    assert resolve_pointer(doc, "/a~1b/m~0n/1") == (True, 20)
    assert resolve_pointer(doc, "/meta~01~1key") == (True, "v1")
    assert resolve_pointer(doc, "/a~1b/m~0n/01") == (False, None)
    assert resolve_pointer(doc, "/a~1b/m~0n/9") == (False, None)
    assert resolve_pointer({"items": list(range(12))}, "/items/1\u0660") == (
        False,
        None,
    )
    assert resolve_pointer(doc, "/missing/deep") == (False, None)


def test_evaluate_exact_min_max_enum_and_missing() -> None:
    baseline = parse_baseline_v1(
        _valid_baseline(
            rules={
                "/enabled": {"expected": True},
                "/retries": {"minimum": 1, "maximum": 5},
                "/ports/https": {"enum": [443, 8443]},
                "/mode": {"expected": "strict"},
                "/ratio": {"minimum": 0.5, "maximum": 1.5},
                "/nested": {"expected": {"flag": False}},
            }
        )
    )

    clean_snap = {
        "enabled": True,
        "retries": 5,
        "ports": {"https": 8443},
        "mode": "strict",
        "ratio": 1,
        "nested": {"flag": False},
    }
    assert evaluate_baseline(baseline, clean_snap, as_of=date(2026, 12, 29)) == []

    drift_snap = {
        "enabled": 1,  # strict type mismatch (int vs bool)
        "retries": True,  # bool is not a JSON number
        "ports": {"https": 8080},  # not in enum
        # /mode missing -> removed
        "ratio": 2.0,  # > maximum
        "nested": {"flag": 0},  # nested strict type mismatch
    }
    records = evaluate_baseline(baseline, drift_snap, as_of=date(2026, 12, 29))
    by_ptr = {r.pointer: r for r in records}
    assert set(by_ptr) == {
        "/enabled",
        "/mode",
        "/nested",
        "/ports/https",
        "/ratio",
        "/retries",
    }
    assert by_ptr["/mode"].change_type == "removed"
    assert by_ptr["/enabled"].change_type == "changed"
    assert by_ptr["/ports/https"].expected == {"enum": [443, 8443]}
    assert by_ptr["/retries"].expected == {"maximum": 5, "minimum": 1}


def test_accept_list_active_vs_expired_and_precedence() -> None:
    baseline = parse_baseline_v1(
        _valid_baseline(
            rules={
                "/annotations/app~1tier": {"expected": "backend"},
                "/retries": {"minimum": 1, "maximum": 5},
            },
            accept_list=[
                {
                    "pointer": "/annotations/app~1tier",
                    "expected": "backend",
                    "observed": "frontend",
                    "owner": "platform-team",
                    "justification": "Temporary rollout override",
                    "expires_at": "2026-12-31",
                },
                {
                    "pointer": "/retries",
                    "observed": 10,
                    "owner": "sre-old",
                    "justification": "Old exception",
                    "expires_at": "2026-06-01",
                },
                {
                    "pointer": "/retries",
                    "observed": 10,
                    "owner": "sre-new",
                    "justification": "Renewed exception",
                    "expires_at": "2026-12-30",
                },
            ],
        )
    )
    snap = {"annotations": {"app/tier": "frontend"}, "retries": 10}

    # On 2026-12-30 both are still active (inclusive expiry date).
    assert evaluate_baseline(baseline, snap, as_of=date(2026, 12, 30)) == []

    # On 2026-12-31 /annotations/app~1tier is active (suppressed), /retries is expired.
    records = evaluate_baseline(baseline, snap, as_of=date(2026, 12, 31))
    assert len(records) == 1
    rec = records[0]
    assert rec.pointer == "/retries"
    assert rec.status == "insufficient_evidence"
    assert rec.accept_expired is True
    assert rec.accept_owner == "sre-new"
    assert rec.accept_expires_at == "2026-12-30"

    # On 2027-01-01 both are expired and emitted with insufficient_evidence.
    both_expired = evaluate_baseline(baseline, snap, as_of=date(2027, 1, 1))
    assert len(both_expired) == 2
    assert all(r.status == "insufficient_evidence" for r in both_expired)
    assert all(r.accept_expired is True for r in both_expired)


def test_accept_list_expected_only_and_value_mismatch() -> None:
    baseline = parse_baseline_v1(
        _valid_baseline(
            rules={"/mode": {"expected": "strict"}},
            accept_list=[
                {
                    "pointer": "/mode",
                    "expected": "strict",
                    "observed": "warn",
                    "owner": "platform",
                    "justification": "Canary only",
                    "expires_at": "2027-06-01",
                }
            ],
        )
    )
    assert evaluate_baseline(baseline, {"mode": "warn"}, as_of=date(2026, 12, 29)) == []
    # Unapproved value "off" is NOT suppressed by the "warn" accept-list entry.
    records = evaluate_baseline(baseline, {"mode": "off"}, as_of=date(2026, 12, 29))
    assert len(records) == 1
    assert records[0].accept_expired is False
    assert records[0].status is None


def test_cli_validate_baseline_and_expired_reporting(tmp_path: Path) -> None:
    res_active = _run_cbdd(
        "validate-baseline",
        str(EXAMPLE_TEMPLATE),
        "--as-of",
        "2026-12-29",
    )
    assert res_active.returncode == 0
    assert b"\r" not in res_active.stdout
    summary_active = json.loads(res_active.stdout.decode("utf-8"))
    assert summary_active["ok"] is True
    assert summary_active["baseline_version"] == "1.0.0"
    assert summary_active["expired_accept_entries"] == 0

    res_expired = _run_cbdd(
        "validate-baseline",
        str(EXAMPLE_TEMPLATE),
        "--as-of",
        "2027-07-01",
    )
    assert res_expired.returncode == 0
    summary_expired = json.loads(res_expired.stdout.decode("utf-8"))
    assert summary_expired["expired_accept_entries"] == 1
    assert summary_expired["expired_accept_pointers"] == ["/annotations/app~1tier"]

    # Unversioned plain JSON rejected with exit code 2.
    res_unversioned = _run_cbdd(
        "validate-baseline",
        str(FIXTURES / "baseline_basic.json"),
    )
    assert res_unversioned.returncode == 2
    err = json.loads(res_unversioned.stderr.decode("utf-8"))
    assert err["ok"] is False
    assert "baseline_version" in err["error"]

    # Bad --as-of date rejected with exit code 2.
    res_bad_date = _run_cbdd(
        "validate-baseline",
        str(EXAMPLE_TEMPLATE),
        "--as-of",
        "2027-02-30",
    )
    assert res_bad_date.returncode == 2

    # Unknown version rejected with exit code 2.
    v2 = tmp_path / "v2.json"
    v2.write_text(
        json.dumps(_valid_baseline(baseline_version="2.0.0")),
        encoding="utf-8",
    )
    res_v2 = _run_cbdd("validate-baseline", str(v2))
    assert res_v2.returncode == 2
    assert "baseline_version" in json.loads(res_v2.stderr.decode("utf-8"))["error"]


@pytest.mark.parametrize(
    "bad_raw",
    [
        '{"baseline_version": "1.0.0", "baseline_profile": "p", "severity_map": {"changed-value": "medium", "removed-control": "high", "added-control": "low", "unapproved-value": "high", "insufficient_evidence": "medium"}, "rules": {"/x": {"expected": NaN}}}',
        '{"baseline_version": "1.0.0", "baseline_profile": "p", "severity_map": {"changed-value": "medium", "removed-control": "high", "added-control": "low", "unapproved-value": "high", "insufficient_evidence": "medium"}, "rules": {"/x": {"minimum": 1e999}}}',
        '{"baseline_version": "1.0.0", "baseline_profile": "p", "severity_map": {"changed-value": "medium", "removed-control": "high", "added-control": "low", "unapproved-value": "high", "insufficient_evidence": "medium"}, "rules": {"/x": {"expected": "\\uD800"}}}',
        '{"baseline_version": "1.0.0", "baseline_profile": "p", "severity_map": {"changed-value": "medium", "removed-control": "high", "added-control": "low", "unapproved-value": "high", "insufficient_evidence": "medium"}, "rules": {"/x": {"expected": 1}, "/x": {"expected": 2}}}',
        '{"baseline_version": "1.0.0\\n", "baseline_profile": "p", "severity_map": {"changed-value": "medium", "removed-control": "high", "added-control": "low", "unapproved-value": "high", "insufficient_evidence": "medium"}, "rules": {}}',
    ],
)
def test_cli_validate_baseline_strict_json_exit_2(tmp_path: Path, bad_raw: str) -> None:
    bad_file = tmp_path / "bad_baseline.json"
    bad_file.write_text(bad_raw, encoding="utf-8")
    res = _run_cbdd("validate-baseline", str(bad_file))
    assert res.returncode == 2
    err = json.loads(res.stderr.decode("utf-8"))
    assert err["ok"] is False


def test_cli_diff_v1_determinism_active_and_expired_accept() -> None:
    snap = str(FIXTURES / "snapshot_drift.json")
    base = str(EXAMPLE_TEMPLATE)

    # Active accept-list on 2026-12-29 suppresses /annotations/app~1tier; /enabled still drifts.
    res1 = _run_cbdd("diff", snap, "--baseline", base, "--as-of", "2026-12-29")
    res2 = _run_cbdd("diff", snap, "--baseline", base, "--as-of", "2026-12-29")
    assert res1.returncode == 1
    assert res1.stdout == res2.stdout
    assert b"\r" not in res1.stdout
    env_active = json.loads(res1.stdout.decode("utf-8"))
    assert validate_envelope(env_active) == []
    assert env_active["ext_drift_baseline_version"] == "1.0.0"
    assert (
        env_active["ext_drift_baseline_profile"]
        == "example-generic-app-config-synthetic"
    )
    assert [f["ext_drift_pointer"] for f in env_active["findings"]] == ["/enabled"]

    # Expired accept-list on 2027-07-01 emits /annotations/app~1tier flagged insufficient_evidence.
    res_exp = _run_cbdd("diff", snap, "--baseline", base, "--as-of", "2027-07-01")
    assert res_exp.returncode == 1
    env_exp = json.loads(res_exp.stdout.decode("utf-8"))
    assert validate_envelope(env_exp) == []
    by_ptr = {f["ext_drift_pointer"]: f for f in env_exp["findings"]}
    assert set(by_ptr) == {"/annotations/app~1tier", "/enabled"}
    expired_finding = by_ptr["/annotations/app~1tier"]
    assert expired_finding["ext_drift_status"] == "insufficient_evidence"
    assert expired_finding["ext_drift_accept_expired"] is True
    assert expired_finding["ext_drift_accept_owner"] == "example-platform-team"
    assert expired_finding["ext_drift_accept_expires_at"] == "2027-06-30"


def test_cli_diff_rejects_unversioned_without_raw_and_raw_with_as_of() -> None:
    res = _run_cbdd(
        "diff",
        str(FIXTURES / "snapshot_clean.json"),
        "--baseline",
        str(FIXTURES / "baseline_basic.json"),
    )
    assert res.returncode == 2
    err = json.loads(res.stderr.decode("utf-8"))
    assert err["ok"] is False
    assert "baseline_version" in err["error"]

    res_conflict = _run_cbdd(
        "diff",
        str(FIXTURES / "snapshot_clean.json"),
        "--baseline",
        str(FIXTURES / "baseline_basic.json"),
        "--raw",
        "--as-of",
        "2026-12-29",
    )
    assert res_conflict.returncode == 2


def test_load_baseline_file_raises_on_invalid_schema(tmp_path: Path) -> None:
    bad = tmp_path / "missing_just.json"
    bad.write_text(
        json.dumps(
            _valid_baseline(
                accept_list=[
                    {
                        "pointer": "/retries",
                        "observed": 99,
                        "owner": "team",
                        "expires_at": "2027-01-01",
                    }
                ]
            )
        ),
        encoding="utf-8",
    )
    with pytest.raises(InputError, match="justification"):
        load_baseline_file(str(bad))
