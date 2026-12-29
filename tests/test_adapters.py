"""Tests for Slice 2 pluggable adapter architecture, strict YAML loader, and cbdd detect."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

from config_drift_detector.adapters import (
    MAX_DEPTH,
    Adapter,
    JsonAdapter,
    YamlAdapter,
    detect_adapter_for_path,
    get_adapter,
    list_adapters,
    load_with_adapter,
    strict_yaml_loads,
)
from config_drift_detector.baseline import (
    evaluate_baseline,
    load_baseline_file,
    parse_baseline_v1,
)
from config_drift_detector.envelope import (
    build_envelope,
    serialize_envelope,
    validate_envelope,
)
from config_drift_detector.model import InputError

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "tests" / "fixtures"
EXAMPLE_TEMPLATE = REPO_ROOT / "examples" / "baseline-template.json"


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


def test_adapter_registry_and_protocol() -> None:
    adapters = list_adapters()
    assert [a.name for a in adapters] == ["json", "windows-gpo", "yaml"]
    for adapter in adapters:
        assert isinstance(adapter, Adapter)
        if adapter.name != "windows-gpo":
            assert adapter.extensions
        assert adapter.capture_guidance.strip()

    assert isinstance(get_adapter("json"), JsonAdapter)
    assert isinstance(get_adapter("JSON"), JsonAdapter)
    assert isinstance(get_adapter("yaml"), YamlAdapter)
    assert isinstance(get_adapter("  Yaml  "), YamlAdapter)

    with pytest.raises(InputError, match="Unknown adapter"):
        get_adapter("xml")
    with pytest.raises(InputError, match="non-empty"):
        get_adapter("   ")

    assert detect_adapter_for_path("snap.json").name == "json"
    assert detect_adapter_for_path(Path("dir/snap.YAML")).name == "yaml"
    assert detect_adapter_for_path("dir/snap.yml").name == "yaml"

    with pytest.raises(InputError, match="Cannot auto-detect adapter for stdin"):
        detect_adapter_for_path("-")
    with pytest.raises(InputError, match="Cannot infer adapter"):
        detect_adapter_for_path("snap.toml")
    with pytest.raises(InputError, match="Cannot infer adapter"):
        detect_adapter_for_path("snap")


def test_yaml_and_json_canonical_equivalence_and_byte_identical_envelope() -> None:
    json_clean = load_with_adapter(FIXTURES / "snapshot_clean.json")
    yaml_clean = load_with_adapter(FIXTURES / "snapshot_clean.yaml")
    assert json_clean == yaml_clean

    json_drift = load_with_adapter(FIXTURES / "snapshot_drift.json")
    yaml_drift = load_with_adapter(FIXTURES / "snapshot_drift.yaml")
    assert json_drift == yaml_drift

    baseline = load_baseline_file(str(FIXTURES / "baseline_demo.yaml"))
    as_of = date(2026, 12, 29)
    records_json = evaluate_baseline(baseline, json_drift, as_of=as_of)
    records_yaml = evaluate_baseline(baseline, yaml_drift, as_of=as_of)
    assert records_json == records_yaml

    env_json = build_envelope(
        records_json,
        snapshot_path="snapshot.cfg",
        baseline_version=baseline.baseline_version,
        baseline_profile=baseline.baseline_profile,
    )
    env_yaml = build_envelope(
        records_yaml,
        snapshot_path="snapshot.cfg",
        baseline_version=baseline.baseline_version,
        baseline_profile=baseline.baseline_profile,
    )
    assert serialize_envelope(env_json).encode("utf-8") == serialize_envelope(
        env_yaml
    ).encode("utf-8")


def test_cli_detect_stdin_json_vs_yaml_byte_identical() -> None:
    json_bytes = (FIXTURES / "snapshot_drift.json").read_bytes()
    yaml_bytes = (FIXTURES / "snapshot_drift.yaml").read_bytes()
    baseline = str(FIXTURES / "baseline_demo.yaml")

    res_json = _run_cbdd(
        "detect",
        "-",
        "--adapter",
        "json",
        "--baseline",
        baseline,
        "--as-of",
        "2026-12-29",
        stdin_bytes=json_bytes,
    )
    res_yaml = _run_cbdd(
        "detect",
        "-",
        "--adapter",
        "yaml",
        "--baseline",
        baseline,
        "--as-of",
        "2026-12-29",
        stdin_bytes=yaml_bytes,
    )
    assert res_json.returncode == 1
    assert res_yaml.returncode == 1
    assert res_json.stderr == b""
    assert res_yaml.stderr == b""
    assert b"\r" not in res_yaml.stdout
    assert res_json.stdout == res_yaml.stdout

    env = json.loads(res_yaml.stdout.decode("utf-8"))
    assert validate_envelope(env) == []
    assert env["ext_drift_baseline_version"] == "1.0.0"
    assert env["ext_drift_baseline_profile"] == "example-generic-app-config-synthetic"
    assert [f["ext_drift_pointer"] for f in env["findings"]] == [
        "/annotations/app~1tier",
        "/annotations/meta~01~1key",
        "/enabled",
        "/features/2",
    ]


def test_cli_detect_exit_codes_0_1_2(tmp_path: Path) -> None:
    baseline_yaml = str(FIXTURES / "baseline_demo.yaml")
    baseline_json = str(EXAMPLE_TEMPLATE)

    res_clean_yaml = _run_cbdd(
        "detect",
        str(FIXTURES / "snapshot_clean.yaml"),
        "--baseline",
        baseline_yaml,
        "--as-of",
        "2026-12-29",
    )
    assert res_clean_yaml.returncode == 0
    assert res_clean_yaml.stderr == b""
    assert b"\r" not in res_clean_yaml.stdout
    clean_env = json.loads(res_clean_yaml.stdout.decode("utf-8"))
    assert validate_envelope(clean_env) == []
    assert clean_env["findings"] == []

    res_clean_json = _run_cbdd(
        "detect",
        str(FIXTURES / "snapshot_clean.json"),
        "--baseline",
        baseline_json,
        "--as-of",
        "2026-12-29",
    )
    assert res_clean_json.returncode == 0

    out_file = tmp_path / "drift.json"
    res_drift = _run_cbdd(
        "detect",
        str(FIXTURES / "snapshot_drift.yaml"),
        "--baseline",
        baseline_yaml,
        "--as-of",
        "2026-12-29",
        "--out",
        str(out_file),
    )
    assert res_drift.returncode == 1
    assert res_drift.stdout == b""
    assert b"\r" not in out_file.read_bytes()
    drift_env = json.loads(out_file.read_bytes().decode("utf-8"))
    assert validate_envelope(drift_env) == []
    assert len(drift_env["findings"]) == 4

    # Explicit --adapter override works on non-standard file extensions.
    custom_ext = tmp_path / "snapshot.cfg"
    custom_ext.write_text(
        (FIXTURES / "snapshot_clean.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    res_override = _run_cbdd(
        "detect",
        str(custom_ext),
        "--adapter",
        "yaml",
        "--baseline",
        baseline_yaml,
        "--as-of",
        "2026-12-29",
    )
    assert res_override.returncode == 0

    # Unknown extension without --adapter exits 2.
    res_unknown_ext = _run_cbdd(
        "detect",
        str(custom_ext),
        "--baseline",
        baseline_yaml,
    )
    assert res_unknown_ext.returncode == 2
    assert json.loads(res_unknown_ext.stderr.decode("utf-8"))["ok"] is False

    # Stdin without --adapter exits 2.
    res_stdin_no_adapter = _run_cbdd(
        "detect",
        "-",
        "--baseline",
        baseline_yaml,
        stdin_bytes=b"retries: 3\n",
    )
    assert res_stdin_no_adapter.returncode == 2

    # Invalid --adapter value exits 2.
    res_bad_adapter = _run_cbdd(
        "detect",
        str(FIXTURES / "snapshot_clean.yaml"),
        "--adapter",
        "xml",
        "--baseline",
        baseline_yaml,
    )
    assert res_bad_adapter.returncode == 2

    # Both stdin exits 2.
    res_both_stdin = _run_cbdd("detect", "-", "--adapter", "yaml", "--baseline", "-")
    assert res_both_stdin.returncode == 2

    # Unversioned YAML baseline exits 2.
    unversioned = tmp_path / "unversioned.yaml"
    unversioned.write_text("rules:\n  /a:\n    expected: 1\n", encoding="utf-8")
    res_unversioned = _run_cbdd(
        "detect",
        str(FIXTURES / "snapshot_clean.yaml"),
        "--baseline",
        str(unversioned),
    )
    assert res_unversioned.returncode == 2


def test_validate_baseline_yaml_and_date_normalization(tmp_path: Path) -> None:
    res = _run_cbdd(
        "validate-baseline",
        str(FIXTURES / "baseline_demo.yaml"),
        "--as-of",
        "2026-12-29",
    )
    assert res.returncode == 0
    summary = json.loads(res.stdout.decode("utf-8"))
    assert summary["ok"] is True
    assert summary["baseline_version"] == "1.0.0"
    assert summary["rule_count"] == 6

    # Unquoted YAML calendar date normalizes deterministically to YYYY-MM-DD string.
    yaml_with_date = tmp_path / "baseline_date.yaml"
    yaml_with_date.write_text(
        "\n".join(
            [
                'baseline_version: "1.0.0"',
                "baseline_profile: synthetic-date-profile",
                "severity_map:",
                "  changed-value: medium",
                "  removed-control: high",
                "  added-control: low",
                "  unapproved-value: high",
                "  insufficient_evidence: medium",
                "rules:",
                "  /enabled:",
                "    expected: true",
                "accept_list:",
                "  - pointer: /enabled",
                "    expected: true",
                "    observed: false",
                "    owner: example-team",
                "    justification: Synthetic migration",
                "    expires_at: 2027-06-30",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    baseline = load_baseline_file(str(yaml_with_date))
    assert baseline.accept_list[0].expires_at == "2027-06-30"
    assert baseline.accept_list[0].expires_date == date(2027, 6, 30)

    # Aware timestamp normalizes deterministically to UTC RFC 3339 ending in Z.
    parsed = strict_yaml_loads("ts: 2026-12-29T12:00:00+02:00\n")
    assert parsed == {"ts": "2026-12-29T10:00:00Z"}

    # Parsed dict passes parse_baseline_v1 identically to JSON.
    raw_yaml = strict_yaml_loads(
        (FIXTURES / "baseline_demo.yaml").read_text(encoding="utf-8")
    )
    assert parse_baseline_v1(raw_yaml).baseline_version == "1.0.0"


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        ("python_object", "x: !!python/object:builtins.dict {}\n"),
        (
            "python_apply",
            'x: !!python/object/apply:os.system ["echo pwned"]\n',
        ),
        (
            "binary_tag",
            "x: !!binary R0lGODlhAQABAIAAAP///wAAACH5BAEAAAAALAAAAAABAAEAAAICRAEAOw==\n",
        ),
        ("set_tag", "x: !!set\n  a: null\n"),
        ("omap_tag", "x: !!omap\n  - a: 1\n"),
        ("pairs_tag", "x: !!pairs\n  - a: 1\n"),
        ("duplicate_key", "a: 1\na: 2\n"),
        ("duplicate_nested_key", 'nested:\n  k: 1\n  "k": 2\n'),
        ("nan_lower", "x: .nan\n"),
        ("nan_mixed", "x: .NaN\n"),
        ("nan_upper", "x: .NAN\n"),
        ("pos_inf", "x: .inf\n"),
        ("plus_inf", "x: +.inf\n"),
        ("neg_inf", "x: -.inf\n"),
        ("overflow_float", "x: 1.0e+999\n"),
        ("neg_overflow_float", "x: -1.0e+999\n"),
        ("explicit_float_overflow", "x: !!float 1e999\n"),
        ("explicit_float_nan", "x: !!float .nan\n"),
        (
            "billion_laughs",
            "\n".join(
                [
                    'a: &a ["x", "x", "x", "x", "x", "x", "x", "x", "x"]',
                    "b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]",
                    "c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]",
                    "d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]",
                    "e: [*d, *d, *d, *d, *d, *d, *d, *d, *d]",
                ]
            )
            + "\n",
        ),
        ("anchor_only", "a: &a 1\n"),
        ("anchor_alias", "a: &a\n  k: v\nb: *a\n"),
        ("merge_key", "a: &a\n  k: v\nb:\n  <<: *a\n"),
        ("lone_surrogate_value", 'x: "\\uD800"\n'),
        ("lone_surrogate_key", '"\\uDC00": bad\n'),
        ("depth_map", '{"a":' * (MAX_DEPTH + 2) + "1" + "}" * (MAX_DEPTH + 2)),
        ("depth_seq", "a: " + "[" * (MAX_DEPTH + 1) + "1" + "]" * (MAX_DEPTH + 1)),
        ("non_string_int_key", "1: one\n"),
        ("non_string_bool_key", "true: yes\n"),
        ("non_string_null_key", "null: empty\n"),
        ("non_string_date_key", "2026-12-29: val\n"),
        ("unhashable_key", "[1, 2]: val\n"),
        ("multi_doc", "a: 1\n---\nb: 2\n"),
        ("empty_doc", ""),
        ("null_doc", "---\n"),
        ("list_root", "- a\n- b\n"),
        ("scalar_root", "just-a-string\n"),
        ("naive_timestamp", "ts: 2026-12-29T12:00:00\n"),
        ("utf8_bom", "\ufeffa: 1\n"),
    ],
)
def test_adversarial_yaml_rejected(label: str, payload: str, tmp_path: Path) -> None:
    with pytest.raises(InputError):
        strict_yaml_loads(payload, source_label=label)

    bad_file = tmp_path / f"{label}.yaml"
    bad_file.write_text(payload, encoding="utf-8")
    res = _run_cbdd(
        "detect",
        str(bad_file),
        "--baseline",
        str(FIXTURES / "baseline_demo.yaml"),
    )
    assert res.returncode == 2, f"{label} unexpectedly returned {res.returncode}"
    err = json.loads(res.stderr.decode("utf-8"))
    assert err["ok"] is False


def test_yaml_invalid_utf8_and_credential_guard_exit_2(tmp_path: Path) -> None:
    bad_utf8 = tmp_path / "bad_utf8.yaml"
    bad_utf8.write_bytes(b"key: \xff\xfe\n")
    res_utf8 = _run_cbdd(
        "detect",
        str(bad_utf8),
        "--baseline",
        str(FIXTURES / "baseline_demo.yaml"),
    )
    assert res_utf8.returncode == 2
    assert json.loads(res_utf8.stderr.decode("utf-8"))["ok"] is False

    sentinel = "SYNTHETIC-YAML-LEAK-CHECK-424242"
    cred_yaml = tmp_path / "cred.yaml"
    cred_yaml.write_text(f"db:\n  password: {sentinel}\n", encoding="utf-8")
    out_file = tmp_path / "must_not_exist.json"

    res_cred = _run_cbdd(
        "detect",
        str(cred_yaml),
        "--baseline",
        str(FIXTURES / "baseline_demo.yaml"),
        "--out",
        str(out_file),
    )
    assert res_cred.returncode == 2
    assert not out_file.exists()
    assert sentinel.encode("utf-8") not in res_cred.stderr
    err = json.loads(res_cred.stderr.decode("utf-8"))
    assert err["ok"] is False
    assert "/db/password" in err["error"]


def test_cli_detect_raw_utf8_lf_stdout_under_cp1252(tmp_path: Path) -> None:
    baseline_yaml = tmp_path / "unicode_baseline.yaml"
    baseline_yaml.write_text(
        "\n".join(
            [
                'baseline_version: "1.0.0"',
                "baseline_profile: synthetic-unicode-profile",
                "severity_map:",
                "  changed-value: medium",
                "  removed-control: high",
                "  added-control: low",
                "  unapproved-value: high",
                "  insufficient_evidence: medium",
                "rules:",
                "  /greeting:",
                '    expected: "caf\u00e9 \u2014 \u65e5\u672c\u8a9e"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    snap_yaml = tmp_path / "unicode_snap.yaml"
    snap_yaml.write_text(
        'greeting: "h\u00e9llo \u2014 \u65e5\u672c\u8a9e"\n',
        encoding="utf-8",
    )

    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "cp1252"

    res = _run_cbdd(
        "detect",
        str(snap_yaml),
        "--baseline",
        str(baseline_yaml),
        env=env,
    )
    assert res.returncode == 1
    assert res.stderr == b""
    assert b"\r" not in res.stdout
    assert "caf\u00e9 \u2014 \u65e5\u672c\u8a9e".encode("utf-8") in res.stdout
    assert "h\u00e9llo \u2014 \u65e5\u672c\u8a9e".encode("utf-8") in res.stdout
    decoded = json.loads(res.stdout.decode("utf-8"))
    assert validate_envelope(decoded) == []


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        ("nul", b"a: 1\x00\n"),
        ("bel", b"a: \x07\n"),
        ("esc", b"a: \x1b[31mred\x1b[0m\n"),
        ("del", b"a: \x7f\n"),
        ("utf8_bom", b"\xef\xbb\xbfa: 1\n"),
    ],
)
def test_yaml_control_chars_and_bom_exit_2_on_detect_and_validate(
    label: str, payload: bytes, tmp_path: Path
) -> None:
    bad_yaml = tmp_path / f"ctrl_{label}.yaml"
    bad_yaml.write_bytes(payload)

    res_detect = _run_cbdd(
        "detect",
        str(bad_yaml),
        "--baseline",
        str(FIXTURES / "baseline_demo.yaml"),
    )
    assert res_detect.returncode == 2, (
        f"detect {label} returned {res_detect.returncode}"
    )
    assert res_detect.stdout == b""
    assert json.loads(res_detect.stderr.decode("utf-8"))["ok"] is False

    res_validate = _run_cbdd("validate-baseline", str(bad_yaml))
    assert res_validate.returncode == 2, (
        f"validate-baseline {label} returned {res_validate.returncode}"
    )
    assert res_validate.stdout == b""
    assert json.loads(res_validate.stderr.decode("utf-8"))["ok"] is False
