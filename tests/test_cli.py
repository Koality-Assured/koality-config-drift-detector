"""Tests for the ``cbdd`` CLI entry point and exit code contract."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from config_drift_detector.envelope import validate_envelope
from config_drift_detector.model import MAX_JSON_DEPTH

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "tests" / "fixtures"
GOLDEN = REPO_ROOT / "tests" / "golden" / "basic_drift.envelope.json"


def _run_cbdd(
    *args: str, stdin_bytes: bytes | None = None
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "config_drift_detector.cli", *args],
        input=stdin_bytes,
        capture_output=True,
        check=False,
    )


def test_cli_exit_0_no_drift() -> None:
    res = _run_cbdd(
        "diff",
        str(FIXTURES / "snapshot_clean.json"),
        "--baseline",
        str(FIXTURES / "baseline_basic.json"),
        "--raw",
    )
    assert res.returncode == 0
    assert res.stderr == b""
    assert b"\r" not in res.stdout
    env = json.loads(res.stdout.decode("utf-8"))
    assert validate_envelope(env) == []
    assert env["findings"] == []


def test_cli_exit_1_drift_byte_identical_repeated_runs(tmp_path: Path) -> None:
    out1 = tmp_path / "run1.json"
    out2 = tmp_path / "run2.json"
    snap = "tests/fixtures/snapshot_drift.json"
    base = "tests/fixtures/baseline_basic.json"

    res1 = subprocess.run(
        [
            sys.executable,
            "-m",
            "config_drift_detector.cli",
            "diff",
            snap,
            "--baseline",
            base,
            "--raw",
            "--out",
            str(out1),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        check=False,
    )
    res2 = subprocess.run(
        [
            sys.executable,
            "-m",
            "config_drift_detector.cli",
            "diff",
            snap,
            "--baseline",
            base,
            "--raw",
            "--out",
            str(out2),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        check=False,
    )
    assert res1.returncode == 1
    assert res2.returncode == 1
    bytes1 = out1.read_bytes()
    bytes2 = out2.read_bytes()
    assert bytes1 == bytes2
    assert bytes1 == GOLDEN.read_bytes()
    assert b"\r" not in bytes1


def test_cli_stdin_support() -> None:
    snap_bytes = (FIXTURES / "snapshot_drift.json").read_bytes()
    res = _run_cbdd(
        "diff",
        "-",
        "--baseline",
        str(FIXTURES / "baseline_basic.json"),
        "--raw",
        stdin_bytes=snap_bytes,
    )
    assert res.returncode == 1
    env = json.loads(res.stdout.decode("utf-8"))
    assert validate_envelope(env) == []
    assert env["findings"][0]["location"] == {"path": "stdin"}


def test_cli_rejects_both_stdin() -> None:
    res = _run_cbdd("diff", "-", "--baseline", "-")
    assert res.returncode == 2
    err = json.loads(res.stderr.decode("utf-8"))
    assert err["ok"] is False


def test_cli_credential_guard_exit_2_without_leaking_value(tmp_path: Path) -> None:
    sentinel = "SYNTHETIC-LEAK-CHECK-98765"
    bad_snap = tmp_path / "cred_snap.json"
    bad_snap.write_text(json.dumps({"db": {"password": sentinel}}), encoding="utf-8")
    out_file = tmp_path / "should_not_exist.json"

    res = _run_cbdd(
        "diff",
        str(bad_snap),
        "--baseline",
        str(FIXTURES / "baseline_basic.json"),
        "--raw",
        "--out",
        str(out_file),
    )
    assert res.returncode == 2
    assert not out_file.exists()
    assert sentinel.encode("utf-8") not in res.stderr
    err = json.loads(res.stderr.decode("utf-8"))
    assert err["ok"] is False
    assert "/db/password" in err["error"]


@pytest.mark.parametrize(
    "bad_content",
    [
        "{not json",
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"x": 1e999}',
        '{"x": -1e999}',
        '{"x": 1e309}',
        '{"x": 9e9999999}',
        '{"x": "\\uD800"}',
        '{"\\uDC00": "v"}',
        '{"x": 1, "x": 2}',
        '{"a":' * (MAX_JSON_DEPTH + 2) + "1" + "}" * (MAX_JSON_DEPTH + 2),
        "[1, 2, 3]",
    ],
)
def test_cli_malformed_inputs_exit_2(tmp_path: Path, bad_content: str) -> None:
    bad_file = tmp_path / "bad.json"
    bad_file.write_text(bad_content, encoding="utf-8")
    res = _run_cbdd(
        "diff",
        str(bad_file),
        "--baseline",
        str(FIXTURES / "baseline_basic.json"),
        "--raw",
    )
    assert res.returncode == 2
    err = json.loads(res.stderr.decode("utf-8"))
    assert err["ok"] is False


def test_cli_missing_file_and_bad_args_exit_2(tmp_path: Path) -> None:
    res_missing = _run_cbdd(
        "diff",
        str(tmp_path / "nope.json"),
        "--baseline",
        str(FIXTURES / "baseline_basic.json"),
    )
    assert res_missing.returncode == 2

    res_args = _run_cbdd("diff", str(FIXTURES / "snapshot_clean.json"))
    assert res_args.returncode == 2
    err = json.loads(res_args.stderr.decode("utf-8"))
    assert err["ok"] is False


@pytest.mark.parametrize(
    "bad_ts",
    [
        "2026-12-28",
        "2026-12-28T12:00:00Z\n",
        " 2026-12-28T12:00:00Z ",
    ],
)
def test_cli_invalid_ingested_at_exit_2(bad_ts: str) -> None:
    res = _run_cbdd(
        "diff",
        str(FIXTURES / "snapshot_clean.json"),
        "--baseline",
        str(FIXTURES / "baseline_basic.json"),
        "--raw",
        "--ingested-at",
        bad_ts,
    )
    assert res.returncode == 2
    err = json.loads(res.stderr.decode("utf-8"))
    assert err["ok"] is False
