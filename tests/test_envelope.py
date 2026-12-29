"""Tests for findings envelope v0 emitter, schema validation, and golden output."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

from config_drift_detector.diff import DriftRecord, diff_configs
from config_drift_detector.envelope import (
    DEFAULT_INGESTED_AT,
    build_envelope,
    load_envelope_v0_schema,
    normalize_location_path,
    normalize_rfc3339_utc,
    serialize_envelope,
    validate_envelope,
)
from config_drift_detector.model import InputError, load_config_file

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "tests" / "fixtures"
EXPECTED_SCHEMA_SHA256 = (
    "06b62c70bb63a4c2877073fce19e4976b72968a887fb858f2fc40f6d3d217f1e"
)
EXT_KEY_PATTERN = re.compile(r"^ext_[a-z0-9]+_[a-z0-9_]+$")


def test_vendored_schema_matches_upstream_sha256() -> None:
    schema_bytes = (
        REPO_ROOT / "schemas" / "findings-envelope-v0.schema.json"
    ).read_bytes()
    assert hashlib.sha256(schema_bytes).hexdigest() == EXPECTED_SCHEMA_SHA256
    assert load_envelope_v0_schema()["title"] == "Koality Findings Envelope v0"


def test_envelope_validates_and_has_no_fake_start_line() -> None:
    baseline = load_config_file(str(FIXTURES / "baseline_basic.json"))
    snapshot = load_config_file(str(FIXTURES / "snapshot_drift.json"))
    records = diff_configs(baseline, snapshot)
    envelope = build_envelope(
        records, snapshot_path=r"tests\fixtures\snapshot_drift.json"
    )

    assert validate_envelope(envelope) == []
    assert envelope["envelope_version"] == "0"
    assert len(envelope["findings"]) == 6

    pointers = [f["ext_drift_pointer"] for f in envelope["findings"]]
    assert pointers == sorted(pointers)

    finding_ids = [f["finding_id"] for f in envelope["findings"]]
    assert len(set(finding_ids)) == len(finding_ids)

    for finding in envelope["findings"]:
        assert finding["location"] == {"path": "tests/fixtures/snapshot_drift.json"}
        assert "start_line" not in finding["location"]
        assert finding["timestamps"] == {"ingested_at": DEFAULT_INGESTED_AT}
        for key in finding:
            if key.startswith("ext_"):
                assert EXT_KEY_PATTERN.match(key), key


def test_finding_id_invariant_across_ingested_at() -> None:
    records = [DriftRecord("/ports/https", "changed", 443, 8443)]
    env_a = build_envelope(
        records,
        snapshot_path="snapshot.json",
        ingested_at="2026-01-01T00:00:00Z",
    )
    env_b = build_envelope(
        records,
        snapshot_path="snapshot.json",
        ingested_at="2026-12-28T19:00:00-06:00",
    )
    assert env_a["findings"][0]["finding_id"] == env_b["findings"][0]["finding_id"]
    assert (
        env_a["findings"][0]["evidence_hash"] == env_b["findings"][0]["evidence_hash"]
    )
    assert env_b["findings"][0]["timestamps"]["ingested_at"] == "2026-12-29T01:00:00Z"


def test_normalize_rfc3339_utc() -> None:
    assert normalize_rfc3339_utc("2026-12-28T12:00:00z") == "2026-12-28T12:00:00Z"
    assert (
        normalize_rfc3339_utc("2026-12-28T12:00:00.500000Z") == "2026-12-28T12:00:00.5Z"
    )
    assert (
        normalize_rfc3339_utc("2026-12-28T12:00:00.000000Z") == "2026-12-28T12:00:00Z"
    )
    assert normalize_rfc3339_utc("2026-12-28T06:00:00-06:00") == "2026-12-28T12:00:00Z"

    for bad in (
        "",
        "2026-12-28",
        "2026-12-28T12:00:00",
        "2026-12-28T12:00Z",
        "20261228T120000Z",
        "2026-12-28 12:00:00Z",
        "2026-12-28T12:00:00+0500",
        "2026-W52-1T12:00:00Z",
        "\u0662\u0660\u0662\u0666-12-28T12:00:00Z",
        "2026-12-28T12:00:00.\u0665Z",
        "9999-12-31T23:59:59-05:00",
        "0001-01-01T00:00:00+05:00",
        "not-a-timestamp",
        "2026-12-28T12:00:00Z\n",
        "\n2026-12-28T12:00:00Z",
        " 2026-12-28T12:00:00Z ",
        "2026-12-28T12:00:00Z\r\n",
    ):
        with pytest.raises(InputError) as exc_info:
            normalize_rfc3339_utc(bad)
        if bad:
            assert bad not in str(exc_info.value)


def test_validate_envelope_rejects_trailing_newlines_and_inverted_lines() -> None:
    base = build_envelope(
        [DriftRecord("/k", "changed", 1, 2)],
        snapshot_path="snapshot.json",
    )
    assert validate_envelope(base) == []

    # Trailing newline in finding_id
    bad_id = json.loads(json.dumps(base))
    bad_id["findings"][0]["finding_id"] += "\n"
    assert any("finding_id" in err for err in validate_envelope(bad_id))

    # Trailing newline in evidence_hash
    bad_ev = json.loads(json.dumps(base))
    bad_ev["findings"][0]["evidence_hash"] += "\n"
    assert any("evidence_hash" in err for err in validate_envelope(bad_ev))

    # Trailing newline in timestamps.ingested_at
    bad_ts = json.loads(json.dumps(base))
    bad_ts["findings"][0]["timestamps"]["ingested_at"] += "\n"
    assert any("timestamps.ingested_at" in err for err in validate_envelope(bad_ts))

    # Arabic-Indic digits in timestamps.ingested_at rejected (ASCII [0-9] only)
    bad_ts_unicode = json.loads(json.dumps(base))
    bad_ts_unicode["findings"][0]["timestamps"]["ingested_at"] = (
        "\u0662\u0660\u0662\u0666-12-28T12:00:00Z"
    )
    assert any(
        "timestamps.ingested_at" in err for err in validate_envelope(bad_ts_unicode)
    )

    # Trailing newline in top-level and finding ext_* keys
    bad_ext_top = json.loads(json.dumps(base))
    bad_ext_top["ext_drift_note\n"] = "x"
    assert any("extension key" in err for err in validate_envelope(bad_ext_top))

    bad_ext_finding = json.loads(json.dumps(base))
    bad_ext_finding["findings"][0]["ext_drift_extra\n"] = "x"
    assert any("extension key" in err for err in validate_envelope(bad_ext_finding))

    # end_line < start_line cross-field check (MINOR-4)
    bad_lines = json.loads(json.dumps(base))
    bad_lines["findings"][0]["location"]["start_line"] = 10
    bad_lines["findings"][0]["location"]["end_line"] = 5
    assert any("end_line" in err for err in validate_envelope(bad_lines))


def test_normalize_location_path() -> None:
    assert normalize_location_path("-") == "stdin"
    assert normalize_location_path(r"a\b\c.json") == "a/b/c.json"
    with pytest.raises(InputError):
        normalize_location_path("")
    with pytest.raises(InputError):
        normalize_location_path("a\x00b.json")


def test_golden_envelope_byte_identical() -> None:
    golden_path = REPO_ROOT / "tests" / "golden" / "basic_drift.envelope.json"
    baseline = load_config_file(str(FIXTURES / "baseline_basic.json"))
    snapshot = load_config_file(str(FIXTURES / "snapshot_drift.json"))
    records = diff_configs(baseline, snapshot)
    envelope = build_envelope(
        records, snapshot_path="tests/fixtures/snapshot_drift.json"
    )
    actual = serialize_envelope(envelope)
    expected = golden_path.read_text(encoding="utf-8")
    assert actual == expected
    assert "\r" not in actual
    assert actual.endswith("\n")
    assert validate_envelope(json.loads(expected)) == []
