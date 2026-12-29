<div align="center">

![Koality Config Drift Detector Banner](assets/koality-config-drift-detector-banner.svg)

# Koality Config Drift Detector

<p align="center">
  <img src="assets/koality-config-drift-detector-logo.svg" alt="Koality Config Drift Detector Logo" width="128" height="128" />
</p>

**Deterministic configuration drift detection against committed baselines.**

[![CI](https://github.com/Koality-Assured/koality-config-drift-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/Koality-Assured/koality-config-drift-detector/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python >=3.11](https://img.shields.io/badge/python-%3E%3D3.11-blue.svg)](pyproject.toml)
[![Domain: Security](https://img.shields.io/badge/domain-security-blueviolet.svg)](https://github.com/Koality-Assured/koality-config-drift-detector)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-yellow.svg)](https://conventionalcommits.org)

</div>

---

## Status: Slices 0, 1, 2 & 3 (Foundation + Baseline Format + Adapters + Baseline-Derived Severity)

This repository implements **Slice 0**, **Slice 1**, **Slice 2** (including the ported **`windows-gpo`** adapter), and **Slice 3** (baseline-derived severity classification and `insufficient_evidence` propagation) for `koality-config-drift-detector`:

- **Canonical config model & strict RFC 8259 JSON loader** (`src/config_drift_detector/model.py`):
  - Rejects `NaN`, `Infinity`, and `-Infinity` (`parse_constant`), overflowing numbers such as `1e999` (`parse_float`), and unpaired UTF-16 surrogates.
  - Rejects duplicate object keys at any nesting depth (`object_pairs_hook`).
  - Enforces `MAX_JSON_DEPTH = 128` via iterative pre-scan (strings/escapes ignored) plus `RecursionError` handling.
  - Fails closed with exit code `2` on credential-looking keys (`password`, `passphrase`, `secret`, `token`, `access_token`, `refresh_token`, `client_secret`, `private_key`, `api_key`, `credential`), reporting only the RFC 6901 pointer path and never echoing raw values.
- **RFC 6901 recursive JSON-tree diff engine** (`src/config_drift_detector/diff.py`):
  - Encodes pointer tokens per RFC 6901 (`~` → `~0`, `/` → `~1`).
  - Uses strict JSON type equality (so `true` != `1`, `false` != `0`, `1` != `1.0`).
  - Emits normalized drift records (`pointer`, `change_type`: `changed` / `removed` / `added`, `expected`, `observed`) sorted deterministically by pointer path.
- **Findings Envelope v0 emitter** (`src/config_drift_detector/envelope.py`):
  - Validates every emitted envelope against the vendored frozen schema at [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (provenance: [`schemas/README.md`](schemas/README.md), `Koality-Assured/koality-findings-normalizer@fb3e585`).
  - Stores drift fields under `ext_drift_pointer`, `ext_drift_change_type`, `ext_drift_expected`, and `ext_drift_observed`.
  - Computes deterministic 64-hex SHA-256 `evidence_hash` and `finding_id` values; defaults `timestamps.ingested_at` to the UTC epoch sentinel `1970-01-01T00:00:00Z`.
  - Sets `location.path` to the normalized snapshot path without fabricating `start_line`.
  - Serializes deterministically with sorted keys, 2-space indent, LF line endings, and trailing newline.
- **Versioned baseline v1 schema, severity classification & accept-list evaluator** (`schemas/baseline-v1.schema.json`, `src/config_drift_detector/baseline.py`):
  - Enforces required `baseline_version` (`"1"` or semver `"1.x.y"`), required `baseline_profile`, required top-level `severity_map` (all five drift types: `changed-value`, `removed-control`, `added-control`, `unapproved-value`, `insufficient_evidence`), optional `report_added_controls`, RFC 6901 `rules` (`expected`, `minimum`, `maximum`, `enum`, optional per-rule `severity` and `severity_map`), and time-bounded `accept_list` entries (`owner`, `justification`, `expires_at`).
  - Resolves every finding's Envelope v0 `severity` strictly from the baseline (`rule.severity_map` > `rule.severity` > `baseline.severity_map`) with zero hardcoded defaults, recording `ext_drift_type` and `ext_drift_severity_source`.
  - Propagates `ext_drift_status: "insufficient_evidence"` for missing rule keys, unparseable/invalid evidence types (including `windows-gpo` invalid shapes), and expired accept-list entries.
  - Validates baselines against Draft 2020-12 schema plus strict `\A...\Z` regex checks, Unicode `Cc`/`Cf`/`Cs`/`U+2028`/`U+2029` rejection before `.strip()`, calendar date checks, `minimum <= maximum`, and decoded pointer credential-key guards.
  - Active accept-list entries (`expires_at >= as_of`) suppress matching drift; expired entries (`expires_at < as_of`) emit findings flagged `ext_drift_status: "insufficient_evidence"` and `ext_drift_accept_expired: true`.
  - Ships authoring guide ([`docs/BASELINE.md`](docs/BASELINE.md)) and synthetic example templates ([`examples/baseline-template.json`](examples/baseline-template.json), [`examples/windows-gpo-baseline-template.json`](examples/windows-gpo-baseline-template.json)) — no bundled CIS-derived starter baselines.
- **Pluggable adapter architecture — `json`, `yaml` & `windows-gpo`** (`src/config_drift_detector/adapters.py`, `src/config_drift_detector/windows_gpo.py`, [`docs/ADAPTERS.md`](docs/ADAPTERS.md)):
  - Clean `Adapter` protocol (`name`, `extensions`, `capture_guidance`, `parse`, `load`) with deterministic registry (`get_adapter`, `list_adapters`, `detect_adapter_for_path`) and symlink / NTFS junction rejection on all file reads.
  - Generic `json` adapter reuses `strict_json_loads` and `reject_credential_keys` (also rejects huge ints beyond Python's string-digit limit).
  - Generic `yaml` adapter uses a strict `yaml.SafeLoader` subclass (single document, mapping root, rejects `!!python/*`, `!!binary`/`!!set`/`!!omap`/`!!pairs`, anchors/aliases/merge keys, duplicate keys, non-string mapping keys, non-finite floats, naive timestamps, unpaired surrogates, nesting > `128`, and credential-looking keys).
  - Ported `windows-gpo` adapter (`--adapter windows-gpo`) normalizes AD/GPO, Windows host-security, and advanced audit-policy JSON exports into canonical `ad`, `host`, and `audit` sections with exact reference candidate-path precedence, default-deny capture-time timestamp allow-listing, preserved `unknown` / `insufficient_evidence` semantics, and ported reference severities (`high`/`medium`). Ships parity tests against the reference semantics, synthetic fixtures under `tests/fixtures/windows_*.json`, and a synthetic baseline template at [`examples/windows-gpo-baseline-template.json`](examples/windows-gpo-baseline-template.json) (not a CIS or universal compliance baseline). Legacy `group_policy.password.*` keys are intentionally rejected with exit `2` by `reject_credential_keys`; use `group_policy.password_policy.*`, `password_policy.*`, `controls.*`, or `domain.*`.
  - Canonical equivalence: identical snapshots in JSON and YAML yield identical drift records, identical `evidence_hash` values, and byte-identical envelopes when passed via stdin (`-`).
  - Auto-detects `.json`, `.yaml`, and `.yml` extensions when `--adapter` is omitted; `windows-gpo` is always selected explicitly with `--adapter windows-gpo`.
- **`cbdd` CLI** (`src/config_drift_detector/cli.py`):
  - Offline only: no LLM calls, no network calls, no credential handling.
  - `cbdd detect` loads snapshots via the adapter registry (`json`/`yaml`/`windows-gpo`), evaluates against a versioned JSON/YAML `baseline-v1` document, and emits envelope v0 JSON.
  - `cbdd diff` requires a versioned `baseline-v1` document by default (unversioned baselines exit `2`); pass `--raw` for Slice 0 plain JSON-tree diff.
  - `cbdd validate-baseline` checks schema conformance, safety guards, and expired accept-list counts for JSON and YAML baselines.

Capabilities planned next (GHCR release packaging in **Slice 4**) are **not implemented yet** — see [Roadmap](#roadmap) below.

## Install

Requires Python 3.11+.

```bash
git clone https://github.com/Koality-Assured/koality-config-drift-detector.git
cd koality-config-drift-detector
python -m pip install -e ".[dev]"
```

## Quickstart Demo (`cbdd detect`)

```bash
# Committed YAML baseline vs drifted YAML snapshot → envelope v0 drift findings (exit 1)
cbdd detect tests/fixtures/snapshot_drift.yaml --baseline tests/fixtures/baseline_demo.yaml --as-of 2026-12-29
```

## CLI Usage

```bash
# Detect drift with auto-detected adapter (.json, .yaml, .yml) against a JSON or YAML baseline
cbdd detect tests/fixtures/snapshot_drift.yaml --baseline tests/fixtures/baseline_demo.yaml --as-of 2026-12-29

# Explicit Windows/GPO adapter against synthetic AD/GPO & host-security fixtures
cbdd detect tests/fixtures/windows_ad_gpo_drift.json --adapter windows-gpo --baseline examples/windows-gpo-baseline-template.json

# Explicit adapter selection (required when reading snapshot from stdin '-')
cat tests/fixtures/snapshot_drift.yaml | cbdd detect - --adapter yaml --baseline tests/fixtures/baseline_demo.yaml --as-of 2026-12-29

# Validate a versioned baseline-v1 document (JSON or YAML)
cbdd validate-baseline examples/baseline-template.json --as-of 2026-12-29
cbdd validate-baseline tests/fixtures/baseline_demo.yaml --as-of 2026-12-29

# Evaluate a snapshot against a versioned baseline (default mode; writes envelope v0 JSON)
cbdd diff snapshot.json --baseline examples/baseline-template.json --as-of 2026-12-29

# Slice 0 raw JSON-tree diff against an unversioned plain config object
cbdd diff snapshot.json --baseline plain-config.json --raw

# Write output to a file with an explicit RFC 3339 UTC timestamp
cbdd detect tests/fixtures/snapshot_drift.yaml --baseline tests/fixtures/baseline_demo.yaml --as-of 2026-12-29 --out drift.json --ingested-at 2026-12-29T12:00:00Z
```

`python -m config_drift_detector.cli` accepts the exact same arguments.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | No drift detected (valid empty `findings: []` envelope written) or valid baseline (`validate-baseline`) |
| `1` | Drift detected (valid envelope with normalized drift findings written, including expired accept-list entries) |
| `2` | Usage, input, baseline-schema, JSON, depth, duplicate-key, or credential-guard error (machine-readable JSON error on stderr; no output file written) |

## Envelope v0 Mapping

Each drift record becomes one finding conforming to [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json):

| Field | Value in Slices 0 & 1 |
| --- | --- |
| `rule_id` | `config-drift.<change_type>` (`changed` / `removed` / `added`) |
| `rule_version` | Package version (`0.1.0`) |
| `severity` | Baseline-derived (`rule.severity_map` > `rule.severity` > `baseline.severity_map`); `"medium"` fallback only in legacy Slice 0 `--raw` mode |
| `confidence` | `"high"` |
| `location.path` | Normalized POSIX snapshot path (`"stdin"` when reading from `-`); no fake `start_line` |
| `timestamps.ingested_at` | `--ingested-at` normalized to RFC 3339 UTC, or `1970-01-01T00:00:00Z` |
| `ext_drift_pointer` | RFC 6901 JSON Pointer |
| `ext_drift_change_type` | `"changed"`, `"removed"`, or `"added"` |
| `ext_drift_type` | `"changed-value"`, `"removed-control"`, `"added-control"`, `"unapproved-value"`, or `"insufficient_evidence"` (v1 baseline mode) |
| `ext_drift_severity_source` | `"rule.severity_map"`, `"rule.severity"`, or `"baseline.severity_map"` (v1 baseline mode) |
| `ext_drift_expected` | Baseline value or constraint summary (`null` when `added`) |
| `ext_drift_observed` | Snapshot value (`null` when `removed`) |
| `ext_drift_baseline_version` | Envelope-level version string (v1 baseline mode only) |
| `ext_drift_baseline_profile` | Envelope-level declared profile string (v1 baseline mode only) |
| `ext_drift_status` | `"insufficient_evidence"` on missing rule keys, unparseable/invalid evidence, or expired accept-list entries |
| `ext_drift_accept_expired` | `true` when an expired accept-list entry matched |
| `ext_drift_accept_owner` | Owner of the matched expired accept-list entry |
| `ext_drift_accept_expires_at` | Expiry date (`YYYY-MM-DD`) of the matched expired accept-list entry |

## Development & Checks

```bash
ruff format --check
ruff check
pytest tests
```

## Roadmap

| Slice | Scope | Status |
| --- | --- | --- |
| Slice 0 | Canonical model, RFC 6901 diff engine, strict JSON & credential guards, envelope v0 emitter, `cbdd diff` CLI, golden tests | **Implemented** |
| Slice 1 | Versioned baseline schema (`baseline_version`), rule constraints, time-bounded accept-lists, `cbdd validate-baseline`, authoring guide | **Implemented** |
| Slice 2 | Pluggable adapter architecture — generic `json` & `yaml` adapters, ported `windows-gpo` adapter with parity tests, `cbdd detect`, snapshot-capture guidance (`docs/ADAPTERS.md`) | **Implemented** |
| Slice 3 | Baseline-derived severity classification, `report_added_controls`, `insufficient_evidence` propagation, Wave 1 I/O & Unicode hardening | **Implemented** |
| Slice 4 | Offline GHCR container release and reproducible tagged builds | Planned |

## Security

See [SECURITY.md](SECURITY.md). All fixtures in this repository are synthetic and contain no credentials or real PII.

## License

MIT — see [LICENSE](LICENSE).
