# Baseline v1 Authoring Guide

Versioned baselines let teams commit expected configuration constraints and explicit severity rules under code review and detect drift deterministically with `cbdd`.

> **Not a universal compliance baseline.** Every baseline declares a `baseline_profile` stating what system and environment it represents. This repository ships the JSON Schema and synthetic example templates only — it does not ship CIS-derived starter baselines.

Schema: [`schemas/baseline-v1.schema.json`](../schemas/baseline-v1.schema.json) (JSON Schema Draft 2020-12, bundled in the Python wheel).
Example templates: [`examples/baseline-template.json`](../examples/baseline-template.json) and [`examples/windows-gpo-baseline-template.json`](../examples/windows-gpo-baseline-template.json) (synthetic values only).

## Required Top-Level Fields

| Field | Type | Requirement |
| --- | --- | --- |
| `baseline_version` | string | Required. `"1"` or semver `"1.x.y"` (ASCII `[0-9]`, no leading zeros). Unversioned baselines and unknown major versions exit with code `2`. |
| `baseline_profile` | string | Required, non-blank. Declares the target profile this baseline represents. |
| `rules` | object | Required. Map of RFC 6901 JSON Pointers to rule constraint objects. |
| `severity_map` | object | Required. Maps all five drift classification types to Findings Envelope v0 severities (`critical`, `high`, `medium`, `low`, `info`). No hardcoded tool defaults are used. |
| `report_added_controls` | boolean | Optional (default `false`). When `true`, snapshot keys not covered by any baseline rule are emitted as `added-control` drift findings using `severity_map["added-control"]`. |
| `accept_list` | array | Optional. Time-bounded approved deviations (defaults to `[]`). |
| `description` | string | Optional, non-blank human description. |
| `$schema` | string | Optional schema URI for editor validation. |

Unknown properties are rejected (`additionalProperties: false`).

## Severity Mapping Rules (Slice 3)

Every baseline-evaluated finding derives its Envelope v0 `severity` strictly from the baseline — never from hardcoded tool defaults.

### Drift Classification Types

| Drift type (`ext_drift_type`) | `ext_drift_change_type` | `ext_drift_status` | When emitted |
| --- | --- | --- | --- |
| `changed-value` | `changed` | *(omitted unless expired accept)* | Pointer exists with valid value type, violates `expected`, `minimum`, or `maximum`. |
| `removed-control` | `removed` | `insufficient_evidence` | Declared rule pointer is absent from the snapshot. |
| `added-control` | `added` | *(omitted unless expired accept)* | Uncovered snapshot pointer when `report_added_controls: true`. |
| `unapproved-value` | `changed` | *(omitted unless expired accept)* | Pointer exists with valid value type, violates `enum`. |
| `insufficient_evidence` | `changed` | `insufficient_evidence` | Pointer exists with unparseable or invalid evidence type (for example, string/boolean/null for a numeric `minimum`/`maximum` rule, or invalid value shape for a `windows-gpo` control). |

Expired `accept_list` entries retain their underlying `ext_drift_type` and add `ext_drift_status: "insufficient_evidence"` and `ext_drift_accept_expired: true`.

### Valid Severity Vocabulary

All severities use the frozen Findings Envelope v0 vocabulary verbatim:

- `critical`, `high`, `medium`, `low`, `info`

Missing `severity_map`, missing drift-type keys in top-level `severity_map`, unknown drift-type keys, empty per-rule `severity_map`, or invalid severity strings (including trailing newlines, wrong case, or control/format Unicode characters) fail validation with exit code `2`.

### Precedence Order

For any drift record at pointer `P` with classification `T`, severity resolves in strict most-specific-first order (recorded in `ext_drift_severity_source`):

1. `rules[P].severity_map[T]` → `ext_drift_severity_source: "rule.severity_map"`
2. `rules[P].severity` → `ext_drift_severity_source: "rule.severity"`
3. `severity_map[T]` → `ext_drift_severity_source: "baseline.severity_map"`

`severity` and `ext_*` metadata are excluded from `finding_id` hashing per the Envelope v0 contract, so scoring the same drift with two different baselines yields distinct severities with identical `finding_id` and `evidence_hash` values.

## Rule Pointers (RFC 6901)

Rule keys and `accept_list[].pointer` values use RFC 6901 JSON Pointer syntax starting with `/`:

- Escape `~` as `~0` and `/` as `~1` (for example, key `app/tier` is `/annotations/app~1tier` and `meta~1/key` is `/annotations/meta~01~1key`).
- Array elements use non-negative canonical indices without leading zeros (for example, `/features/0`).
- Control, format, surrogate, and line/paragraph separator Unicode characters (`Cc`, `Cf`, `Cs`, `U+2028`, `U+2029`) are rejected before whitespace checks.
- Credential-looking pointer tokens (`password`, `passphrase`, `secret`, `token`, `access_token`, `refresh_token`, `client_secret`, `private_key`, `api_key`, `credential`) fail closed with exit code `2`, reporting only the pointer path.

## Rule Constraints

Each entry under `rules` must specify at least one constraint. When multiple constraints are present on the same rule, all constraints must pass (logical AND).

| Constraint | Semantics |
| --- | --- |
| `expected` | Exact deep JSON equality with strict types (`true` != `1`, `false` != `0`, `1` != `1.0`). |
| `minimum` | Inclusive lower bound for finite JSON numbers (booleans, strings, and null emit `insufficient_evidence`). |
| `maximum` | Inclusive upper bound for finite JSON numbers. When both `minimum` and `maximum` are set, `minimum <= maximum` is required. |
| `enum` | Non-empty array of unique allowed JSON values (violations emit `unapproved-value`, checked with strict JSON type equality). |
| `severity` | Optional per-rule severity override (`critical` / `high` / `medium` / `low` / `info`). |
| `severity_map` | Optional non-empty per-rule drift-type severity override map (highest precedence). |

## Time-Bounded `accept_list` Entries

Approved deviations must be explicit, owned, justified, and expiring:

| Field | Requirement |
| --- | --- |
| `pointer` | Required RFC 6901 JSON Pointer matching the rule pointer (or added pointer when `report_added_controls: true`). |
| `expected` / `observed` | At least one is required. Best practice: pin both `expected` and `observed` (or `observed` for range/enum/added rules) so the exception cannot silently widen. |
| `owner` | Required non-blank team or role accountable for the exception. |
| `justification` | Required non-blank explanation of why the deviation is approved. |
| `expires_at` | Required real UTC calendar date (`YYYY-MM-DD`, inclusive). |

### Expiry Behavior

Compare `expires_at` against `--as-of YYYY-MM-DD` (defaults to the current UTC date):

- **Active (`expires_at >= as_of`):** suppresses the matching drift record. If all drift is actively accepted, `cbdd diff` emits `findings: []` and exits `0`.
- **Expired (`expires_at < as_of`):** never silently suppresses drift. `cbdd diff` emits the drift finding with:
  - `ext_drift_status: "insufficient_evidence"`
  - `ext_drift_accept_expired: true`
  - `ext_drift_accept_owner` and `ext_drift_accept_expires_at`
  and exits `1`.

When multiple entries match the same drift record, any active entry suppresses it; otherwise the expired entry with the latest `expires_at` is reported. Unused expired `accept_list` entries (whose rule currently passes) are surfaced by `cbdd validate-baseline`, while `cbdd diff` emits `insufficient_evidence` on matching drifted pointers.

## Input Safety Guards

Baselines pass through the same strict RFC 8259 loader (or strict safe YAML loader) as snapshots:

- Rejects `NaN`, `Infinity`, `-Infinity`, overflowing numbers such as `1e999`, and huge integers.
- Rejects duplicate object keys and UTF-8 BOM.
- Rejects Unicode `Cc` (C0, DEL, C1), `Cf` (BiDi/zero-width/BOM), `Cs` (unpaired surrogates), and `U+2028`/`U+2029`.
- Rejects nesting deeper than `128` levels and inputs larger than `64 MiB`.
- Rejects unsafe path forms (drive-relative, rooted-without-drive/UNC on Windows, NTFS ADS, trailing slash/backslash, reserved DOS device names) and symlinks/NTFS junctions across both non-collapsed and `os.path.normpath`-collapsed path prefixes.
- Rejects credential-looking keys anywhere in the document or decoded RFC 6901 pointer tokens without echoing raw values.

## CLI Workflows

```bash
# Validate a baseline file (exits 0 if valid, 2 on error)
cbdd validate-baseline examples/baseline-template.json --as-of 2026-12-29

# Evaluate a snapshot against a versioned baseline (default mode)
cbdd diff snapshot.json --baseline examples/baseline-template.json --as-of 2026-12-29

# Detect drift via adapter with baseline-derived severities
cbdd detect snapshot.yaml --baseline tests/fixtures/baseline_demo.yaml --as-of 2026-12-29

# Legacy Slice 0 raw JSON-tree diff (unversioned plain object)
cbdd diff snapshot.json --baseline plain-config.json --raw
```

`validate-baseline` exits `0` when the baseline conforms to the schema and safety guards, and reports `expired_accept_entries` and `expired_accept_pointers` relative to `--as-of`. Running `cbdd diff` without `--raw` rejects unversioned baselines and baselines missing `severity_map` with exit code `2`.
