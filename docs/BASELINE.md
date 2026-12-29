# Baseline v1 Authoring Guide

Versioned baselines let teams commit expected configuration constraints under code review and detect drift deterministically with `cbdd`.

> **Not a universal compliance baseline.** Every baseline declares a `baseline_profile` stating what system and environment it represents. This repository ships the JSON Schema and a synthetic example template only — it does not ship CIS-derived starter baselines.

Schema: [`schemas/baseline-v1.schema.json`](../schemas/baseline-v1.schema.json) (JSON Schema Draft 2020-12, bundled in the Python wheel).
Example template: [`examples/baseline-template.json`](../examples/baseline-template.json) (synthetic values only).

## Required Top-Level Fields

| Field | Type | Requirement |
| --- | --- | --- |
| `baseline_version` | string | Required. `"1"` or semver `"1.x.y"` (no leading zeros). Unversioned baselines and unknown major versions exit with code `2`. |
| `baseline_profile` | string | Required, non-blank. Declares the target profile this baseline represents. |
| `rules` | object | Required. Map of RFC 6901 JSON Pointers to rule constraint objects. |
| `accept_list` | array | Optional. Time-bounded approved deviations (defaults to `[]`). |
| `description` | string | Optional, non-blank human description. |
| `$schema` | string | Optional schema URI for editor validation. |

Unknown properties are rejected (`additionalProperties: false`).

## Rule Pointers (RFC 6901)

Rule keys and `accept_list[].pointer` values use RFC 6901 JSON Pointer syntax starting with `/`:

- Escape `~` as `~0` and `/` as `~1` (for example, key `app/tier` is `/annotations/app~1tier` and `meta~1/key` is `/annotations/meta~01~1key`).
- Array elements use non-negative canonical indices without leading zeros (for example, `/features/0`).
- Control characters CR/LF are rejected.
- Credential-looking pointer tokens (`password`, `passphrase`, `secret`, `token`, `access_token`, `refresh_token`, `client_secret`, `private_key`, `api_key`, `credential`) fail closed with exit code `2`, reporting only the pointer path.

## Rule Constraints

Each entry under `rules` must specify at least one constraint. When multiple constraints are present on the same rule, all constraints must pass (logical AND).

| Constraint | Semantics |
| --- | --- |
| `expected` | Exact deep JSON equality with strict types (`true` != `1`, `false` != `0`, `1` != `1.0`). |
| `minimum` | Inclusive lower bound for finite JSON numbers (booleans and strings fail). |
| `maximum` | Inclusive upper bound for finite JSON numbers. When both `minimum` and `maximum` are set, `minimum <= maximum` is required. |
| `enum` | Non-empty array of unique allowed JSON values (checked with strict JSON type equality). |

If the pointer does not resolve in the snapshot, `cbdd` emits a `removed` drift record. If it resolves and violates any constraint, `cbdd` emits a `changed` drift record.

## Time-Bounded `accept_list` Entries

Approved deviations must be explicit, owned, justified, and expiring:

| Field | Requirement |
| --- | --- |
| `pointer` | Required RFC 6901 JSON Pointer matching the rule pointer. |
| `expected` / `observed` | At least one is required. Best practice: pin both `expected` and `observed` (or `observed` for range/enum rules) so the exception cannot silently widen. |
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

Baselines pass through the same strict RFC 8259 loader as snapshots:

- Rejects `NaN`, `Infinity`, `-Infinity`, and overflowing numbers such as `1e999`.
- Rejects duplicate object keys and unpaired UTF-16 surrogates.
- Rejects nesting deeper than `128` levels.
- Rejects credential-looking keys anywhere in the JSON document or decoded RFC 6901 pointer tokens without echoing raw values.

## CLI Workflows

```bash
# Validate a baseline file (exits 0 if valid, 2 on error)
cbdd validate-baseline examples/baseline-template.json --as-of 2026-12-29

# Evaluate a snapshot against a versioned baseline (default mode)
cbdd diff snapshot.json --baseline examples/baseline-template.json --as-of 2026-12-29

# Legacy Slice 0 raw JSON-tree diff (unversioned plain object)
cbdd diff snapshot.json --baseline plain-config.json --raw
```

`validate-baseline` exits `0` when the baseline conforms to the schema and safety guards, and reports `expired_accept_entries` and `expired_accept_pointers` relative to `--as-of`. Running `cbdd diff` without `--raw` rejects unversioned baselines with exit code `2`.
