# Adapter Architecture & Snapshot-Capture Guidance

`cbdd` normalizes every supported input format into one canonical JSON-compatible mapping through a narrow pluggable adapter contract ([`src/config_drift_detector/adapters.py`](../src/config_drift_detector/adapters.py)). Downstream diffing, baseline evaluation, credential guards, and Findings Envelope v0 emission never depend on the source serialization format.

> **Scope note:** Generic `json` and `yaml` adapters plus the ported `windows-gpo` adapter ship in Slice 2. Additional format-specific adapters (nginx, k8s manifests, cloud resource JSON) are planned for subsequent slices.

## Registered Adapters

| Adapter | Extensions | Loader & Guards |
| --- | --- | --- |
| `json` | `.json` | Strict RFC 8259 loader (`strict_json_loads`): rejects `NaN`/`Infinity`/`-Infinity`, overflowing numbers, huge ints (> Python's digit limit), duplicate keys, unpaired UTF-16 surrogates, nesting > `128`, non-object roots, symlinks/NTFS junctions, and credential-looking keys. |
| `yaml` | `.yaml`, `.yml` | Strict `yaml.SafeLoader` subclass (`strict_yaml_loads`): single document only, mapping root only, rejects arbitrary tags (`!!python/*`, `!!binary`, `!!set`, `!!omap`, `!!pairs`), rejects anchors/aliases and `<<` merge keys, rejects duplicate keys, rejects non-string mapping keys, rejects non-finite floats (`.nan`/`.inf`/`-.inf`/overflows), rejects naive timestamps, rejects unpaired UTF-16 surrogates, rejects nesting > `128`, rejects symlinks/NTFS junctions, and rejects credential-looking keys. |
| `windows-gpo` | *(explicit `--adapter windows-gpo`)* | Strict RFC 8259 JSON loader + Windows/GPO/host-security normalizer (`src/config_drift_detector/windows_gpo.py`): inherits all `json` guards (including `reject_credential_keys` and symlink/NTFS junction rejection), resolves documented AD/GPO/host/audit candidate paths into canonical `ad`, `host`, and `audit` sections, strips only allow-listed capture-time fields (default-deny for all others), and propagates `unknown`/`insufficient_evidence` semantics while preserving baseline-derived severities (never overwriting with hardcoded defaults). |

Adapter selection for `cbdd detect`:

- File paths auto-detect by case-insensitive suffix (`.json`, `.yaml`, `.yml`).
- Pass `--adapter json`, `--adapter yaml`, or `--adapter windows-gpo` to select an adapter explicitly (`windows-gpo` always requires `--adapter windows-gpo` so `.json` remains mapped to the generic `json` adapter).
- Reading a snapshot from stdin (`-`) has no extension, so `--adapter` is required.

## Avoiding Nondeterministic Fields in Snapshots

Identical configurations must yield byte-identical findings envelopes. Before capturing a snapshot for `cbdd detect`:

1. **Strip volatile metadata on capture.** Exclude wall-clock timestamps (`captured_at`, `generated_at`, `last_modified`), ephemeral request/run IDs, PIDs, temporary paths, and non-reproducible random salts or UUIDs.
2. **Stabilize list ordering.** RFC 6901 array indices (`/items/0`, `/items/1`) are position-sensitive. Sort exported lists by a stable natural key (such as name or ID) before writing the snapshot.
3. **Exclude secrets before export.** `cbdd` fails closed with exit code `2` on credential-looking keys (`password`, `passphrase`, `secret`, `token`, `access_token`, `refresh_token`, `client_secret`, `private_key`, `api_key`, `credential`). Export redacted configuration structure only, never raw secret material.
4. **Emit UTF-8 with LF line endings.** Both adapters decode strictly as UTF-8 and emit raw UTF-8 LF JSON output regardless of host locale (for example, `cp1252` on Windows).

## Snapshot-Capture Guidance: `json` Adapter

- Export exactly **one** top-level JSON object (`{ ... }`), not an array, scalar, or NDJSON stream.
- Ensure your exporter produces strict RFC 8259 JSON:
  - No trailing commas or comments.
  - No `NaN`, `Infinity`, or `-Infinity` values.
  - No duplicate keys at any nesting depth (avoid hand-concatenated JSON).
  - Preserve type distinctions: booleans (`true`/`false`), integers (`1`), and floats (`1.0`) are compared strictly.
- Use `jq --sort-keys` or equivalent deterministic serialization when committing snapshots or golden fixtures for human review.

Example sanitized capture:

```bash
my-tool export-config --format json --exclude-timestamps \
  | jq --sort-keys 'del(.meta.captured_at, .meta.run_id)' \
  > snapshot.json
```

## Snapshot-Capture Guidance: `yaml` Adapter

- Export exactly **one** YAML document whose root is a mapping (avoid multi-document `---` streams and empty files).
- **Do not use anchors (`&`) or aliases (`*`) or merge keys (`<<`).** Flatten/inline values during export so alias-expansion ("billion laughs") attacks are structurally impossible.
- **Quote YAML 1.1 ambiguous scalars.** PyYAML implements YAML 1.1, which parses bare `yes`, `no`, `on`, `off` (and case variants) as booleans, unquoted `0123` as octal, `1:30` as sexagesimal, and `1e3` (without an exponent sign) as a string rather than a float (`1.0e+3` is a float). Always quote literal strings such as `"yes"`, `"no"`, `"on"`, `"off"`, and version strings such as `"1.0"` or `"1.10"`.
- **Quote mapping keys that look like scalars.** Non-string keys (`1:`, `true:`, `null:`, `2026-12-29:`) are rejected to prevent implicit coercion and collision with JSON keys.
- **Timestamp handling (deterministic, no silent local time):**
  - Unquoted calendar dates (`2026-12-29`) normalize deterministically to ISO 8601 strings (`"2026-12-29"`).
  - Unquoted timezone-aware timestamps (`2026-12-29T12:00:00+02:00`) normalize deterministically to UTC RFC 3339 strings ending in `Z` (`"2026-12-29T10:00:00Z"`).
  - Naive timestamps without a timezone offset (`2026-12-29T12:00:00`) are **rejected** with exit code `2`; include an explicit timezone offset or quote the value as a string.
- Keep snapshots free of `.nan`, `.inf`, `-.inf`, `!!python/*`, `!!binary`, `!!set`, `!!omap`, `!!pairs`, and duplicate keys.

Example sanitized capture:

```bash
my-tool export-config --format yaml --no-anchors --exclude-timestamps \
  > snapshot.yaml
```

## Snapshot-Capture Guidance: `windows-gpo` Adapter

The `windows-gpo` adapter ports the fixture-only evaluation semantics of `ai-router` `scripts/windows-security/` (`evaluate_ad_gpo_snapshot.py` and `evaluate_host_security.py`) into the canonical `cbdd` model. It is strictly offline: it never connects to a domain controller, invokes PowerShell, handles credentials, or modifies policy.

- **Export format:** A single UTF-8 RFC 8259 JSON object containing AD/GPO settings (`controls`, `group_policy`, `password_policy`, `account_lockout`, `domain`), Windows host settings (`controls`, `security_options`, `settings`), advanced audit policy (`audit_policy` or `controls.audit_policy`), or any combination of those.
- **Candidate-path alias resolution (reference precedence):**
  - AD/GPO password policy: `controls.<name>` → `group_policy.password_policy.<name>` → `group_policy.password_policy.<alias>` (`min_length`, `history_count`) → `password_policy.<name>` → `password_policy.<alias>` → `domain.<name>`.
  - AD/GPO lockout policy: `controls.<name>` → `group_policy.account_lockout.<name>` → `account_lockout.<name>` → `domain.<name>`.
  - Other AD/GPO controls: `controls.<name>` → `group_policy.<name>` → `domain.<name>`.
  - Host security booleans: `controls.<name>` → `security_options.<name>` → `settings.<name>`.
  - Audit policy: `audit_policy` → `controls.audit_policy` (case-insensitive category and subcategory lookup; matches the reference script by stopping at top-level `audit_policy` if present even when empty).
- **Legacy `group_policy.password.*` collision (exit `2`):** Because `reject_credential_keys` forbids any object key matching `password` (case-insensitive), legacy `group_policy.password.*` exports are intentionally rejected with exit code `2` (pointer `/group_policy/password`, zero value leakage). Export password policy controls under `group_policy.password_policy.*`, `password_policy.*`, `controls.*`, or `domain.*` instead.
- **Default-deny nondeterministic timestamp allow-list:** Only these explicitly declared capture-time paths are validated (timezone-aware RFC 3339) and stripped at load so re-captures remain byte-identical:
  - `captured_at`, `exported_at`, `generated_at`, `timestamp`
  - `metadata.captured_at`, `metadata.exported_at`, `metadata.generated_at`, `metadata.timestamp`
  - Naive timestamps without a timezone offset (or non-string values) in those fields fail closed with exit code `2`.
  - All other timestamp-like fields (for example `last_modified`, `when_changed`, or `metadata.run_id`) are **not** stripped and remain preserved under `unmapped`.
- **Value normalization & `insufficient_evidence`:**
  - `required` AD settings (`ldap_signing`, `ldap_channel_binding`, `smb_signing`, `ntlm_restriction`) trim and casefold strings (`"  Required  "` → `"required"`).
  - Audit policy values normalize strings (`"Success & Failure"` → `"success and failure"`) and `Success`/`Failure` string lists (`["Failure", "Success"]` → `"success and failure"`).
  - Missing controls are never guessed (left absent → `change_type: "removed"`, `ext_drift_type: "removed-control"`, `ext_drift_status: "insufficient_evidence"`). Invalid evidence value types (e.g., string for a numeric rule, integer for a required string/bool rule, or unknown audit list) remain preserved and are reclassified to `ext_drift_type: "insufficient_evidence"` and `ext_drift_status: "insufficient_evidence"`, re-resolving severity from the committed baseline.
- **Non-universal baseline posture:** [`examples/windows-gpo-baseline-template.json`](../examples/windows-gpo-baseline-template.json) is a synthetic example template only, not a CIS or universal compliance baseline. Consumers commit their own versioned baselines declaring an explicit `baseline_profile`.

Example sanitized invocation:

```bash
cbdd detect tests/fixtures/windows_ad_gpo_compliant.json \
  --adapter windows-gpo \
  --baseline examples/windows-gpo-baseline-template.json
```

## Canonical Equivalence Guarantee

The same logical configuration serialized as JSON or YAML produces identical drift records, identical `evidence_hash` values, and — when supplied with the same logical input path (such as stdin `-`) — byte-identical findings envelopes.

## Adding a Future Adapter

Implement the `Adapter` protocol in `src/config_drift_detector/adapters.py`:

- `name: str` — unique lowercase identifier.
- `extensions: tuple[str, ...]` — lowercase dot-prefixed suffixes for auto-detection.
- `capture_guidance: str` — concise deterministic capture instructions.
- `parse(raw: str, *, source_label: str = "input") -> dict[str, Any]`
- `load(path: str | Path, *, source_label: str = "input") -> dict[str, Any]`

Every adapter must:

1. Return only canonical JSON-compatible types (`dict[str, Any]`, `list`, `str`, `int`, finite `float`, `bool`, `None`).
2. Enforce `MAX_DEPTH`, unpaired-surrogate rejection, and `reject_credential_keys`.
3. Ship with snapshot-capture guidance in this document and parity/round-trip tests under `tests/`.
