# Schemas

## `findings-envelope-v0.schema.json`

- **Upstream source:** `Koality-Assured/koality-findings-normalizer@fb3e585` (`schemas/findings-envelope-v0.schema.json`)
- **SHA-256:** `06b62c70bb63a4c2877073fce19e4976b72968a887fb858f2fc40f6d3d217f1e`
- **Draft:** JSON Schema Draft 2020-12

This schema is frozen and owned upstream by `koality-findings-normalizer`. Do not edit it locally; re-vendor verbatim if upstream publishes a new envelope version.

## `baseline-v1.schema.json`

- **Owner:** `Koality-Assured/koality-config-drift-detector`
- **Draft:** JSON Schema Draft 2020-12

Versioned input baseline contract with required `baseline_version` (`"1"` or `"1.x.y"`), required `baseline_profile`, required top-level `severity_map` (all five drift types mapped to Envelope v0 severities), optional `report_added_controls`, RFC 6901 `rules` (`expected`, `minimum`, `maximum`, `enum`, optional per-rule `severity` / `severity_map`), and time-bounded `accept_list` entries. Authoring guide: [`../docs/BASELINE.md`](../docs/BASELINE.md).
