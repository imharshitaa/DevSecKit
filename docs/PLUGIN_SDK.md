# Plugin SDK

DevSecKit plugins implement a common contract across 8 `plugin_type`s:
`sast`, `sca`, `secrets`, `iac`, `cspm`, `easm`, `dast`, `iast`.

## Contract

- Implement `SecurityPlugin` ([devsec_platform/plugins/base.py](../devsec_platform/plugins/base.py)):
  a `run(request: ScanRequest) -> list[Finding]` method.
  Register in [devsec_platform/plugins/registry.py](../devsec_platform/plugins/registry.py).
- Most built-in plugins shell out to a real tool via `scanners/<type>/*.sh`
  and parse its native JSON output with a dedicated function in
  [devsec_platform/parsers.py](../devsec_platform/parsers.py) — see
  `parse_trivy_report`, `parse_checkov_report`, etc. for the expected shape.
- Node examples: [examples/node-plugin/trivy-sca-plugin.js](../examples/node-plugin/trivy-sca-plugin.js),
  [examples/node-plugin/server.js](../examples/node-plugin/server.js) — a
  plugin doesn't have to be Python, only expose an equivalent HTTP/CLI
  contract.

## Schemas

- [sdk/schemas/scan-request.schema.json](../sdk/schemas/scan-request.schema.json)
- [sdk/schemas/finding.schema.json](../sdk/schemas/finding.schema.json)
- [sdk/schemas/unified-risk.schema.json](../sdk/schemas/unified-risk.schema.json)

These are **documentation-grade, not runtime-enforced**. Adding a JSON Schema
validator (e.g. `jsonschema`) would be the repo's first pip dependency, which
is a deliberate scope boundary — see [DEVELOPMENT.md](DEVELOPMENT.md). Keep
new fields additive and keep `additionalProperties: false` accurate by hand.

## Real vs stub status

Per [SECURITY_MODEL.md](SECURITY_MODEL.md): 7 of 8 plugin types run genuine
checks (SAST/SCA/secrets/IaC/DAST/IAST shell out to real tools; EASM runs
real passive stdlib checks against explicitly-authorized domains). `cspm`
remains an honest no-op stub — see [ROADMAP.md](ROADMAP.md).
