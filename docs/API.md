# DevSecKit Platform REST API

API server file: [devsec_platform/api.py](../devsec_platform/api.py)

Start API:

```bash
export DEVSEC_API_TOKEN='change-me'
python3 -m devsec_platform.api
```

Default URL: `http://127.0.0.1:8787`

## Endpoints

### `GET /health`

Returns health status.

### `GET /api/v1/plugins`

Lists registered plugins.
Requires auth header:

```bash
curl -sS http://127.0.0.1:8787/api/v1/plugins \
  -H "Authorization: Bearer $DEVSEC_API_TOKEN"
```

### `POST /api/v1/scans`

Runs orchestrated scan flow and returns:

- plugin executions
- unified risks
- ai insights
- remediation plans

Required request fields:

- `actor` (non-empty string)
- `roles` (non-empty list; must include a role granted `scan:run`)
- `target.repo_url`

By default the API only accepts `http://`/`https://` repository URLs — local
filesystem paths are rejected to prevent a remote caller from pointing a scan
at the server's own filesystem. Set `DEVSEC_API_ALLOW_LOCAL_PATHS=1` to lift
this restriction for local testing only.

Example request:

```bash
curl -sS -X POST http://127.0.0.1:8787/api/v1/scans \
  -H "Authorization: Bearer $DEVSEC_API_TOKEN" \
  -H 'content-type: application/json' \
  -d '{
    "event_type":"deploy",
    "target":{
      "repo_url":"https://github.com/OWASP/NodeGoat",
      "branch":"main",
      "environment":"prod",
      "runtime_url":"http://localhost:3000"
    },
    "context":{
      "business_service":"payments",
      "internet_exposed":true,
      "data_classification":"confidential",
      "known_exploits":true,
      "changed_files":["infra/main.tf","package-lock.json"]
    },
    "roles":["security_engineer"],
    "actor":"demo-user"
  }'
```

### `POST /api/v1/remediations/preview`

Returns GitHub PR preview data for a remediation plan. Does not create anything.

Required request fields:

- `roles` (non-empty list; must include a role granted `remediate:propose`, e.g. `security_engineer` or `appsec_lead`)
- `repo`
- `plan`

### `POST /api/v1/remediations/apply-and-verify`

Generates a real patch (SCA dependency bump / IaC boolean flip / secrets env
substitution only — `auto_patch_type` must be set on the plan) and genuinely
re-runs the matching plugin against the patched copy to verify the finding is
resolved. Defaults to patching a temporary copy of the repo, never the
caller's real working tree, unless `"apply_in_place": true` is passed.

Required request fields:

- `roles` (must include a role granted `remediate:apply`)
- `repo_root` (local path to the repo to patch)
- `plan` (must include `auto_patch_type`)
- `risk`

Returns `{risk_id, auto_patch_type, patch_applied, file_diffs, reason, verification}`
where `verification` has `{before_count, after_count, resolved_rule_ids,
still_present_rule_ids, new_findings_introduced}`. 403 if the actor lacks
`remediate:apply`; 400 for plan-only/unsupported `auto_patch_type` or invalid
paths.

## OpenAPI-style schema references

- [scan-request.schema.json](../sdk/schemas/scan-request.schema.json)
- [finding.schema.json](../sdk/schemas/finding.schema.json)
- [unified-risk.schema.json](../sdk/schemas/unified-risk.schema.json)
