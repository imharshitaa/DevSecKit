# Testing

## Run the suite

```bash
python3 -m unittest discover -s tests -p "test_*.py"
```

112 tests, 1 skipped by default (see below). No external services or
binaries are required for the default run — subprocess and network
boundaries are mocked (`unittest.mock`), matching the pattern already used in
`tests/test_api_auth.py`.

## Live-network opt-in test

One test hits real external services on purpose:
`tests/test_threat_intel.py` has a case gated by
`DEVSEC_RUN_LIVE_NETWORK_TESTS=1` that queries the real EPSS API
(`api.first.org`) and the real CISA KEV feed for `CVE-2021-44228`
(Log4Shell — guaranteed present in both, so the assertion is stable). Skipped
by default; run explicitly with:

```bash
DEVSEC_RUN_LIVE_NETWORK_TESTS=1 python3 -m unittest tests.test_threat_intel
```

No other test makes a real network call or invokes a real scanner binary —
EASM, SBOM, autopatch, and verification tests all mock `socket`/`ssl`/
`subprocess` at the boundary, per [SECURITY_MODEL.md](SECURITY_MODEL.md)'s
no-fabrication rule applied to test fidelity: mocks simulate realistic tool
output shapes, they don't assert fabricated success paths.

## What each new test file covers

- `test_autopatch.py` — SCA bump, IaC boolean flip, secrets substitution,
  path-escape rejection, plan-only fallback.
- `test_verification.py` — before/after re-scan diffing.
- `test_orchestrator.py::ApplyAndVerifyRemediationTests` — end-to-end:
  RBAC denial, plan-only refusal, and the critical safety assertion that a
  default (`apply_in_place=False`) call leaves the original repo untouched.
- `test_ci_gate.py` — severity counting and threshold breach logic.
- `test_owasp_tagging.py` — keyword-based OWASP Top10:2025 tagging.
