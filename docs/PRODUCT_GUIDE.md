# Product Page Guide

Static demo site: `product-page-devseckit/` (plain HTML/CSS/ES5 JS, no build
step, no framework). Live at
`https://imharshitaa.github.io/DevSecKit/product-page-devseckit/`, deployed by
[.github/workflows/pages-deploy.yml](../.github/workflows/pages-deploy.yml).

**Everything on the page is fixture data from `fixtures.js`.** No network
calls are ever made; a persistent notice marks every output as simulated.

## Sections (in page order)

1. **Hero** (`#top`) — product framing + CTA links.
2. **Terminal** (`#terminal`) — an interactive simulation of `devseckit`
   commands (`help`, `scan`, `platform --event pr`, `plugins list`, `risk
   summary`, `report show`) against fixed sample output.
3. **Findings** (`#findings`) — filterable sample findings explorer.
4. **Architecture** (`#architecture`) — pipeline diagram mirroring
   [ARCHITECTURE.md](ARCHITECTURE.md).
5. **Plugins** (`#plugins`) — the 8-plugin ecosystem grid. Status badges are
   honest: 7 marked implemented (EASM labeled "implemented (scope-limited)"
   since it's real but domain-capped and passive-only), CSPM marked as a
   stub.
6. **Risk engine** (`#risk-engine`) — the real composite-score formula with a
   worked example, including the EPSS/KEV boost terms.
7. **Remediation** (`#remediation`) — the 7-stage workflow, including the new
   auto-patch + before/after verification stage, each stage tagged with its
   real implementation status (not every stage auto-applies).
8. **CI/CD gate** (`#cicd`) — a static mock of the PR severity-gate
   comment/deploy-gate flow added in Phase 5, with the warn-only-default and
   fork-PR caveats called out explicitly.
9. **Quickstart** (`#quickstart`) — copyable install/run commands.
10. **API playground** (`#api-playground`) — static request/response
    examples, not a live call.
11. **Docs** (`#docs`) — links back into `docs/`.

## Mobile nav

`style.css`/`app.js` add a hamburger `.nav-toggle` button at ≤860px that
toggles `.main-nav.is-open` — previously the nav was simply hidden with no
way to reach it on small screens; this is a genuine accessibility fix, not a
cosmetic addition.
