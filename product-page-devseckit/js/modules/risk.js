// Module D — Risk Intelligence: correlated risk, composite scoring, priority.
import { el, card, cardHead, severityBadge, dataTable, icon } from "../components/ui.js";
import { hbarList } from "../components/charts.js";
import * as demo from "../data/demo.js";
import { store } from "../state.js";
import { viewHeader, connectedEmptyState } from "./_shared.js";

export async function render(container, { navigate }) {
  if (store.isConnected()) return renderConnected(container, navigate);
  renderDemo(container, navigate);
}

function renderDemo(container, navigate) {
  container.appendChild(viewHeader({
    title: "Risk Intelligence",
    subtitle: "Correlated findings prioritized by exploitability, exposure, and business impact.",
  }));

  container.appendChild(card([
    cardHead("Composite risk formula", [el("span", { class: "hint" }, "devsec_platform/risk_engine.py")]),
    el("div", { class: "card-body" }, [
      el("pre", { class: "code-evidence", style: "color:var(--text-secondary);" },
`exploitability  = min(10, max_severity_weight × 0.9 + exploit_boost + epss_max_score × 1.5)
exposure        = min(10, 4.0 + distinct_plugin_types × 2.0 + 1.2 if internet_exposed)
business_impact = min(10, max_severity_weight × 0.7 + 1.2 × finding_count + 1.0 if sensitive_data)

composite = exploitability × 0.4 + exposure × 0.25 + business_impact × 0.35
severity:  composite ≥ 8.5 → CRITICAL · ≥ 7.0 → HIGH · ≥ 4.5 → MEDIUM · else LOW`),
    ]),
  ]));

  container.appendChild(el("div", { class: "section", style: "margin-top:16px;" }, [
    el("h2", { class: "section-title" }, "Prioritized risks"),
    el("div", {}, demo.RISKS.map((r) => riskCard(r, navigate))),
  ]));
}

function riskCard(risk, navigate) {
  const repo = demo.REPOS.find((r) => r.id === risk.repo_id);
  return card([
    el("div", { class: "card-pad" }, [
      el("div", { class: "flex-between", style: "flex-wrap:wrap;gap:10px;margin-bottom:10px;" }, [
        el("div", {}, [
          el("div", { class: "flex-gap", style: "margin-bottom:6px;" }, [severityBadge(risk.severity), el("span", { class: "cell-mono", style: "color:var(--text-dim);" }, risk.risk_id)]),
          el("div", { class: "cell-title", style: "font-size:14px;" }, risk.title),
          el("div", { class: "cell-sub" }, `${repo?.full_name || risk.repo_id} · ${risk.business_service}${risk.internet_exposed ? " · internet-exposed" : ""}`),
        ]),
        el("div", { style: "text-align:right;" }, [
          el("div", { style: "font-size:22px;font-weight:800;" }, String(risk.composite_score)),
          el("div", { class: "cell-sub" }, "composite score"),
        ]),
      ]),
      hbarList([
        { label: "Exploitability", value: risk.exploitability_score, color: "var(--accent-cyan)" },
        { label: "Exposure", value: risk.exposure_score, color: "var(--accent-blue)" },
        { label: "Business impact", value: risk.business_impact_score, color: "var(--accent-teal)" },
      ], { max: 10 }),
      el("p", { style: "font-size:12.6px;color:var(--text-secondary);margin:10px 0;" }, risk.recommendation),
      el("div", { class: "flex-gap", style: "flex-wrap:wrap;" }, [
        risk.kev_listed ? el("span", { class: "badge status-danger" }, "CISA KEV listed") : null,
        risk.epss_max_score ? el("span", { class: "badge outline" }, `EPSS ${risk.epss_max_score}`) : null,
        ...risk.cve_ids.map((c) => el("span", { class: "badge outline cell-mono" }, c)),
        el("span", { class: "badge outline" }, `${risk.correlated_findings.length} correlated finding(s)`),
      ]),
      el("div", { class: "flex-gap", style: "margin-top:12px;" }, [
        el("button", { class: "btn btn-sm", onClick: () => navigate(`findings/${risk.correlated_findings[0].id}`) }, "View findings"),
        el("button", { class: "btn btn-sm", onClick: () => navigate(`repositories/${risk.repo_id}`) }, "View repository"),
        el("button", { class: "btn btn-sm btn-primary", onClick: () => navigate("remediation") }, [icon("wrench"), "Remediate"]),
      ]),
    ]),
  ]);
}

function renderConnected(container, navigate) {
  const response = store.get("lastScanResponse");
  container.appendChild(viewHeader({ title: "Risk Intelligence", subtitle: "Unified risks from the most recent live scan." }));
  if (!response) return container.appendChild(connectedEmptyState(navigate));
  const risks = response.unified_risks || [];
  if (!risks.length) return container.appendChild(card([el("div", { class: "state-block card-pad" }, "The last scan produced no correlated risks.")]));

  container.appendChild(dataTable({
    rows: risks,
    pageSize: 10,
    searchKeys: ["title", "business_service"],
    columns: [
      { key: "severity", label: "Severity", sortable: true, render: (r) => severityBadge(r.severity) },
      { key: "title", label: "Risk", sortable: true },
      { key: "composite_score", label: "Composite", sortable: true },
      { key: "exploitability_score", label: "Exploitability", sortable: true },
      { key: "exposure_score", label: "Exposure", sortable: true },
      { key: "business_impact_score", label: "Business impact", sortable: true },
    ],
  }));
}
