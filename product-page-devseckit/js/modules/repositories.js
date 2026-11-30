// Module B — Projects & Repositories inventory + detail view.
import { el, card, cardHead, dataTable, severityBadge, statusBadge, fmtDate, relativeTime, icon } from "../components/ui.js";
import { hbarList } from "../components/charts.js";
import * as demo from "../data/demo.js";
import { store } from "../state.js";
import { viewHeader, connectedEmptyState } from "./_shared.js";

export async function render(container, { id, navigate }) {
  if (store.isConnected()) return renderConnected(container, navigate);
  if (id) return renderDetail(container, id, navigate);
  renderList(container, navigate);
}

function renderList(container, navigate) {
  container.appendChild(viewHeader({ title: "Repositories", subtitle: `${demo.REPOS.length} repositories across ${new Set(demo.REPOS.map((r) => r.team)).size} teams.` }));
  const rows = demo.repoHealthRows();
  container.appendChild(dataTable({
    rows,
    pageSize: 10,
    searchKeys: ["name", "full_name", "team", "provider"],
    onRowClick: (row) => navigate(`repositories/${row.id}`),
    filters: [
      { key: "provider", label: "Provider", options: uniqueOptions(rows, "provider") },
      { key: "risk_level", label: "Risk", options: uniqueOptions(rows, "risk_level") },
    ],
    columns: [
      { key: "name", label: "Repository", sortable: true, render: (r) => el("div", {}, [el("div", { class: "cell-title" }, r.name), el("div", { class: "cell-sub" }, r.full_name)]) },
      { key: "provider", label: "Provider", sortable: true, render: (r) => el("span", { class: "badge outline" }, `${r.provider} · ${r.branch}`) },
      { key: "risk_level", label: "Risk level", sortable: true, render: (r) => severityBadge(r.risk_level) },
      { key: "security_score", label: "Score", sortable: true, value: (r) => r.security_score, render: scoreCell },
      { key: "open_findings", label: "Open findings", sortable: true },
      { key: "scanners_coverage", label: "Scanner coverage", render: (r) => r.scanners_coverage.length ? r.scanners_coverage.join(", ") : "—" },
      { key: "last_scan", label: "Last scan", sortable: true, render: (r) => el("span", { title: fmtDate(r.last_scan) }, relativeTime(r.last_scan)) },
    ],
  }));
}

function scoreCell(r) {
  const pct = r.security_score;
  return el("div", {}, [
    el("span", { class: "score-bar-track" }, [el("span", { class: "score-bar-fill", style: `width:${pct}%` })]),
    `${pct}/100`,
  ]);
}

function uniqueOptions(rows, key) {
  return [...new Set(rows.map((r) => r[key]))].map((v) => ({ value: v, label: v }));
}

function renderDetail(container, id, navigate) {
  const repo = demo.REPOS.find((r) => r.id === id);
  if (!repo) {
    container.appendChild(el("div", { class: "card card-pad" }, "Repository not found in the demo dataset."));
    return;
  }
  const score = demo.repoSecurityScore(repo.id);
  const findings = demo.findingsForRepo(repo.id);
  const risks = demo.risksForRepo(repo.id);
  const pipelines = demo.pipelinesForRepo(repo.id);

  container.appendChild(el("a", { class: "back-link", onClick: () => navigate("repositories") }, [icon("chevronLeft"), "All repositories"]));
  container.appendChild(el("div", { class: "detail-head" }, [
    el("div", {}, [
      el("h1", { class: "view-title" }, repo.full_name),
      el("p", { class: "view-subtitle" }, `${repo.provider} · ${repo.branch} · ${repo.team}`),
      el("div", { class: "detail-meta" }, [
        metaItem("Security score", `${score}/100`),
        metaItem("Risk level", demo.riskLevelForScore(score)),
        metaItem("Business service", repo.business_service),
        metaItem("Internet-exposed", repo.internet_exposed ? "Yes" : "No"),
        metaItem("Data classification", repo.data_classification),
        metaItem("Last scan", fmtDate(repo.last_scan)),
      ]),
    ]),
    el("a", { class: "btn btn-sm", href: repo.url, target: "_blank", rel: "noopener" }, [icon("external"), "Open on " + repo.provider]),
  ]));

  container.appendChild(el("div", { class: "grid grid-2 section" }, [
    card([cardHead("Open findings", [el("button", { class: "btn btn-sm", onClick: () => navigate(`findings?repo=${repo.id}`) }, "View all")]), el("div", { class: "card-body" }, findingsSummary(findings))]),
    card([cardHead("Unified risks"), el("div", { class: "card-body" }, risks.length ? risks.slice(0, 5).map((r) => riskRow(r, navigate)) : [el("div", { class: "muted" }, "No correlated risks.")])]),
  ]));

  container.appendChild(card([
    cardHead("Scan history"),
    el("div", { class: "card-body" }, [
      el("table", { class: "data-table" }, [
        el("thead", {}, el("tr", {}, ["Event", "Status", "Gate", "Plugins", "Findings", "Started"].map((h) => el("th", {}, h)))),
        el("tbody", {}, pipelines.map((p) => el("tr", {}, [
          el("td", {}, p.event_type),
          el("td", {}, statusBadge(p.status)),
          el("td", {}, p.gate_enforced ? "enforced" : "warn-only"),
          el("td", {}, p.executed_plugins.join(", ") || "—"),
          el("td", {}, String(p.findings_introduced)),
          el("td", {}, fmtDate(p.started_at)),
        ]))),
      ]),
    ]),
  ]));
}

function metaItem(label, value) {
  return el("div", { class: "meta-item" }, [label, el("strong", {}, String(value))]);
}

function findingsSummary(findings) {
  if (!findings.length) return [el("div", { class: "muted" }, "No findings for this repository.")];
  return hbarList(
    ["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((sev) => ({
      label: sev,
      value: findings.filter((f) => f.severity === sev).length,
      color: `var(--sev-${sev.toLowerCase()})`,
    })),
    { max: findings.length }
  );
}

function riskRow(r, navigate) {
  return el("div", {
    class: "flex-between",
    style: "padding:8px 0;border-bottom:1px solid var(--border);cursor:pointer;",
    onClick: () => navigate("risk"),
  }, [
    el("div", {}, [el("div", { class: "cell-title" }, r.title), el("div", { class: "cell-sub" }, `composite ${r.composite_score}`)]),
    severityBadge(r.severity),
  ]);
}

function renderConnected(container, navigate) {
  const response = store.get("lastScanResponse");
  container.appendChild(viewHeader({ title: "Repositories", subtitle: "Connected Mode shows the target of the most recent live scan only." }));
  if (!response) {
    container.appendChild(connectedEmptyState(navigate));
    return;
  }
  const target = response.target || {};
  container.appendChild(card([
    cardHead(target.repo_url || "Scanned target"),
    el("div", { class: "card-body kv-list" }, [
      el("dt", {}, "Branch"), el("dd", {}, target.branch || "—"),
      el("dt", {}, "Environment"), el("dd", {}, target.environment || "—"),
      el("dt", {}, "Event type"), el("dd", {}, response.event_type),
      el("dt", {}, "Plugins executed"), el("dd", {}, (response.executed_plugins || []).map((p) => p.plugin).join(", ") || "—"),
      el("dt", {}, "Unified risks"), el("dd", {}, String((response.unified_risks || []).length)),
    ]),
  ]));
}
