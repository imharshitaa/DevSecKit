// Module C — Findings Management: inventory, filters, search, detail view.
import { el, card, cardHead, dataTable, severityBadge, statusBadge, icon, fmtDate } from "../components/ui.js";
import * as demo from "../data/demo.js";
import { store } from "../state.js";
import { viewHeader, connectedEmptyState } from "./_shared.js";

export async function render(container, { id, query, navigate }) {
  if (store.isConnected()) return renderConnected(container, navigate);
  if (id) return renderDetail(container, id, navigate);
  renderList(container, navigate, query);
}

function renderList(container, navigate, query) {
  const repoFilter = query?.get("repo");
  const qFilter = query?.get("q") || "";
  const repo = repoFilter ? demo.REPOS.find((r) => r.id === repoFilter) : null;

  let rows = demo.FINDINGS.map((f) => ({ ...f, repo: demo.REPOS.find((r) => r.id === f.repo_id) }));
  if (repo) rows = rows.filter((f) => f.repo_id === repo.id);

  container.appendChild(viewHeader({
    title: "Findings",
    subtitle: repo ? `Vulnerability inventory for ${repo.full_name}.` : `${rows.length} findings across ${demo.REPOS.length} repositories.`,
    actions: repo ? [el("button", { class: "btn btn-sm", onClick: () => navigate("findings") }, "Clear repository filter")] : [],
  }));

  container.appendChild(dataTable({
    rows,
    pageSize: 12,
    initialSearch: qFilter,
    searchKeys: ["title", "file_path", "evidence", "rule_id", "cve_id"],
    onRowClick: (row) => navigate(`findings/${row.id}`),
    filters: [
      { key: "severity", label: "Severity", options: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((v) => ({ value: v, label: v })) },
      { key: "plugin_type", label: "Category", options: uniqueOptions(rows, "plugin_type") },
      { key: "status", label: "Status", options: ["open", "acknowledged", "resolved"].map((v) => ({ value: v, label: v })) },
    ],
    columns: [
      { key: "severity", label: "Severity", sortable: true, value: (r) => demo.SEVERITY_WEIGHT[r.severity] || 0, render: (r) => severityBadge(r.severity) },
      { key: "title", label: "Finding", sortable: true, render: (r) => el("div", {}, [el("div", { class: "cell-title" }, r.title), el("div", { class: "cell-sub" }, r.repo?.name)]) },
      { key: "plugin_type", label: "Category", sortable: true, render: (r) => el("span", { class: "badge outline" }, `${r.plugin_type} · ${r.tool}`) },
      { key: "file_path", label: "Location", render: (r) => el("span", { class: "cell-mono" }, r.line ? `${r.file_path}:${r.line}` : r.file_path) },
      { key: "status", label: "Status", sortable: true, render: (r) => statusBadge(r.status) },
      { key: "discovered_at", label: "Discovered", sortable: true, render: (r) => fmtDate(r.discovered_at) },
    ],
  }));
}

function uniqueOptions(rows, key) {
  return [...new Set(rows.map((r) => r[key]))].map((v) => ({ value: v, label: v }));
}

function renderDetail(container, id, navigate) {
  const finding = demo.FINDINGS.find((f) => f.id === id);
  if (!finding) {
    container.appendChild(el("div", { class: "card card-pad" }, "Finding not found in the demo dataset."));
    return;
  }
  const repo = demo.REPOS.find((r) => r.id === finding.repo_id);
  const relatedRisk = demo.RISKS.find((r) => r.correlated_findings.some((f) => f.id === finding.id));

  container.appendChild(el("a", { class: "back-link", onClick: () => navigate("findings") }, [icon("chevronLeft"), "All findings"]));
  container.appendChild(el("div", { class: "detail-head" }, [
    el("div", {}, [
      el("div", { class: "flex-gap", style: "margin-bottom:8px;" }, [severityBadge(finding.severity), statusBadge(finding.status)]),
      el("h1", { class: "view-title" }, finding.title),
      el("p", { class: "view-subtitle" }, `${finding.plugin_type} · ${finding.tool} · ${repo?.full_name || finding.repo_id}`),
    ]),
  ]));

  container.appendChild(el("div", { class: "grid grid-2 section" }, [
    card([
      cardHead("Evidence"),
      el("div", { class: "card-body" }, [
        el("dl", { class: "kv-list", style: "margin-bottom:12px;" }, [
          el("dt", {}, "Rule ID"), el("dd", { class: "cell-mono" }, finding.rule_id),
          el("dt", {}, "File"), el("dd", { class: "cell-mono" }, finding.line ? `${finding.file_path}:${finding.line}` : finding.file_path),
          el("dt", {}, "Confidence"), el("dd", {}, finding.confidence),
          el("dt", {}, "CVE"), el("dd", {}, finding.cve_id || "—"),
        ]),
        el("div", { class: "code-evidence" }, finding.evidence),
      ]),
    ]),
    card([
      cardHead("Remediation recommendation"),
      el("div", { class: "card-body" }, [
        el("p", {}, finding.remediation),
        relatedRisk ? el("button", { class: "btn btn-sm", onClick: () => navigate("remediation") }, "View remediation plan") : null,
      ]),
    ]),
  ]));

  if (relatedRisk) {
    container.appendChild(card([
      cardHead("Correlated risk", [severityBadge(relatedRisk.severity)]),
      el("div", { class: "card-body kv-list" }, [
        el("dt", {}, "Composite score"), el("dd", {}, String(relatedRisk.composite_score)),
        el("dt", {}, "Exploitability"), el("dd", {}, String(relatedRisk.exploitability_score)),
        el("dt", {}, "Exposure"), el("dd", {}, String(relatedRisk.exposure_score)),
        el("dt", {}, "Business impact"), el("dd", {}, String(relatedRisk.business_impact_score)),
        el("dt", {}, "Related findings"), el("dd", {}, `${relatedRisk.correlated_findings.length} finding(s) in this group`),
      ]),
    ]));
  }
}

function renderConnected(container, navigate) {
  const response = store.get("lastScanResponse");
  container.appendChild(viewHeader({ title: "Findings", subtitle: "Findings from the most recent live scan response." }));
  if (!response) return container.appendChild(connectedEmptyState(navigate));

  const rows = (response.unified_risks || []).flatMap((r) => r.correlated_findings || []);
  if (!rows.length) {
    container.appendChild(card([el("div", { class: "state-block card-pad" }, "The last scan returned no correlated findings.")]));
    return;
  }
  container.appendChild(dataTable({
    rows,
    pageSize: 12,
    searchKeys: ["plugin_type", "file_path", "tool"],
    columns: [
      { key: "plugin_type", label: "Category" },
      { key: "tool", label: "Tool" },
      { key: "file_path", label: "Location", render: (r) => el("span", { class: "cell-mono" }, r.line ? `${r.file_path}:${r.line}` : r.file_path) },
    ],
  }));
}
