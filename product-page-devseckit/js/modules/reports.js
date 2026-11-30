// Module I — Reports & Audit: posture/vulnerability/audit reports with
// client-side CSV/JSON export (Blob + URL.createObjectURL, no server round-trip).
import { el, card, cardHead, tabs, dataTable, severityBadge, statusBadge, fmtDate, downloadBlob, toCSV, icon } from "../components/ui.js";
import * as demo from "../data/demo.js";
import { store } from "../state.js";
import { viewHeader, connectedEmptyState } from "./_shared.js";

const TABS = [
  { key: "posture", label: "Posture summary" },
  { key: "vulnerabilities", label: "Vulnerability summary" },
  { key: "audit", label: "Audit log" },
];

export async function render(container, { navigate }) {
  if (store.isConnected()) return renderConnected(container, navigate);
  renderDemo(container);
}

function renderDemo(container) {
  container.appendChild(viewHeader({ title: "Reports & Audit", subtitle: "Export-ready posture, vulnerability, and audit reports." }));

  let active = "posture";
  const tabHost = el("div", {});
  const bodyHost = el("div", { class: "section" });
  container.appendChild(tabHost);
  container.appendChild(bodyHost);

  function renderTab() {
    tabHost.innerHTML = "";
    tabHost.appendChild(tabs(TABS, active, (key) => { active = key; renderTab(); }));
    bodyHost.innerHTML = "";
    if (active === "posture") bodyHost.appendChild(postureReport());
    if (active === "vulnerabilities") bodyHost.appendChild(vulnerabilityReport());
    if (active === "audit") bodyHost.appendChild(auditReport());
  }
  renderTab();
}

function exportButtons(filename, rows, columns) {
  return el("div", { class: "flex-gap" }, [
    el("button", { class: "btn btn-sm", onClick: () => downloadBlob(`${filename}.csv`, toCSV(rows, columns.map((c) => ({ label: c.label, get: c.get }))), "text/csv") }, [icon("download"), "Export CSV"]),
    el("button", { class: "btn btn-sm", onClick: () => downloadBlob(`${filename}.json`, JSON.stringify(rows, null, 2), "application/json") }, [icon("download"), "Export JSON"]),
  ]);
}

function postureReport() {
  const stats = demo.overviewStats();
  const rows = demo.repoHealthRows();
  const columns = [
    { key: "name", label: "Repository", get: (r) => r.full_name },
    { key: "risk_level", label: "Risk level", get: (r) => r.risk_level },
    { key: "security_score", label: "Security score", get: (r) => r.security_score },
    { key: "open_findings", label: "Open findings", get: (r) => r.open_findings },
    { key: "last_scan", label: "Last scan", get: (r) => r.last_scan },
  ];
  return card([
    cardHead(`Posture summary — avg score ${stats.avgSecurityScore}/100`, [exportButtons("posture-summary", rows, columns)]),
    dataTable({
      rows,
      pageSize: 10,
      searchKeys: ["name", "full_name"],
      columns: [
        { key: "name", label: "Repository", sortable: true, render: (r) => r.full_name },
        { key: "risk_level", label: "Risk level", sortable: true, render: (r) => severityBadge(r.risk_level) },
        { key: "security_score", label: "Score", sortable: true, render: (r) => `${r.security_score}/100` },
        { key: "open_findings", label: "Open findings", sortable: true },
        { key: "last_scan", label: "Last scan", sortable: true, render: (r) => fmtDate(r.last_scan) },
      ],
    }),
  ]);
}

function vulnerabilityReport() {
  const rows = demo.FINDINGS.map((f) => ({ ...f, repo: demo.REPOS.find((r) => r.id === f.repo_id)?.full_name }));
  const columns = [
    { key: "id", label: "ID", get: (r) => r.id },
    { key: "repo", label: "Repository", get: (r) => r.repo },
    { key: "severity", label: "Severity", get: (r) => r.severity },
    { key: "title", label: "Title", get: (r) => r.title },
    { key: "plugin_type", label: "Category", get: (r) => r.plugin_type },
    { key: "status", label: "Status", get: (r) => r.status },
    { key: "discovered_at", label: "Discovered", get: (r) => r.discovered_at },
  ];
  return card([
    cardHead(`Vulnerability summary — ${rows.length} findings`, [exportButtons("vulnerability-summary", rows, columns)]),
    dataTable({
      rows,
      pageSize: 12,
      searchKeys: ["title", "repo", "plugin_type"],
      filters: [{ key: "severity", label: "Severity", options: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((v) => ({ value: v, label: v })) }],
      columns: [
        { key: "severity", label: "Severity", sortable: true, render: (r) => severityBadge(r.severity) },
        { key: "title", label: "Title", sortable: true },
        { key: "repo", label: "Repository", sortable: true },
        { key: "plugin_type", label: "Category", sortable: true },
        { key: "status", label: "Status", sortable: true, render: (r) => statusBadge(r.status) },
        { key: "discovered_at", label: "Discovered", sortable: true, render: (r) => fmtDate(r.discovered_at) },
      ],
    }),
  ]);
}

function auditReport() {
  const rows = [...demo.AUDIT_LOG].sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
  const columns = [
    { key: "timestamp", label: "Timestamp", get: (r) => r.timestamp },
    { key: "actor", label: "Actor", get: (r) => r.actor },
    { key: "action", label: "Action", get: (r) => r.action },
    { key: "resource", label: "Resource", get: (r) => r.resource },
    { key: "status", label: "Status", get: (r) => r.status },
    { key: "message", label: "Message", get: (r) => r.message },
  ];
  return card([
    cardHead(`Audit log — ${rows.length} events`, [exportButtons("audit-log", rows, columns)]),
    dataTable({
      rows,
      pageSize: 12,
      searchKeys: ["actor", "action", "resource", "message"],
      columns: [
        { key: "timestamp", label: "Time", sortable: true, render: (r) => fmtDate(r.timestamp) },
        { key: "actor", label: "Actor", sortable: true, render: (r) => el("span", { class: "cell-mono" }, r.actor) },
        { key: "action", label: "Action", sortable: true },
        { key: "resource", label: "Resource", render: (r) => el("span", { class: "cell-mono" }, r.resource) },
        { key: "status", label: "Status", sortable: true, render: (r) => statusBadge(r.status) },
        { key: "message", label: "Message" },
      ],
    }),
  ]);
}

function renderConnected(container, navigate) {
  const response = store.get("lastScanResponse");
  container.appendChild(viewHeader({ title: "Reports & Audit", subtitle: "Export the most recent live scan response." }));
  if (!response) return container.appendChild(connectedEmptyState(navigate));

  const risks = response.unified_risks || [];
  const columns = [
    { key: "risk_id", label: "Risk ID", get: (r) => r.risk_id },
    { key: "severity", label: "Severity", get: (r) => r.severity },
    { key: "title", label: "Title", get: (r) => r.title },
    { key: "composite_score", label: "Composite score", get: (r) => r.composite_score },
  ];
  container.appendChild(card([
    cardHead(`Live scan ${response.request_id}`, [exportButtons("scan-response", risks, columns), el("button", { class: "btn btn-sm", onClick: () => downloadBlob("scan-response-full.json", JSON.stringify(response, null, 2), "application/json") }, [icon("download"), "Export full response JSON"])]),
    el("div", { class: "card-body" }, risks.length
      ? risks.map((r) => el("div", { style: "padding:8px 0;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;" }, [el("span", {}, r.title), severityBadge(r.severity)]))
      : [el("div", { class: "muted" }, "No unified risks in this scan response.")]),
  ]));
}
