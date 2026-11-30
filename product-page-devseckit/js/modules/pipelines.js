// Module E — Security Pipelines: CI/CD run history and gate enforcement.
// Gate semantics mirror scripts/ci_gate.py (fails only when DEVSEC_CI_ENFORCE=1
// and a CRITICAL/HIGH-or-worse finding is present; warn-only otherwise).
import { el, card, cardHead, statTile, dataTable, statusBadge, fmtDate } from "../components/ui.js";
import * as demo from "../data/demo.js";
import { store } from "../state.js";
import { viewHeader, connectedEmptyState } from "./_shared.js";

export async function render(container, { navigate }) {
  if (store.isConnected()) return renderConnected(container, navigate);
  renderDemo(container, navigate);
}

function renderDemo(container, navigate) {
  const runs = demo.PIPELINE_RUNS;
  const passed = runs.filter((r) => r.status === "passed").length;
  const failed = runs.length - passed;
  const enforced = runs.filter((r) => r.gate_enforced).length;

  container.appendChild(viewHeader({
    title: "Security Pipelines",
    subtitle: "CI/CD run history and severity-gate outcomes per scripts/ci_gate.py.",
  }));

  container.appendChild(el("div", { class: "grid grid-stats section" }, [
    statTile({ label: "Total runs", value: runs.length, iconName: "pipeline" }),
    statTile({ label: "Passed", value: passed, accent: "low" }),
    statTile({ label: "Gate-blocked", value: failed, accent: "critical" }),
    statTile({ label: "Gate enforced", value: `${enforced}/${runs.length}`, iconName: "shield" }),
  ]));

  const rows = runs.map((r) => ({ ...r, repo: demo.REPOS.find((x) => x.id === r.repo_id) }));

  container.appendChild(dataTable({
    rows,
    pageSize: 12,
    searchKeys: ["id", "triggered_by"],
    onRowClick: (row) => navigate(`repositories/${row.repo_id}`),
    filters: [
      { key: "status", label: "Status", options: ["passed", "failed"].map((v) => ({ value: v, label: v })) },
      { key: "event_type", label: "Event", options: ["pr", "deploy", "runtime"].map((v) => ({ value: v, label: v })) },
    ],
    columns: [
      { key: "id", label: "Run", sortable: true, render: (r) => el("div", {}, [el("div", { class: "cell-title cell-mono" }, r.id), el("div", { class: "cell-sub" }, r.repo?.full_name)]) },
      { key: "event_type", label: "Event", sortable: true, render: (r) => el("span", { class: "badge outline" }, r.event_type) },
      { key: "status", label: "Gate result", sortable: true, render: (r) => statusBadge(r.status) },
      { key: "gate_enforced", label: "Enforcement", render: (r) => (r.gate_enforced ? "enforced" : "warn-only") },
      { key: "executed_plugins", label: "Plugins", render: (r) => r.executed_plugins.join(", ") || "—" },
      { key: "findings_introduced", label: "Findings", sortable: true },
      { key: "duration_seconds", label: "Duration", sortable: true, render: (r) => `${r.duration_seconds}s` },
      { key: "started_at", label: "Started", sortable: true, render: (r) => fmtDate(r.started_at) },
    ],
  }));
}

function renderConnected(container, navigate) {
  const response = store.get("lastScanResponse");
  container.appendChild(viewHeader({ title: "Security Pipelines", subtitle: "Gate evaluation for the most recent live scan." }));
  if (!response) return container.appendChild(connectedEmptyState(navigate));

  const risks = response.unified_risks || [];
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  risks.forEach((r) => { if (counts[r.severity] != null) counts[r.severity] += 1; });
  const breached = counts.CRITICAL > 0 || counts.HIGH > 0;

  container.appendChild(card([
    cardHead(`Run ${response.request_id}`, [statusBadge(breached ? "failed" : "passed", breached ? "gate breached" : "gate clear")]),
    el("div", { class: "card-body kv-list" }, [
      el("dt", {}, "Event type"), el("dd", {}, response.event_type),
      el("dt", {}, "Target"), el("dd", {}, response.target?.repo_url || "—"),
      el("dt", {}, "Plugins executed"), el("dd", {}, (response.executed_plugins || []).map((p) => p.plugin).join(", ") || "—"),
      el("dt", {}, "Critical / High"), el("dd", {}, `${counts.CRITICAL} / ${counts.HIGH}`),
      el("dt", {}, "Generated at"), el("dd", {}, fmtDate(response.generated_at)),
    ]),
  ]));
  container.appendChild(el("p", { class: "muted", style: "font-size:12px;margin-top:10px;" },
    "Gate logic mirrors scripts/ci_gate.py: breaches only when DEVSEC_CI_ENFORCE=1 and a CRITICAL/HIGH finding is present."));
}
