// Module A — Security Command Center overview dashboard.
import { el, card, cardHead, statTile, dataTable, severityBadge, fmtDate, relativeTime } from "../components/ui.js";
import { donutChart, hbarList, trendChart } from "../components/charts.js";
import * as demo from "../data/demo.js";
import { store } from "../state.js";
import { viewHeader, liveScanForm } from "./_shared.js";

export async function render(container, { navigate }) {
  if (store.isConnected()) return renderConnected(container, navigate);
  renderDemo(container, navigate);
}

function renderDemo(container, navigate) {
  const stats = demo.overviewStats();
  container.appendChild(viewHeader({
    title: "Security Command Center",
    subtitle: "Unified posture across every scanned repository.",
  }));

  container.appendChild(el("div", { class: "grid grid-stats section" }, [
    statTile({ label: "Total findings", value: stats.totalFindings, iconName: "findings" }),
    statTile({ label: "Critical", value: stats.bySeverity.CRITICAL, accent: "critical" }),
    statTile({ label: "High", value: stats.bySeverity.HIGH, accent: "high" }),
    statTile({ label: "Medium", value: stats.bySeverity.MEDIUM, accent: "medium" }),
    statTile({ label: "Low", value: stats.bySeverity.LOW, accent: "low" }),
    statTile({ label: "Repositories scanned", value: stats.reposScanned, iconName: "repo", accent: "cyan" }),
    statTile({ label: "Scanner coverage", value: `${stats.coveragePct}%`, iconName: "shield", accent: "teal" }),
    statTile({ label: "Open remediations", value: stats.openRemediations, iconName: "wrench" }),
  ]));

  const trend = demo.vulnerabilityTrend();
  container.appendChild(el("div", { class: "grid grid-charts section" }, [
    card([
      cardHead("Vulnerability trend (8 weeks)", [el("span", { class: "hint" }, "by severity")]),
      el("div", { class: "card-body" }, [trendChart(trend, demo.TREND_WEEKS)]),
    ]),
    card([
      cardHead("Severity distribution"),
      el("div", { class: "card-body", style: "display:flex;justify-content:center;" }, [
        donutChart(demo.severityDistribution(), { centerLabel: String(stats.totalFindings), centerSub: "findings" }),
      ]),
    ]),
  ]));

  container.appendChild(el("div", { class: "grid grid-charts section" }, [
    card([
      cardHead("Scanner distribution", [el("span", { class: "hint" }, "findings by tool")]),
      el("div", { class: "card-body" }, [hbarList(demo.scannerDistribution())]),
    ]),
    card([
      cardHead("Recent scan activity"),
      el("div", { class: "card-body" }, demo.recentScanActivity().map((a) =>
        el("div", { class: "flex-between", style: "padding:7px 0;border-bottom:1px solid var(--border);font-size:12.6px;" }, [
          el("div", {}, [
            el("div", { class: "cell-title" }, a.repo.name),
            el("div", { class: "cell-sub" }, relativeTime(a.repo.last_scan)),
          ]),
          el("span", { class: "badge outline" }, `${a.findingsCount} findings`),
        ])
      )),
    ]),
  ]));

  container.appendChild(card([
    cardHead("Repository security health", [
      el("button", { class: "btn btn-sm", onClick: () => navigate("repositories") }, "View all repositories"),
    ]),
    repoHealthTable(navigate),
  ]));
}

function repoHealthTable(navigate) {
  const rows = demo.repoHealthRows();
  return dataTable({
    rows,
    pageSize: 8,
    searchKeys: ["name", "full_name", "team"],
    onRowClick: (row) => navigate(`repositories/${row.id}`),
    columns: [
      { key: "name", label: "Repository", sortable: true, render: (r) => el("div", {}, [el("div", { class: "cell-title" }, r.name), el("div", { class: "cell-sub" }, r.full_name)]) },
      { key: "risk_level", label: "Risk", sortable: true, render: (r) => severityBadge(r.risk_level) },
      { key: "security_score", label: "Score", sortable: true, render: (r) => `${r.security_score}/100` },
      { key: "open_findings", label: "Open findings", sortable: true },
      { key: "scanners_coverage", label: "Coverage", render: (r) => r.scanners_coverage.join(", ") || "—" },
      { key: "last_scan", label: "Last scan", sortable: true, render: (r) => fmtDate(r.last_scan) },
    ],
  });
}

async function renderConnected(container, navigate) {
  container.appendChild(viewHeader({ title: "Security Command Center", subtitle: "Live results from the connected DevSecKit API." }));
  const response = store.get("lastScanResponse");

  if (!response) {
    container.appendChild(el("div", { class: "section" }, [
      el("p", { class: "muted", style: "margin-bottom:12px;" }, "No live scan has been run yet in this session. Trigger one below — devsec_platform's API is scan-triggered, not a persistent datastore, so this view reflects the most recent real response only."),
      liveScanForm({ onResult: () => render(container, { navigate }) }),
    ]));
    return;
  }

  const risks = response.unified_risks || [];
  const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  risks.forEach((r) => { if (bySeverity[r.severity] != null) bySeverity[r.severity] += 1; });

  container.appendChild(el("div", { class: "grid grid-stats section" }, [
    statTile({ label: "Total findings", value: response.unified_risks?.reduce((s, r) => s + (r.correlated_findings?.length || 0), 0) ?? 0 }),
    statTile({ label: "Unified risks", value: risks.length, iconName: "risk" }),
    statTile({ label: "Critical", value: bySeverity.CRITICAL, accent: "critical" }),
    statTile({ label: "High", value: bySeverity.HIGH, accent: "high" }),
    statTile({ label: "Remediation plans", value: response.remediation_plans?.length ?? 0, iconName: "wrench" }),
    statTile({ label: "Plugins executed", value: response.executed_plugins?.length ?? 0, iconName: "plug" }),
  ]));

  container.appendChild(card([
    cardHead("Last scan", [el("span", { class: "hint" }, response.request_id)]),
    el("div", { class: "card-body kv-list" }, [
      el("dt", {}, "Event type"), el("dd", {}, response.event_type),
      el("dt", {}, "Target"), el("dd", {}, JSON.stringify(response.target)),
      el("dt", {}, "Generated at"), el("dd", {}, fmtDate(response.generated_at)),
    ]),
  ]));

  container.appendChild(el("div", { class: "section", style: "margin-top:16px;" }, [
    liveScanForm({ onResult: () => render(container, { navigate }) }),
  ]));
}
