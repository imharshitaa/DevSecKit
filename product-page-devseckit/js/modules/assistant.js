// Module G — AI Security Assistant. This is a deterministic keyword-heuristic
// matcher over the demo dataset, mirroring the real devsec_platform/ai_module.py
// (which is itself a coarse keyword/rule engine, not an LLM). Labeled honestly
// in the UI — no external model call happens in either mode.
import { el, card, cardHead, severityBadge, icon } from "../components/ui.js";
import * as demo from "../data/demo.js";
import { store } from "../state.js";
import { viewHeader, connectedEmptyState } from "./_shared.js";

export async function render(container, { navigate }) {
  container.appendChild(viewHeader({
    title: "AI Security Assistant",
    subtitle: "Rule-based assistant over scan data — deterministic keyword heuristics, no external LLM call.",
  }));

  container.appendChild(card([
    el("div", { class: "card-pad", style: "display:flex;gap:8px;align-items:flex-start;" }, [
      icon("alertCircle"),
      el("p", { style: "font-size:12.6px;color:var(--text-secondary);margin:0;" },
        "Matches devsec_platform/ai_module.py's real behavior: keyword/heuristic analysis over findings and unified risks, not a generative model. Answers are generated from the data currently loaded in this mode."),
    ]),
  ]));

  const log = el("div", { class: "chat-log" }, [assistantMessage(
    "Ask me about open risks, a repository, a severity level, or a CVE — for example \"top risks\", \"payments-api\", \"critical\", or \"CVE-2021-23337\"."
  )]);

  const input = el("input", { type: "text", placeholder: "Ask the assistant…" });
  const send = el("button", { class: "btn btn-primary", type: "submit" }, [icon("send"), "Send"]);
  const ask = (text) => {
    log.appendChild(userMessage(text));
    log.appendChild(assistantMessage(answerFor(text)));
    log.scrollTop = log.scrollHeight;
  };
  const form = el("form", {
    class: "chat-input-row",
    onsubmit: (e) => {
      e.preventDefault();
      const text = input.value.trim();
      if (!text) return;
      ask(text);
      input.value = "";
    },
  }, [input, send]);

  const suggestions = el("div", { class: "chat-suggestions" }, ["top risks", "payments-api", "critical", "secrets", "remediation status"].map((s) =>
    el("button", { type: "button", class: "btn btn-sm", onClick: () => ask(s) }, s)));

  container.appendChild(card([
    cardHead("Assistant", [store.isConnected() ? el("span", { class: "connected-badge" }, "Connected mode") : el("span", { class: "sample-badge" }, "Sample data")]),
    el("div", { class: "chat-window" }, [log, suggestions, form]),
  ]));

  if (store.isConnected()) {
    const response = store.get("lastScanResponse");
    if (!response) {
      container.appendChild(connectedEmptyState(navigate));
    } else {
      container.appendChild(card([
        cardHead("Live insights from the last scan", [el("span", { class: "hint" }, response.request_id)]),
        el("div", { class: "card-body" }, (response.ai_insights || []).length
          ? response.ai_insights.map(insightRow)
          : [el("div", { class: "muted" }, "The last scan produced no AI insights.")]),
      ]));
    }
  }
}

function insightRow(insight) {
  return el("div", { style: "padding:10px 0;border-bottom:1px solid var(--border);" }, [
    el("div", { class: "cell-title" }, insight.summary),
    el("div", { class: "cell-sub" }, `Probable root cause: ${insight.probable_root_cause}`),
    el("ul", { style: "margin:6px 0 0 18px;font-size:12.4px;color:var(--text-secondary);" }, (insight.fix_suggestions || []).map((f) => el("li", {}, f))),
    el("div", { class: "cell-sub", style: "margin-top:4px;" }, `confidence ${insight.confidence}`),
  ]);
}

function userMessage(text) {
  return el("div", { class: "chat-msg user" }, text);
}

function assistantMessage(text) {
  return el("div", { class: "chat-msg bot" }, [el("div", { class: "bot-label" }, "Assistant"), el("div", {}, text)]);
}

function answerFor(text) {
  const q = text.toLowerCase();

  if (q.includes("top risk") || q.includes("priorit")) {
    const top = demo.RISKS.slice(0, 3);
    return `Top ${top.length} risks by composite score: ` + top.map((r) => `${r.risk_id} "${r.title}" (${r.severity}, ${r.composite_score})`).join("; ") + ".";
  }

  const cveMatch = demo.RISKS.find((r) => r.cve_ids.some((c) => q.includes(c.toLowerCase())));
  if (cveMatch) {
    return `${cveMatch.cve_ids.join(", ")} correlates to risk ${cveMatch.risk_id} ("${cveMatch.title}") at severity ${cveMatch.severity}` +
      (cveMatch.kev_listed ? ", and is listed in CISA KEV — prioritize immediately." : ".");
  }

  const repoMatch = demo.REPOS.find((r) => q.includes(r.name.toLowerCase()) || q.includes(r.full_name.toLowerCase()));
  if (repoMatch) {
    const risks = demo.risksForRepo(repoMatch.id);
    const findings = demo.findingsForRepo(repoMatch.id).filter((f) => f.status !== "resolved");
    if (!risks.length) return `${repoMatch.full_name} has no correlated risks in the current dataset. ${findings.length} open finding(s).`;
    const worst = risks[0];
    return `${repoMatch.full_name}: ${findings.length} open finding(s), ${risks.length} correlated risk(s). Highest priority is ${worst.risk_id} ("${worst.title}", ${worst.severity}). ${worst.recommendation}`;
  }

  const sevMatch = ["critical", "high", "medium", "low"].find((s) => q.includes(s));
  if (sevMatch) {
    const sev = sevMatch.toUpperCase();
    const matches = demo.RISKS.filter((r) => r.severity === sev);
    if (!matches.length) return `No ${sev} risks in the current dataset.`;
    return `${matches.length} ${sev} risk(s): ` + matches.slice(0, 5).map((r) => `${r.risk_id} (${r.business_service})`).join(", ") + (matches.length > 5 ? ", and more." : ".");
  }

  if (q.includes("secret")) {
    const secretFindings = demo.FINDINGS.filter((f) => f.plugin_type === "secrets" && f.status !== "resolved");
    return `${secretFindings.length} open secret-exposure finding(s) across the dataset, detected by gitleaks/trufflehog. Recommendation: rotate any confirmed-live credential and move configuration to a secret manager.`;
  }

  if (q.includes("remediat") || q.includes("fix") || q.includes("patch")) {
    const autoApplyable = demo.REMEDIATION_PLANS.filter((p) => p.safe_to_auto_apply && p.status === "proposed");
    return `${demo.REMEDIATION_PLANS.filter((p) => p.status === "proposed").length} remediation plan(s) awaiting review, ${autoApplyable.length} eligible for auto-apply (sca/iac/secrets categories only). See the Remediation Center for details.`;
  }

  return "I can answer questions about top risks, a specific repository, a severity level, a CVE, secrets exposure, or remediation status. Try one of those terms.";
}
