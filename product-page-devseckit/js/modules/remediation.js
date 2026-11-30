// Module H — Remediation Center. RBAC mirrors devsec_platform/guardrails.py:
// only security_engineer/appsec_lead may approve+apply; developer may propose;
// viewer is read-only. Auto-apply is further gated by safe_to_auto_apply,
// which the real autopatch.py only sets for sca/iac/secrets categories.
import { el, card, cardHead, severityBadge, statusBadge, icon, modal, closeModal } from "../components/ui.js";
import * as demo from "../data/demo.js";
import { store, can, ROLES } from "../state.js";
import { viewHeader, connectedEmptyState } from "./_shared.js";
import { api, ApiError } from "../api.js";

const localStatus = new Map(); // risk_id -> status override, in-memory only (resets on reload)

export async function render(container, { navigate }) {
  if (store.isConnected()) return renderConnected(container, navigate);
  renderDemo(container, navigate);
}

function renderDemo(container, navigate) {
  const roleLabel = ROLES.find((r) => r.value === store.get("role"))?.label || store.get("role");
  container.appendChild(viewHeader({
    title: "Remediation Center",
    subtitle: `Signed in as ${roleLabel}. Actions below are gated by role permissions, exactly as devsec_platform/guardrails.py enforces server-side.`,
  }));

  const host = el("div", { class: "section" });
  container.appendChild(host);
  renderPlans(host, navigate);
}

function planStatus(plan) {
  return localStatus.get(plan.risk_id) || plan.status;
}

function renderPlans(host, navigate) {
  host.innerHTML = "";
  host.appendChild(el("div", {}, demo.REMEDIATION_PLANS.map((plan) => planCard(plan, host, navigate))));
}

function planCard(plan, host, navigate) {
  const risk = demo.RISKS.find((r) => r.risk_id === plan.risk_id);
  const repo = demo.REPOS.find((r) => r.id === plan.repo_id);
  const status = planStatus(plan);

  const canPropose = can("remediate:propose");
  const canApply = can("remediate:apply");

  return card([
    el("div", { class: "card-pad" }, [
      el("div", { class: "flex-between", style: "flex-wrap:wrap;gap:10px;margin-bottom:10px;" }, [
        el("div", {}, [
          el("div", { class: "flex-gap", style: "margin-bottom:6px;" }, [risk ? severityBadge(risk.severity) : null, statusBadge(status)]),
          el("div", { class: "cell-title", style: "font-size:14px;" }, plan.patch_summary),
          el("div", { class: "cell-sub" }, `${repo?.full_name || plan.repo_id} · ${plan.action_type}${plan.auto_patch_type ? ` · auto-patch: ${plan.auto_patch_type}` : " · manual plan only"}`),
        ]),
        plan.safe_to_auto_apply
          ? el("span", { class: "badge status-success" }, "Eligible for auto-apply")
          : el("span", { class: "badge outline" }, "Manual review required"),
      ]),
      el("div", { class: "kv-list", style: "margin-bottom:10px;" }, [
        el("dt", {}, "Files"), el("dd", { class: "cell-mono" }, plan.files_to_change.join(", ") || "—"),
      ]),
      el("ul", { class: "step-list" }, plan.validation_steps.map((s) => el("li", {}, s))),
      el("div", { class: "flex-gap", style: "margin-top:12px;flex-wrap:wrap;" }, [
        el("button", { class: "btn btn-sm", onClick: () => openPreview(plan) }, "Dry-run preview"),
        el("button", { class: "btn btn-sm", disabled: !canPropose || status !== "proposed", onClick: () => setStatus(plan, "approved", host, navigate) }, "Approve"),
        el("button", { class: "btn btn-sm", disabled: !canPropose || status === "applied" || status === "rejected", onClick: () => setStatus(plan, "rejected", host, navigate) }, "Reject"),
        el("button", {
          class: "btn btn-sm btn-primary",
          disabled: !canApply || !plan.safe_to_auto_apply || status === "applied" || status === "rejected",
          onClick: () => setStatus(plan, "applied", host, navigate),
        }, [icon("wrench"), "Apply & verify"]),
        risk ? el("button", { class: "btn btn-sm", onClick: () => navigate("risk") }, "View risk") : null,
      ]),
      !canPropose ? el("div", { class: "muted", style: "font-size:11.6px;margin-top:8px;" }, "Viewer role is read-only — switch roles in Settings to act on remediations.") : null,
    ]),
  ]);
}

function setStatus(plan, status, host, navigate) {
  localStatus.set(plan.risk_id, status);
  renderPlans(host, navigate);
}

function openPreview(plan) {
  const overlay = modal({
    title: "Dry-run preview (sample data)",
    body: [
      el("p", { class: "muted", style: "font-size:12px;" }, "This mirrors the shape of /api/v1/remediations/preview — no real patch is generated or applied in Demo Mode."),
      el("div", { class: "kv-list" }, [
        el("dt", {}, "Patch summary"), el("dd", {}, plan.patch_summary),
        el("dt", {}, "Files"), el("dd", { class: "cell-mono" }, plan.files_to_change.join(", ")),
        el("dt", {}, "Auto-patch type"), el("dd", {}, plan.auto_patch_type || "none — manual plan only"),
        el("dt", {}, "Safe to auto-apply"), el("dd", {}, plan.safe_to_auto_apply ? "yes" : "no"),
      ]),
      el("ul", { class: "step-list" }, plan.validation_steps.map((s) => el("li", {}, s))),
    ],
    footer: [el("button", { class: "btn btn-primary", onClick: () => closeModal(overlay) }, "Close")],
    onClose: () => closeModal(overlay),
  });
}

function renderConnected(container, navigate) {
  const response = store.get("lastScanResponse");
  container.appendChild(viewHeader({ title: "Remediation Center", subtitle: "Remediation plans from the most recent live scan." }));
  if (!response) return container.appendChild(connectedEmptyState(navigate));

  const plans = response.remediation_plans || [];
  if (!plans.length) return container.appendChild(card([el("div", { class: "state-block card-pad" }, "The last scan produced no remediation plans.")]));

  container.appendChild(el("div", {}, plans.map((plan) => connectedPlanCard(plan, response))));
}

function connectedPlanCard(plan, response) {
  const risk = (response.unified_risks || []).find((r) => r.risk_id === plan.risk_id);
  const status = el("div", { class: "muted", style: "font-size:12px;margin-top:8px;" });
  const canApply = can("remediate:apply");

  const previewBtn = el("button", {
    class: "btn btn-sm",
    onClick: async () => {
      status.textContent = "Requesting dry-run preview…";
      status.className = "muted";
      try {
        const result = await api.remediationPreview(response.target, plan, [store.get("role")]);
        status.textContent = `Preview ok: ${JSON.stringify(result).slice(0, 200)}`;
        status.className = "";
      } catch (err) {
        status.textContent = `Preview failed: ${err instanceof ApiError ? err.message : String(err)}`;
        status.className = "error-block";
      }
    },
  }, "Dry-run preview");

  const applyBtn = el("button", {
    class: "btn btn-sm btn-primary",
    disabled: !canApply || !plan.safe_to_auto_apply,
    onClick: async () => {
      status.textContent = "Applying and verifying…";
      status.className = "muted";
      try {
        const result = await api.applyAndVerify({
          plan, risk, repoRoot: ".", roles: [store.get("role")], actor: store.get("actor"), applyInPlace: false,
        });
        status.textContent = `Apply result: ${JSON.stringify(result).slice(0, 200)}`;
        status.className = "";
      } catch (err) {
        status.textContent = `Apply failed: ${err instanceof ApiError ? err.message : String(err)}`;
        status.className = "error-block";
      }
    },
  }, [icon("wrench"), "Apply & verify"]);

  return card([
    el("div", { class: "card-pad" }, [
      el("div", { class: "flex-between", style: "margin-bottom:8px;" }, [
        el("div", {}, [
          risk ? severityBadge(risk.severity) : null,
          el("div", { class: "cell-title" }, plan.patch_summary),
        ]),
        plan.safe_to_auto_apply ? el("span", { class: "badge status-success" }, "Auto-apply eligible") : el("span", { class: "badge outline" }, "Manual review"),
      ]),
      el("div", { class: "kv-list" }, [el("dt", {}, "Files"), el("dd", { class: "cell-mono" }, (plan.files_to_change || []).join(", ") || "—")]),
      el("div", { class: "flex-gap", style: "margin-top:10px;" }, [previewBtn, applyBtn]),
      status,
    ]),
  ]);
}
