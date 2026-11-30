// Small helpers shared by every module page — view headers and the
// Connected Mode "no live scan yet" state, kept in one place so all ten
// modules stay visually and behaviorally consistent.
import { el, icon } from "../components/ui.js";
import { store } from "../state.js";
import { api, ApiError } from "../api.js";

export function viewHeader({ title, subtitle, actions = [] }) {
  const badge = store.isConnected()
    ? el("span", { class: "connected-badge" }, [icon("check"), "Connected mode"])
    : el("span", { class: "sample-badge" }, [icon("alertCircle"), "Sample data"]);
  return el("div", { class: "view-header" }, [
    el("div", { class: "flex-between", style: "flex-wrap:wrap;gap:10px;" }, [
      el("div", {}, [el("h1", { class: "view-title" }, title), el("p", { class: "view-subtitle" }, subtitle)]),
      badge,
    ]),
    actions.length ? el("div", { class: "view-actions" }, actions) : null,
  ]);
}

// Renders a form to kick off a real scan against devsec_platform/api.py.
// Used by Overview (and linked to from other modules) since the API has no
// persistent "list repos" endpoint — it is scan-triggered, not a datastore.
export function liveScanForm({ onResult }) {
  const repoUrl = el("input", { type: "text", value: "https://github.com/OWASP/NodeGoat", placeholder: "https://github.com/org/repo" });
  const branch = el("input", { type: "text", value: "main" });
  const eventType = el("select", {}, [
    el("option", { value: "pr" }, "pr"),
    el("option", { value: "deploy" }, "deploy"),
    el("option", { value: "runtime" }, "runtime"),
  ]);
  const businessService = el("input", { type: "text", value: "payments" });
  const internetExposed = el("input", { type: "checkbox", checked: true });
  const status = el("div", { class: "muted", style: "font-size:12px;margin-top:8px;" });

  const submit = el("button", { class: "btn btn-primary", type: "submit" }, [icon("play"), "Run live scan"]);
  const form = el("form", {
    class: "card card-pad",
    onsubmit: async (e) => {
      e.preventDefault();
      submit.disabled = true;
      status.textContent = "Running scan against the configured API…";
      status.className = "muted";
      try {
        const response = await api.createScan({
          event_type: eventType.value,
          target: { repo_url: repoUrl.value, branch: branch.value, environment: "dev" },
          context: {
            business_service: businessService.value,
            internet_exposed: internetExposed.checked,
            data_classification: "internal",
            known_exploits: false,
          },
          actor: store.get("actor") || "platform-user",
          roles: [store.get("role")],
        });
        store.set({ lastScanResponse: response });
        status.textContent = `Scan complete — request ${response.request_id}.`;
        status.className = "";
        onResult(response);
      } catch (err) {
        const message = err instanceof ApiError ? err.message : String(err);
        status.textContent = `Scan failed: ${message}`;
        status.className = "error-block";
      } finally {
        submit.disabled = false;
      }
    },
  }, [
    el("div", { class: "grid grid-2" }, [
      el("div", { class: "field" }, [el("label", {}, "Repository URL"), repoUrl]),
      el("div", { class: "field" }, [el("label", {}, "Branch"), branch]),
      el("div", { class: "field" }, [el("label", {}, "Event type"), eventType]),
      el("div", { class: "field" }, [el("label", {}, "Business service"), businessService]),
    ]),
    el("label", { class: "flex-gap", style: "font-size:12.6px;color:var(--text-secondary);margin-bottom:12px;" }, [internetExposed, "Internet-exposed"]),
    submit,
    status,
  ]);
  return form;
}

export function connectedEmptyState(navigate) {
  return el("div", { class: "card card-pad" }, [
    el("div", { class: "state-block" }, [
      icon("plug"),
      el("div", { class: "state-title" }, "No live scan yet"),
      el("div", {}, "Connected Mode reads from real API responses only — run a scan from Overview to populate this view."),
      el("button", { class: "btn btn-primary", style: "margin-top:10px;", onClick: () => navigate("overview") }, "Go to Overview"),
    ]),
  ]);
}

export function apiErrorBlock(err) {
  const message = err instanceof ApiError ? err.message : String(err?.message || err);
  return el("div", { class: "card card-pad" }, [
    el("div", { class: "state-block error-block" }, [icon("alertTriangle"), el("div", { class: "state-title" }, "Connected Mode request failed"), el("div", {}, message)]),
  ]);
}
