// Module J — Settings: workspace info, role switcher, scanner toggles (demo
// only), Connected Mode config, platform version.
import { el, card, cardHead, icon } from "../components/ui.js";
import * as demo from "../data/demo.js";
import { store, ROLES, ROLE_PERMISSIONS } from "../state.js";
import { viewHeader } from "./_shared.js";
import { api, ApiError } from "../api.js";

export async function render(container) {
  container.appendChild(viewHeader({ title: "Settings", subtitle: "Workspace, role, scanner, and connection configuration." }));

  container.appendChild(el("div", { class: "grid grid-2 section" }, [
    workspaceCard(),
    roleCard(container),
  ]));

  container.appendChild(el("div", { class: "grid grid-2 section" }, [
    scannerCard(),
    connectionCard(),
  ]));
}

function workspaceCard() {
  return card([
    cardHead("Workspace"),
    el("div", { class: "card-body kv-list" }, [
      el("dt", {}, "CLI version"), el("dd", {}, demo.PLATFORM_VERSION.cli),
      el("dt", {}, "Platform version"), el("dd", {}, demo.PLATFORM_VERSION.platform),
      el("dt", {}, "Runtime"), el("dd", {}, demo.PLATFORM_VERSION.runtime),
      el("dt", {}, "Current mode"), el("dd", {}, store.isConnected() ? "Connected" : "Demo (sample data)"),
    ]),
  ]);
}

function roleCard(container) {
  const select = el("select", {
    onchange: (e) => { store.set({ role: e.target.value }); refreshPermissions(); },
  }, ROLES.map((r) => el("option", { value: r.value, selected: r.value === store.get("role") }, r.label)));

  const permBody = el("div", { class: "card-body" });
  function refreshPermissions() {
    permBody.innerHTML = "";
    const perms = ROLE_PERMISSIONS[store.get("role")] || [];
    permBody.appendChild(el("p", { class: "muted", style: "font-size:12px;margin-bottom:8px;" }, "Mirrors devsec_platform/guardrails.py RBACEngine — the same permission names the real API enforces."));
    permBody.appendChild(el("div", { class: "flex-gap", style: "flex-wrap:wrap;" },
      ["scan:run", "remediate:propose", "remediate:apply", "settings:manage"].map((p) =>
        el("span", { class: `badge ${perms.includes(p) ? "status-success" : "status-neutral"}` }, [perms.includes(p) ? icon("check") : icon("x"), p]))));
  }
  refreshPermissions();

  return card([
    cardHead("Active role", [select]),
    permBody,
  ]);
}

function scannerCard() {
  const body = el("div", { class: "card-body" });
  const types = Object.keys(store.get("scannerEnabled"));
  types.forEach((type) => {
    const enabled = store.get("scannerEnabled")[type];
    const checkbox = el("input", { type: "checkbox", checked: enabled, onchange: (e) => {
      store.set({ scannerEnabled: { ...store.get("scannerEnabled"), [type]: e.target.checked } });
    } });
    body.appendChild(el("div", { class: "flex-between", style: "padding:7px 0;border-bottom:1px solid var(--border);" }, [
      el("span", { style: "font-size:12.8px;text-transform:uppercase;letter-spacing:0.3px;" }, type),
      el("label", { class: "toggle-switch" }, [checkbox, el("span", { class: "toggle-slider" })]),
    ]));
  });
  return card([
    cardHead("Scanner plugins", [el("span", { class: "hint" }, "Demo-only toggle")]),
    body,
    el("p", { class: "muted", style: "font-size:11.6px;padding:0 16px 14px;" }, "These switches only affect which scanner categories appear filtered in Demo Mode views — Connected Mode always reflects whatever the real orchestrator executed."),
  ]);
}

function connectionCard() {
  const baseUrl = el("input", { type: "url", value: store.get("apiBaseUrl") });
  const token = el("input", { type: "password", value: store.get("apiToken"), placeholder: "Bearer token" });
  const actor = el("input", { type: "text", value: store.get("actor") });
  const status = el("div", { class: "muted", style: "font-size:12px;margin-top:10px;" });

  const save = el("button", { class: "btn btn-sm", type: "button", onClick: () => {
    store.set({ apiBaseUrl: baseUrl.value.trim(), apiToken: token.value, actor: actor.value.trim() || "platform-user" });
    status.textContent = "Saved.";
    status.className = "muted";
  } }, "Save");

  const test = el("button", { class: "btn btn-sm btn-primary", type: "button", onClick: async () => {
    store.set({ apiBaseUrl: baseUrl.value.trim(), apiToken: token.value });
    status.textContent = "Checking connection…";
    status.className = "muted";
    try {
      const result = await api.health();
      status.textContent = `Connected — ${JSON.stringify(result)}`;
      status.className = "";
    } catch (err) {
      status.textContent = `Connection failed: ${err instanceof ApiError ? err.message : String(err)}`;
      status.className = "error-block";
    }
  } }, [icon("plug"), "Test connection"]);

  return card([
    cardHead("Connected Mode configuration"),
    el("div", { class: "card-body" }, [
      el("div", { class: "field" }, [el("label", {}, "API base URL"), baseUrl, el("div", { class: "hint" }, "devsec_platform/api.py — defaults to http://127.0.0.1:8787")]),
      el("div", { class: "field" }, [el("label", {}, "API token"), token, el("div", { class: "hint" }, "Stored in localStorage only, never sent anywhere except your configured API.")]),
      el("div", { class: "field" }, [el("label", {}, "Actor name"), actor]),
      el("div", { class: "flex-gap" }, [save, test]),
      status,
    ]),
  ]);
}
