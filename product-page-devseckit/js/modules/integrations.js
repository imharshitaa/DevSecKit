// Module F — Integrations & Plugins registry (mirrors builtin_plugins()).
import { el, card, cardHead, icon } from "../components/ui.js";
import * as demo from "../data/demo.js";
import { store } from "../state.js";
import { viewHeader, apiErrorBlock, connectedEmptyState } from "./_shared.js";
import { api, ApiError } from "../api.js";

const STATUS_LABEL = {
  implemented: { text: "Implemented", cls: "status-success" },
  "implemented-scoped": { text: "Implemented · scope-limited", cls: "status-warning" },
  placeholder: { text: "Planned / placeholder", cls: "status-neutral" },
};

export async function render(container, { navigate }) {
  if (store.isConnected()) return renderConnected(container, navigate);
  renderDemo(container);
}

function renderDemo(container) {
  container.appendChild(viewHeader({
    title: "Integrations & Plugins",
    subtitle: "Scanner plugins registered with the DevSecKit orchestrator — implemented, scope-limited, or planned.",
  }));

  container.appendChild(el("div", { class: "grid grid-cards section" }, demo.INTEGRATIONS.map(integrationCard)));
}

function integrationCard(plugin) {
  const status = STATUS_LABEL[plugin.status] || STATUS_LABEL.placeholder;
  return card([
    el("div", { class: "card-pad" }, [
      el("div", { class: "flex-between", style: "margin-bottom:8px;" }, [
        el("div", { class: "flex-gap" }, [icon("plug"), el("strong", {}, plugin.tool)]),
        el("span", { class: `badge ${status.cls}` }, status.text),
      ]),
      el("div", { class: "cell-sub", style: "margin-bottom:10px;" }, plugin.type.toUpperCase()),
      el("p", { style: "font-size:12.6px;color:var(--text-secondary);min-height:52px;" }, plugin.description),
      el("div", { class: "kv-list" }, [
        el("dt", {}, "Scan types"), el("dd", {}, plugin.supported_scan_types.join(", ") || "—"),
        el("dt", {}, "Source"), el("dd", { class: "cell-mono" }, plugin.script),
      ]),
    ]),
  ]);
}

async function renderConnected(container) {
  container.appendChild(viewHeader({ title: "Integrations & Plugins", subtitle: "Live plugin registry from the connected DevSecKit API." }));
  const host = el("div", { class: "section" }, [el("div", { class: "state-block" }, [el("div", { class: "spinner" }), "Loading plugin registry…"])]);
  container.appendChild(host);
  try {
    const result = await api.listPlugins();
    host.innerHTML = "";
    const plugins = result?.plugins || [];
    if (!plugins.length) {
      host.appendChild(card([el("div", { class: "state-block card-pad" }, "The connected API reported no registered plugins.")]));
      return;
    }
    host.appendChild(el("div", { class: "grid grid-cards" }, plugins.map((p) => card([
      el("div", { class: "card-pad" }, [
        el("div", { class: "flex-between", style: "margin-bottom:8px;" }, [
          el("div", { class: "flex-gap" }, [icon("plug"), el("strong", {}, p.tool || p.name || p.plugin)]),
          el("span", { class: "badge status-success" }, "registered"),
        ]),
        el("div", { class: "cell-sub" }, (p.plugin_type || p.type || "").toUpperCase()),
      ]),
    ]))));
  } catch (err) {
    host.innerHTML = "";
    host.appendChild(apiErrorBlock(err));
  }
}
