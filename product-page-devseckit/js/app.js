import { store, ROLES } from "./state.js";
import { el, icon, loadingState, errorState } from "./components/ui.js";

const NAV = [
  { key: "overview", label: "Overview", icon: "grid" },
  { key: "repositories", label: "Repositories", icon: "repo" },
  { key: "findings", label: "Findings", icon: "findings" },
  { key: "risk", label: "Risk Intelligence", icon: "risk" },
  { key: "pipelines", label: "Security Pipelines", icon: "pipeline" },
  { key: "integrations", label: "Integrations", icon: "plug" },
  { key: "assistant", label: "AI Assistant", icon: "bot" },
  { key: "remediation", label: "Remediation", icon: "wrench" },
  { key: "reports", label: "Reports & Audit", icon: "report" },
  { key: "settings", label: "Settings", icon: "settings" },
];

const TITLES = Object.fromEntries(NAV.map((n) => [n.key, n.label]));

const MODULES = {
  overview: () => import("./modules/overview.js"),
  repositories: () => import("./modules/repositories.js"),
  findings: () => import("./modules/findings.js"),
  risk: () => import("./modules/risk.js"),
  pipelines: () => import("./modules/pipelines.js"),
  integrations: () => import("./modules/integrations.js"),
  assistant: () => import("./modules/assistant.js"),
  remediation: () => import("./modules/remediation.js"),
  reports: () => import("./modules/reports.js"),
  settings: () => import("./modules/settings.js"),
};

function buildSidebar() {
  const nav = document.getElementById("nav");
  nav.innerHTML = "";
  NAV.forEach((item) => {
    const a = el("a", { class: "nav-item", href: `#/${item.key}`, "data-key": item.key }, [
      icon(item.icon),
      item.label,
    ]);
    nav.appendChild(a);
  });
}

function setActiveNav(key) {
  document.querySelectorAll(".nav-item").forEach((n) => {
    n.classList.toggle("is-active", n.dataset.key === key);
  });
  document.getElementById("page-title").textContent = TITLES[key] || "Overview";
  document.title = `${TITLES[key] || "Overview"} — DevSecKit`;
  document.getElementById("sidebar").classList.remove("is-open");
}

function buildModeToggle() {
  const wrap = document.getElementById("mode-toggle");
  function refresh() {
    wrap.querySelectorAll("button").forEach((b) => {
      b.classList.toggle("is-active", b.dataset.mode === store.get("mode"));
    });
  }
  wrap.querySelectorAll("button").forEach((b) => {
    b.addEventListener("click", () => {
      store.set({ mode: b.dataset.mode });
      refresh();
      renderCurrentRoute();
    });
  });
  refresh();
}

function buildRoleSelect() {
  const select = document.getElementById("role-select");
  select.innerHTML = "";
  ROLES.forEach((r) => select.appendChild(el("option", { value: r.value }, r.label)));
  select.value = store.get("role");
  select.addEventListener("change", (e) => {
    store.set({ role: e.target.value });
    const initials = ROLES.find((r) => r.value === e.target.value)?.label.split(" ").map((w) => w[0]).join("").slice(0, 2) || "DU";
    document.getElementById("avatar").textContent = initials;
    renderCurrentRoute();
  });
}

function buildMobileToggle() {
  const btn = document.getElementById("mobile-nav-toggle");
  btn.appendChild(icon("menu"));
  const sidebar = document.getElementById("sidebar");
  btn.addEventListener("click", () => sidebar.classList.toggle("is-open"));
}

function buildGlobalSearch() {
  document.getElementById("global-search-box").querySelector("span").appendChild(icon("search"));
  const input = document.getElementById("global-search");
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && input.value.trim()) {
      navigate(`findings?q=${encodeURIComponent(input.value.trim())}`);
    }
  });
}

export function navigate(path) {
  location.hash = `#/${path}`;
}

function parseHash() {
  const raw = (location.hash || "#/overview").slice(2);
  const [pathPart, queryPart] = raw.split("?");
  const [mod, id] = pathPart.split("/");
  return { mod: mod || "overview", id, query: new URLSearchParams(queryPart || "") };
}

let renderToken = 0;

async function renderCurrentRoute() {
  const { mod, id, query } = parseHash();
  const key = MODULES[mod] ? mod : "overview";
  setActiveNav(key);
  const container = document.getElementById("view");
  const myToken = ++renderToken;
  container.innerHTML = "";
  container.appendChild(loadingState(`Loading ${TITLES[key]}…`));
  try {
    const module = await MODULES[key]();
    if (myToken !== renderToken) return; // a newer navigation started
    container.innerHTML = "";
    await module.render(container, { id, query, navigate, store });
  } catch (err) {
    if (myToken !== renderToken) return;
    console.error(err);
    container.innerHTML = "";
    container.appendChild(errorState(err.message || String(err)));
  }
}

window.addEventListener("hashchange", renderCurrentRoute);

window.addEventListener("DOMContentLoaded", () => {
  buildSidebar();
  buildModeToggle();
  buildRoleSelect();
  buildMobileToggle();
  buildGlobalSearch();
  if (!location.hash) location.hash = "#/overview";
  renderCurrentRoute();
});
