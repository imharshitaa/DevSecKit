// Tiny persisted store shared by every module. Demo Mode is the default so the
// GitHub Pages deployment works with zero backend; Connected Mode is opt-in.
const STORAGE_KEY = "devseckit.platform.settings.v1";

const DEFAULTS = {
  mode: "demo", // "demo" | "connected"
  apiBaseUrl: "http://127.0.0.1:8787",
  apiToken: "",
  role: "security_engineer", // security_engineer | appsec_lead | developer | viewer
  actor: "demo-user",
  scannerEnabled: {
    sast: true, sca: true, secrets: true, iac: true,
    dast: true, iast: true, easm: true, cspm: true,
  },
};

function loadPersisted() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
}

function persist(state) {
  try {
    const { mode, apiBaseUrl, apiToken, role, actor, scannerEnabled } = state;
    localStorage.setItem(
      STORAGE_KEY,
      JSON.stringify({ mode, apiBaseUrl, apiToken, role, actor, scannerEnabled })
    );
  } catch {
    /* localStorage unavailable (private mode / quota) — state stays in-memory only */
  }
}

const listeners = new Set();

export const store = {
  state: { ...DEFAULTS, ...loadPersisted(), lastScanResponse: null },

  get(key) {
    return this.state[key];
  },

  set(patch) {
    this.state = { ...this.state, ...patch };
    persist(this.state);
    listeners.forEach((fn) => fn(this.state));
  },

  subscribe(fn) {
    listeners.add(fn);
    return () => listeners.delete(fn);
  },

  isConnected() {
    return this.state.mode === "connected";
  },
};

export const ROLES = [
  { value: "security_engineer", label: "Security Engineer" },
  { value: "appsec_lead", label: "AppSec Lead" },
  { value: "developer", label: "Developer" },
  { value: "viewer", label: "Viewer" },
];

// Mirrors devsec_platform/guardrails.py RBACEngine role -> permission map.
export const ROLE_PERMISSIONS = {
  security_engineer: ["scan:run", "remediate:propose", "remediate:apply", "settings:manage"],
  appsec_lead: ["scan:run", "remediate:propose", "remediate:apply", "settings:manage"],
  developer: ["scan:run", "remediate:propose"],
  viewer: [],
};

export function can(permission) {
  const role = store.get("role");
  return (ROLE_PERMISSIONS[role] || []).includes(permission);
}
