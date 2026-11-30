// Connected Mode client for the real devsec_platform API
// (devsec_platform/api.py). Only used when state.store mode === "connected".
// Never fabricates data: every call either resolves with a real response or
// throws, and callers must render an explicit error state on failure.
import { store } from "./state.js";

class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

async function request(path, { method = "GET", body } = {}) {
  const baseUrl = (store.get("apiBaseUrl") || "").replace(/\/+$/, "");
  if (!baseUrl) throw new ApiError("No API base URL configured. Set one in Settings.", 0);
  const token = store.get("apiToken") || "";

  let res;
  try {
    res = await fetch(`${baseUrl}${path}`, {
      method,
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch (err) {
    throw new ApiError(
      `Could not reach ${baseUrl}${path}. Is the API running and reachable (CORS enabled)? (${err.message})`,
      0
    );
  }

  let payload = null;
  try {
    payload = await res.json();
  } catch {
    /* empty body, e.g. 204 */
  }

  if (!res.ok) {
    throw new ApiError(payload?.error || `Request failed with status ${res.status}`, res.status);
  }
  return payload;
}

export const api = {
  health: () => request("/health"),
  listPlugins: () => request("/api/v1/plugins"),

  createScan: (scanRequest) => request("/api/v1/scans", { method: "POST", body: scanRequest }),

  remediationPreview: (repo, plan, roles) =>
    request("/api/v1/remediations/preview", { method: "POST", body: { repo, plan, roles } }),

  applyAndVerify: ({ plan, risk, repoRoot, roles, actor, applyInPlace }) =>
    request("/api/v1/remediations/apply-and-verify", {
      method: "POST",
      body: {
        plan,
        risk,
        repo_root: repoRoot || ".",
        roles,
        actor,
        apply_in_place: !!applyInPlace,
      },
    }),
};

export { ApiError };
