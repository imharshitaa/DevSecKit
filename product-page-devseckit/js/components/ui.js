// Shared, dependency-free DOM primitives reused across every module:
// el(), icon(), card, statTile, badge, tabs, modal, dropdown, dataTable, states.

export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "html") node.innerHTML = v;
    else if (k.startsWith("on") && typeof v === "function") {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else if (typeof v === "boolean") {
      if (v) node.setAttribute(k, "");
    } else {
      node.setAttribute(k, v);
    }
  }
  for (const child of [].concat(children)) {
    if (child == null) continue;
    node.appendChild(typeof child === "string" || typeof child === "number"
      ? document.createTextNode(String(child))
      : child);
  }
  return node;
}

const ICON_PATHS = {
  grid: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  repo: '<path d="M4 3.5A1.5 1.5 0 0 1 5.5 2H17a1 1 0 0 1 1 1v17l-3.5-2-3.5 2-3.5-2L4 20Z"/><path d="M8 7h7M8 11h7"/>',
  findings: '<path d="M12 2 2 7l10 5 10-5Z"/><path d="M2 17l10 5 10-5M2 12l10 5 10-5"/>',
  risk: '<path d="M12 2 3 6v6c0 5 4 8.5 9 10 5-1.5 9-5 9-10V6Z"/><path d="M12 8v5M12 16h.01"/>',
  pipeline: '<circle cx="6" cy="6" r="2.5"/><circle cx="6" cy="18" r="2.5"/><circle cx="18" cy="12" r="2.5"/><path d="M6 8.5v7M8.3 6.9 15.7 10.6M8.3 17.1 15.7 13.4"/>',
  plug: '<path d="M9 3v4M15 3v4M7 7h10v3a5 5 0 0 1-5 5 5 5 0 0 1-5-5Z"/><path d="M12 15v3M9 21h6"/>',
  bot: '<rect x="4" y="8" width="16" height="11" rx="2.5"/><path d="M12 8V4M9 4h6"/><circle cx="9" cy="13.5" r="1.3"/><circle cx="15" cy="13.5" r="1.3"/>',
  wrench: '<path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.8 2.8-2-2Z"/>',
  report: '<path d="M6 2h9l5 5v15H6Z"/><path d="M14 2v5h5M9 13h6M9 17h6M9 9h2"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.6V21a2 2 0 1 1-4 0v-.2a1.7 1.7 0 0 0-1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.6-1H3a2 2 0 1 1 0-4h.2a1.7 1.7 0 0 0 1.5-1 1.7 1.7 0 0 0-.3-1.9l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.9.3H9a1.7 1.7 0 0 0 1-1.6V3a2 2 0 1 1 4 0v.2a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.9V9a1.7 1.7 0 0 0 1.6 1H21a2 2 0 1 1 0 4h-.2a1.7 1.7 0 0 0-1.5 1Z"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/>',
  chevronDown: '<path d="m6 9 6 6 6-6"/>',
  chevronLeft: '<path d="m15 18-6-6 6-6"/>',
  x: '<path d="M18 6 6 18M6 6l12 12"/>',
  check: '<path d="M20 6 9 17l-5-5"/>',
  download: '<path d="M12 3v12m0 0-4-4m4 4 4-4M4 21h16"/>',
  external: '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><path d="M15 3h6v6M10 14 21 3"/>',
  alertTriangle: '<path d="M10.3 3.9 1.8 18a1.8 1.8 0 0 0 1.5 2.7h17.4A1.8 1.8 0 0 0 22.2 18L13.7 3.9a1.8 1.8 0 0 0-3.4 0Z"/><path d="M12 9v4M12 17h.01"/>',
  alertCircle: '<circle cx="12" cy="12" r="10"/><path d="M12 8v4M12 16h.01"/>',
  inbox: '<path d="M22 12h-6l-2 3h-4l-2-3H2"/><path d="M5.5 4h13l3.5 8v8H2v-8Z"/>',
  menu: '<path d="M3 6h18M3 12h18M3 18h18"/>',
  shield: '<path d="M12 2 3 6v6c0 5 4 8.5 9 10 5-1.5 9-5 9-10V6Z"/>',
  activity: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
  gitBranch: '<circle cx="6" cy="6" r="2.5"/><circle cx="6" cy="18" r="2.5"/><circle cx="18" cy="6" r="2.5"/><path d="M6 8.5V16M18 8.5A6 6 0 0 1 12 14.5h0"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 3"/>',
  send: '<path d="m22 2-11 11M22 2 15 22l-4-9-9-4Z"/>',
  play: '<path d="M6 4v16l14-8Z"/>',
  bug: '<rect x="7" y="8" width="10" height="11" rx="4"/><path d="M12 8V5M9 5l-2-2M15 5l2-2M3 12h4M17 12h4M4 17l3-1M20 17l-3-1M4 7l3 2M20 7l-3 2"/>',
};

export function icon(name, cls = "") {
  const path = ICON_PATHS[name] || ICON_PATHS.grid;
  const span = document.createElement("span");
  span.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" class="${cls}">${path}</svg>`;
  return span.firstElementChild;
}

export function card(children, opts = {}) {
  return el("div", { class: `card ${opts.class || ""}` }, children);
}

export function cardHead(title, right = null) {
  return el("div", { class: "card-head" }, [
    el("h3", {}, title),
    right ? el("div", { class: "flex-gap" }, right) : null,
  ]);
}

const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
export { SEVERITY_ORDER };

export function severityBadge(sev) {
  const s = (sev || "INFO").toUpperCase();
  return el("span", { class: `badge sev-${s.toLowerCase()}` }, [
    el("span", { class: "badge-dot" }),
    s,
  ]);
}

export function statusBadge(status, labelOverride) {
  const map = {
    open: "status-danger", failed: "status-danger", critical_gate: "status-danger",
    acknowledged: "status-warning", pending: "status-warning", proposed: "status-warning", running: "status-warning",
    resolved: "status-success", passed: "status-success", applied: "status-success", verified: "status-success", approved: "status-success",
    rejected: "status-neutral", placeholder: "status-neutral", skipped: "status-neutral",
  };
  const cls = map[status] || "status-neutral";
  return el("span", { class: `badge ${cls}` }, labelOverride || status);
}

export function statTile({ label, value, accent = "", delta = null, iconName = null }) {
  const children = [
    el("div", { class: "stat-label" }, [iconName ? icon(iconName) : null, label]),
    el("div", { class: "stat-value" }, String(value)),
  ];
  if (delta) {
    children.push(el("div", { class: `stat-delta ${delta.direction}` }, delta.text));
  }
  return el("div", { class: `stat-tile ${accent ? "accent-" + accent : ""}` }, children);
}

export function tabs(items, activeKey, onSelect) {
  const wrap = el("div", { class: "tabs" });
  items.forEach((it) => {
    const t = el("div", {
      class: `tab ${it.key === activeKey ? "is-active" : ""}`,
      onClick: () => onSelect(it.key),
    }, it.label);
    wrap.appendChild(t);
  });
  return wrap;
}

export function loadingState(label = "Loading…") {
  return el("div", { class: "state-block" }, [el("div", { class: "spinner" }), el("div", {}, label)]);
}

export function emptyState(label = "Nothing here yet", sub = "") {
  return el("div", { class: "state-block" }, [
    icon("inbox"),
    el("div", { class: "state-title" }, label),
    sub ? el("div", {}, sub) : null,
  ]);
}

export function errorState(message) {
  return el("div", { class: "state-block error-block" }, [
    icon("alertTriangle"),
    el("div", { class: "state-title" }, "Request failed"),
    el("div", {}, message),
  ]);
}

export function modal({ title, body, footer, onClose }) {
  const overlay = el("div", { class: "modal-overlay", onClick: (e) => { if (e.target === overlay) onClose(); } }, [
    el("div", { class: "modal" }, [
      el("div", { class: "modal-head" }, [
        el("h3", {}, title),
        el("button", { class: "icon-btn", onClick: onClose }, [icon("x")]),
      ]),
      el("div", { class: "modal-body" }, body),
      footer ? el("div", { class: "modal-foot" }, footer) : null,
    ]),
  ]);
  document.body.appendChild(overlay);
  return overlay;
}

export function closeModal(overlayNode) {
  overlayNode?.remove();
}

export function downloadBlob(filename, content, mime = "application/json") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: filename });
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function toCSV(rows, columns) {
  const esc = (v) => {
    const s = v == null ? "" : String(v);
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const header = columns.map((c) => esc(c.label)).join(",");
  const lines = rows.map((r) => columns.map((c) => esc(c.get(r))).join(","));
  return [header, ...lines].join("\n");
}

// Generic sortable / searchable / filterable table.
// columns: [{ key, label, sortable, render(row), value(row) for sort/search }]
export function dataTable({ columns, rows, searchKeys = [], filters = [], onRowClick, pageSize = 10, emptyLabel = "No results match your filters.", initialSearch = "" }) {
  let search = initialSearch.toLowerCase();
  let activeFilters = {};
  let sortKey = null;
  let sortDir = 1;
  let page = 0;

  const wrap = el("div", { class: "card" });
  const toolbar = el("div", { class: "toolbar card-pad", style: "padding-bottom:0" });
  const tableHost = el("div", {});
  wrap.appendChild(toolbar);
  wrap.appendChild(tableHost);

  if (searchKeys.length) {
    const box = el("div", { class: "search-box" }, [icon("search")]);
    const input = el("input", {
      type: "search", placeholder: "Search…", value: initialSearch,
      oninput: (e) => { search = e.target.value.toLowerCase(); page = 0; renderTable(); },
    });
    box.appendChild(input);
    toolbar.appendChild(box);
  }

  filters.forEach((f) => {
    const select = el("select", {
      onchange: (e) => { activeFilters[f.key] = e.target.value; page = 0; renderTable(); },
    }, [
      el("option", { value: "" }, f.allLabel || `All ${f.label}`),
      ...f.options.map((o) => el("option", { value: o.value }, o.label)),
    ]);
    toolbar.appendChild(select);
  });

  function filteredRows() {
    return rows.filter((row) => {
      if (search) {
        const hit = searchKeys.some((k) => String(row[k] ?? "").toLowerCase().includes(search));
        if (!hit) return false;
      }
      for (const f of filters) {
        const v = activeFilters[f.key];
        if (v && String(f.value ? f.value(row) : row[f.key]) !== v) return false;
      }
      return true;
    });
  }

  function sortedRows() {
    const data = filteredRows();
    if (!sortKey) return data;
    const col = columns.find((c) => c.key === sortKey);
    const getVal = col.value || ((r) => r[sortKey]);
    return [...data].sort((a, b) => {
      const va = getVal(a), vb = getVal(b);
      if (va == null && vb == null) return 0;
      if (va == null) return 1;
      if (vb == null) return -1;
      if (typeof va === "number" && typeof vb === "number") return (va - vb) * sortDir;
      return String(va).localeCompare(String(vb)) * sortDir;
    });
  }

  function renderTable() {
    tableHost.innerHTML = "";
    const data = sortedRows();
    if (!data.length) {
      tableHost.appendChild(emptyState(emptyLabel));
      return;
    }
    const totalPages = Math.max(1, Math.ceil(data.length / pageSize));
    page = Math.min(page, totalPages - 1);
    const pageRows = data.slice(page * pageSize, page * pageSize + pageSize);

    const thead = el("thead", {}, [
      el("tr", {}, columns.map((c) => {
        const th = el("th", {
          class: c.sortable ? "sortable" : "",
          onClick: c.sortable ? () => {
            sortDir = sortKey === c.key ? -sortDir : 1;
            sortKey = c.key;
            renderTable();
          } : null,
        }, [c.label, c.sortable && sortKey === c.key ? el("span", { class: "sort-arrow" }, sortDir === 1 ? "↑" : "↓") : null]);
        return th;
      })),
    ]);

    const tbody = el("tbody", {}, pageRows.map((row) => {
      const tr = el("tr", {
        class: onRowClick ? "is-clickable" : "",
        onClick: onRowClick ? () => onRowClick(row) : null,
      }, columns.map((c) => el("td", {}, c.render ? c.render(row) : String(row[c.key] ?? ""))));
      return tr;
    }));

    const table = el("table", { class: "data-table" }, [thead, tbody]);
    tableHost.appendChild(el("div", { class: "table-wrap" }, table));

    const pag = el("div", { class: "pagination" }, [
      el("span", {}, `${data.length} result${data.length === 1 ? "" : "s"} · page ${page + 1} of ${totalPages}`),
      el("div", { class: "btns" }, [
        el("button", { class: "btn btn-sm", disabled: page === 0, onClick: () => { page--; renderTable(); } }, "Prev"),
        el("button", { class: "btn btn-sm", disabled: page >= totalPages - 1, onClick: () => { page++; renderTable(); } }, "Next"),
      ]),
    ]);
    tableHost.appendChild(pag);
  }

  renderTable();
  return wrap;
}

export function dropdown({ label, items, iconName }) {
  const wrap = el("div", { style: "position:relative;display:inline-block;" });
  const btn = el("button", { class: "btn btn-sm" }, [iconName ? icon(iconName) : null, label, icon("chevronDown")]);
  let menu = null;
  const close = () => { menu?.remove(); menu = null; document.removeEventListener("click", close); };
  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    if (menu) { close(); return; }
    menu = el("div", {
      style: "position:absolute;top:calc(100% + 6px);right:0;background:var(--bg-elevated);border:1px solid var(--border-strong);border-radius:8px;min-width:170px;z-index:50;box-shadow:0 12px 30px -10px rgba(0,0,0,0.6);overflow:hidden;",
    }, items.map((it) => el("div", {
      style: "padding:8px 12px;font-size:12.4px;cursor:pointer;color:var(--text-secondary);",
      onClick: () => { it.onClick(); close(); },
      onmouseenter: (e2) => e2.target.style.background = "var(--bg-hover)",
      onmouseleave: (e2) => e2.target.style.background = "transparent",
    }, it.label)));
    wrap.appendChild(menu);
    setTimeout(() => document.addEventListener("click", close), 0);
  });
  wrap.appendChild(btn);
  return wrap;
}

export function fmtDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().slice(0, 16).replace("T", " ") + " UTC";
}

export function relativeTime(iso) {
  if (!iso) return "—";
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return iso;
  const anchor = Date.parse("2026-11-30T00:00:00Z");
  const diffMs = anchor - then;
  const mins = Math.round(diffMs / 60000);
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.round(mins / 60);
  if (hours < 48) return `${hours}h ago`;
  const days = Math.round(hours / 24);
  return `${days}d ago`;
}
