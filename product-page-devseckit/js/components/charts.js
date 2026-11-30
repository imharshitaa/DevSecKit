// Dependency-free inline-SVG chart helpers. No chart library — keeps the
// static-site/no-build-step constraint intact while still being interactive
// (native <title> tooltips + hover states via CSS).
import { el } from "./ui.js";

function svg(tag, attrs = {}) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  return node;
}

export function donutChart(segments, { size = 168, thickness = 22, centerLabel = "", centerSub = "" } = {}) {
  const total = segments.reduce((s, d) => s + d.value, 0) || 1;
  const r = (size - thickness) / 2;
  const cx = size / 2, cy = size / 2;
  const circumference = 2 * Math.PI * r;

  const root = svg("svg", { viewBox: `0 0 ${size} ${size}`, width: size, height: size });
  root.appendChild(svg("circle", { cx, cy, r, fill: "none", stroke: "var(--bg-elevated)", "stroke-width": thickness }));

  let offset = 0;
  segments.forEach((seg) => {
    const frac = seg.value / total;
    if (frac <= 0) return;
    const len = frac * circumference;
    const circle = svg("circle", {
      cx, cy, r, fill: "none", stroke: seg.color, "stroke-width": thickness,
      "stroke-dasharray": `${len} ${circumference - len}`,
      "stroke-dashoffset": -offset,
      transform: `rotate(-90 ${cx} ${cy})`,
      "stroke-linecap": segments.length > 1 ? "butt" : "round",
    });
    const title = svg("title");
    title.textContent = `${seg.label}: ${seg.value} (${Math.round(frac * 100)}%)`;
    circle.appendChild(title);
    root.appendChild(circle);
    offset += len;
  });

  const wrap = el("div", { style: "position:relative;display:inline-flex;align-items:center;justify-content:center;" }, [root]);
  if (centerLabel) {
    wrap.appendChild(el("div", {
      style: `position:absolute;text-align:center;pointer-events:none;`,
    }, [
      el("div", { style: "font-size:20px;font-weight:800;color:var(--text-primary);" }, centerLabel),
      centerSub ? el("div", { style: "font-size:10.5px;color:var(--text-dim);margin-top:2px;" }, centerSub) : null,
    ]));
  }

  const legend = el("div", { class: "chart-legend" }, segments.map((seg) =>
    el("div", { class: "chart-legend-item" }, [
      el("span", { class: "chart-legend-swatch", style: `background:${seg.color}` }),
      `${seg.label} · ${seg.value}`,
    ])
  ));

  return el("div", {}, [wrap, legend]);
}

export function hbarList(items, { max = null } = {}) {
  const top = max || Math.max(...items.map((i) => i.value), 1);
  return el("div", {}, items.map((it) =>
    el("div", { class: "hbar-row" }, [
      el("div", { class: "hbar-label" }, it.label),
      el("div", { class: "hbar-track" }, [
        el("div", { class: "hbar-fill", style: `width:${Math.round((it.value / top) * 100)}%;background:${it.color || "var(--accent-gradient)"}` }),
      ]),
      el("div", { class: "hbar-value" }, String(it.value)),
    ])
  ));
}

// Multi-series line/area chart. series: [{ label, color, points: number[] }]
// xLabels: string[] same length as points.
export function trendChart(series, xLabels, { width = 620, height = 220, padding = 32 } = {}) {
  const allVals = series.flatMap((s) => s.points);
  const maxV = Math.max(...allVals, 1);
  const n = xLabels.length;
  const innerW = width - padding * 2;
  const innerH = height - padding * 1.5;

  const xAt = (i) => padding + (innerW * i) / Math.max(1, n - 1);
  const yAt = (v) => height - padding + 6 - (v / maxV) * innerH;

  const root = svg("svg", { viewBox: `0 0 ${width} ${height}`, width: "100%", height, style: "overflow:visible" });

  // gridlines
  for (let g = 0; g <= 4; g++) {
    const y = padding + (innerH / 4) * g;
    root.appendChild(svg("line", { x1: padding, x2: width - padding, y1: y, y2: y, stroke: "var(--border)", "stroke-width": 1 }));
  }

  series.forEach((s) => {
    const pathD = s.points.map((v, i) => `${i === 0 ? "M" : "L"}${xAt(i)},${yAt(v)}`).join(" ");
    root.appendChild(svg("path", { d: pathD, fill: "none", stroke: s.color, "stroke-width": 2.2, "stroke-linejoin": "round", "stroke-linecap": "round" }));
    s.points.forEach((v, i) => {
      const dot = svg("circle", { cx: xAt(i), cy: yAt(v), r: 3, fill: s.color });
      const title = svg("title");
      title.textContent = `${s.label} · ${xLabels[i]}: ${v}`;
      dot.appendChild(title);
      root.appendChild(dot);
    });
  });

  xLabels.forEach((lab, i) => {
    if (n > 8 && i % 2 !== 0) return;
    const t = svg("text", { x: xAt(i), y: height - 6, fill: "var(--text-faint)", "font-size": "9.5", "text-anchor": "middle" });
    t.textContent = lab;
    root.appendChild(t);
  });

  const legend = el("div", { class: "chart-legend" }, series.map((s) =>
    el("div", { class: "chart-legend-item" }, [el("span", { class: "chart-legend-swatch", style: `background:${s.color}` }), s.label])
  ));

  return el("div", {}, [root, legend]);
}

export function sparkline(values, { width = 120, height = 32, color = "var(--accent-cyan)" } = {}) {
  const maxV = Math.max(...values, 1);
  const minV = Math.min(...values, 0);
  const range = maxV - minV || 1;
  const n = values.length;
  const xAt = (i) => (width * i) / Math.max(1, n - 1);
  const yAt = (v) => height - ((v - minV) / range) * height;
  const d = values.map((v, i) => `${i === 0 ? "M" : "L"}${xAt(i)},${yAt(v)}`).join(" ");
  const root = svg("svg", { viewBox: `0 0 ${width} ${height}`, width, height });
  root.appendChild(svg("path", { d, fill: "none", stroke: color, "stroke-width": 1.8 }));
  return root;
}

export function scoreRing(score, { size = 44, max = 100 } = {}) {
  const pct = Math.max(0, Math.min(1, score / max));
  const color = pct >= 0.8 ? "var(--status-success)" : pct >= 0.5 ? "var(--sev-medium)" : "var(--sev-critical)";
  return donutChart(
    [{ label: "Score", value: score, color }, { label: "Remaining", value: Math.max(0, max - score), color: "var(--bg-elevated)" }],
    { size, thickness: 5, centerLabel: String(Math.round(score)) }
  );
}
