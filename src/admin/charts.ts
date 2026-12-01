import type { Chart, RangeKey } from "../analytics.ts";
import { fmtNum, html, type SafeHtml } from "./html.ts";

/**
 * Server-rendered SVG charts in the style of the sparklines: no scripts, no
 * inline styles (colours come from CSS classes), axis labels and legends in
 * HTML so the SVG can stretch without distorting text. Every bucket has an
 * invisible hit area with a <title>, so hovering (or a screen reader) gives
 * the exact values.
 */

const W = 600;
const H = 160;

export type ValueFormat = "num" | "pct" | "ms";

export function fmtValue(v: number | null | undefined, f: ValueFormat): string {
  if (v === null || v === undefined) return "–";
  if (f === "pct") return `${Number.isInteger(v) || v >= 99.95 ? v.toFixed(0) : v.toFixed(1)}%`;
  if (f === "ms")
    return v >= 1000 ? `${(v / 1000).toFixed(v >= 10_000 ? 0 : 1)} s` : `${Math.round(v)} ms`;
  return Number.isInteger(v) || Math.abs(v) >= 100 ? fmtNum(Math.round(v)) : v.toFixed(1);
}

/** A round axis maximum ≥ v (1, 2, 2.5, 5 × 10ⁿ). */
export function niceMax(v: number): number {
  if (!(v > 0)) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function pad(n: number): string {
  return String(n).padStart(2, "0");
}

/** Bucket start as text for titles (UTC). */
export function bucketLabel(t: number, range: Chart["range"]): string {
  const d = new Date(t * 1000);
  const day = `${MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}`;
  const time = `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
  if (range === "days") return day;
  if (range === "1h") return `${time} UTC`;
  return `${day}, ${time} UTC`;
}

function axisLabel(t: number, range: Chart["range"], last: boolean): string {
  if (last && range !== "days") return "now";
  const d = new Date(t * 1000);
  const day = `${MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}`;
  if (range === "1h" || range === "24h") return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
  return day;
}

function xAxis(c: Chart): SafeHtml {
  const span = c.count * c.bucketSeconds;
  const fr = c.range === "days" ? [0, 0.5, 1] : [0, 0.25, 0.5, 0.75, 1];
  const labels = fr.map((f, i) => {
    // Days: label bucket starts (first, middle, last day), not the edges.
    const t =
      c.range === "days"
        ? c.start + Math.round(f * (c.count - 1)) * c.bucketSeconds
        : c.start + f * span;
    return axisLabel(t, c.range, i === fr.length - 1);
  });
  return html`<div class="chart-axis" aria-hidden="true">${labels.map((l) => html`<span>${l}</span>`)}</div>`;
}

function yAxis(max: number, f: ValueFormat, min = 0): SafeHtml {
  const mid = (max + min) / 2;
  return html`<div class="tchart-y" aria-hidden="true"><span>${fmtValue(max, f)}</span><span>${fmtValue(mid, f)}</span><span>${fmtValue(min, f)}</span></div>`;
}

function legend(items: Array<{ cls: string; label: string; extra?: string }>): SafeHtml {
  return html`<div class="legend">${items.map(
    (i) =>
      html`<span class="key ${i.cls}">${i.label}${i.extra ? html` <b>${i.extra}</b>` : ""}</span>`,
  )}</div>`;
}

function grid(): SafeHtml {
  return html`<line class="grid" x1="0" y1="0.5" x2="${W}" y2="0.5"/><line class="grid" x1="0" y1="${H / 2}" x2="${W}" y2="${H / 2}"/><line class="grid" x1="0" y1="${H - 0.5}" x2="${W}" y2="${H - 0.5}"/>`;
}

function hits(c: Chart, title: (i: number) => string): SafeHtml {
  const bw = W / c.count;
  const out: SafeHtml[] = [];
  for (let i = 0; i < c.count; i++) {
    out.push(
      html`<rect class="hit" x="${(i * bw).toFixed(2)}" y="0" width="${bw.toFixed(2)}" height="${H}"><title>${title(i)}</title></rect>`,
    );
  }
  return html`${out}`;
}

export interface LineOpts {
  label: string;
  format?: ValueFormat;
  /** Fixed axis maximum (e.g. 100 for percentages). */
  yMax?: number;
  /** Fixed axis minimum (success rates read better from a floor, e.g. 80 %). */
  yMin?: number;
  /** CSS class per series key (colour and dash); default c1, c2, … in order. */
  cls?: Record<string, string>;
  /** Text after each legend label (totals). */
  extra?: Record<string, string>;
  empty?: string;
}

/** Line chart; null values are gaps, isolated points are drawn as dots. */
export function lineChart(c: Chart, o: LineOpts): SafeHtml {
  const f = o.format ?? "num";
  const values = c.series.flatMap((s) => s.values.filter((v): v is number => v !== null));
  if (values.length === 0) return emptyChart(o.empty ?? "No data in this period.");
  const max = o.yMax ?? niceMax(Math.max(...values));
  const yMinAxis =
    o.yMin !== undefined ? Math.min(o.yMin, Math.floor(Math.min(...values) / 10) * 10) : 0;
  const span = Math.max(1e-9, max - yMinAxis);
  const x = (i: number) => (((i + 0.5) / c.count) * W).toFixed(2);
  const y = (v: number) => (H - 1 - ((v - yMinAxis) / span) * (H - 2)).toFixed(2);
  const clsOf = (key: string, i: number) => o.cls?.[key] ?? `c${(i % 5) + 1}`;
  const lines = c.series.map((s, si) => {
    const parts: string[][] = [];
    let cur: string[] = [];
    s.values.forEach((v, i) => {
      if (v === null) {
        if (cur.length) parts.push(cur);
        cur = [];
      } else cur.push(`${x(i)},${y(v)}`);
    });
    if (cur.length) parts.push(cur);
    return parts.map((p) =>
      p.length === 1
        ? html`<polyline class="dot ${clsOf(s.key, si)}" points="${p[0]} ${p[0]}"/>`
        : html`<polyline class="ln ${clsOf(s.key, si)}" points="${p.join(" ")}"/>`,
    );
  });
  const title = (i: number) =>
    `${bucketLabel(c.start + i * c.bucketSeconds, c.range)}: ${c.series
      .map((s) => `${s.label} ${fmtValue(s.values[i], f)}`)
      .join(" · ")}`;
  return html`<figure class="tchart">
  <div class="tchart-plot">${yAxis(max, f, yMinAxis)}<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="${o.label}">${grid()}${lines}${hits(c, title)}</svg></div>
  ${xAxis(c)}
  ${legend(c.series.map((s, i) => ({ cls: clsOf(s.key, i), label: s.label, extra: o.extra?.[s.key] })))}
</figure>`;
}

export interface BarOpts {
  label: string;
  /** Series drawn below the axis (e.g. removed devices). */
  negative?: string[];
  cls?: Record<string, string>;
  extra?: Record<string, string>;
  empty?: string;
}

/** Stacked bars per bucket; `negative` series stack downwards from a centred axis. */
export function barChart(c: Chart, o: BarOpts): SafeHtml {
  const neg = new Set(o.negative ?? []);
  let maxPos = 0;
  let maxNeg = 0;
  for (let i = 0; i < c.count; i++) {
    let p = 0;
    let n = 0;
    for (const s of c.series) {
      const v = s.values[i] ?? 0;
      if (neg.has(s.key)) n += v;
      else p += v;
    }
    maxPos = Math.max(maxPos, p);
    maxNeg = Math.max(maxNeg, n);
  }
  if (maxPos === 0 && maxNeg === 0) return emptyChart(o.empty ?? "No data in this period.");
  const diverging = neg.size > 0;
  const top = niceMax(diverging ? Math.max(maxPos, maxNeg) : maxPos);
  const base = diverging ? H / 2 : H;
  const scale = (diverging ? H / 2 - 1 : H - 1) / top;
  const bw = W / c.count;
  const gap = c.count > 90 ? 0.12 : 0.22;
  const clsOf = (key: string, i: number) => o.cls?.[key] ?? `c${(i % 5) + 1}`;
  const rects: SafeHtml[] = [];
  for (let i = 0; i < c.count; i++) {
    let up = base;
    let down = base;
    c.series.forEach((s, si) => {
      const v = s.values[i] ?? 0;
      if (v <= 0) return;
      const h = Math.max(0.8, v * scale);
      const xPos = (i * bw + bw * gap * 0.5).toFixed(2);
      const w = (bw * (1 - gap)).toFixed(2);
      if (neg.has(s.key)) {
        rects.push(
          html`<rect class="bar ${clsOf(s.key, si)}" x="${xPos}" y="${down.toFixed(2)}" width="${w}" height="${h.toFixed(2)}"/>`,
        );
        down += h;
      } else {
        up -= h;
        rects.push(
          html`<rect class="bar ${clsOf(s.key, si)}" x="${xPos}" y="${up.toFixed(2)}" width="${w}" height="${h.toFixed(2)}"/>`,
        );
      }
    });
  }
  const title = (i: number) =>
    `${bucketLabel(c.start + i * c.bucketSeconds, c.range)}: ${c.series
      .map((s) => `${s.label} ${fmtNum(s.values[i] ?? 0)}`)
      .join(" · ")}`;
  const axis = diverging
    ? html`<line class="axis0" x1="0" y1="${H / 2}" x2="${W}" y2="${H / 2}"/>`
    : html``;
  return html`<figure class="tchart">
  <div class="tchart-plot">${diverging ? html`<div class="tchart-y" aria-hidden="true"><span>+${fmtNum(top)}</span><span>0</span><span>−${fmtNum(top)}</span></div>` : yAxis(top, "num")}<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="${o.label}">${grid()}${rects}${axis}${hits(c, title)}</svg></div>
  ${xAxis(c)}
  ${legend(c.series.map((s, i) => ({ cls: clsOf(s.key, i), label: s.label, extra: o.extra?.[s.key] })))}
</figure>`;
}

function emptyChart(text: string): SafeHtml {
  return html`<div class="tchart-empty">${text}</div>`;
}

/** Segmented links that switch the time range (server-rendered, no script). */
export function rangeSwitch(
  base: string,
  current: string,
  options: readonly RangeKey[],
  anchor = "",
): SafeHtml {
  const sep = base.includes("?") ? "&" : "?";
  const label: Record<string, string> = {
    "1h": "1 h",
    "24h": "24 h",
    "7d": "7 days",
    "30d": "30 days",
  };
  return html`<nav class="segmented" aria-label="Time range">${options.map((r) =>
    r === current
      ? html`<a aria-current="true" href="${base}${sep}range=${r}${anchor}">${label[r] ?? r}</a>`
      : html`<a href="${base}${sep}range=${r}${anchor}">${label[r] ?? r}</a>`,
  )}</nav>`;
}
