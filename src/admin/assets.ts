/**
 * Static assets of the admin dashboard. Stylesheet and script are embedded,
 * so the build needs no copy step; the logo and the fonts (Inter, Inter Tight
 * and JetBrains Mono as on flowplan.org and in flowplan-admin, SIL Open Font
 * License 1.1, see assets/fonts/LICENSE-*.txt) are read
 * once from assets/ next to src/ or dist/. Nothing is loaded from third
 * parties (CSP: 'self' only). Every URL carries a content hash (?v=…), so a
 * matching request is cached for a year as immutable.
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { UI_CSS } from "./assets-ui.ts";

export const ASSET_PREFIX = "/admin/assets/";
const IMMUTABLE = "public, max-age=31536000, immutable";

/** assets/ of the repository: ../../assets from src/admin, ../../../assets from dist/src/admin. */
function assetDir(): string | null {
  for (const rel of ["../../assets/", "../../../assets/"]) {
    const dir = fileURLToPath(new URL(rel, import.meta.url));
    if (existsSync(`${dir}fonts`)) return dir;
  }
  return null;
}

interface Asset {
  body: string | Buffer;
  type: string;
  hash: string;
}

const hashOf = (b: string | Buffer) => createHash("sha256").update(b).digest("hex").slice(0, 12);

const FILES: Record<string, [file: string, type: string]> = {
  "icon.svg": ["icon.svg", "image/svg+xml"],
  "fonts/inter-latin.woff2": ["fonts/inter-latin-wght-normal.woff2", "font/woff2"],
  "fonts/inter-latin-ext.woff2": ["fonts/inter-latin-ext-wght-normal.woff2", "font/woff2"],
  "fonts/inter-tight-latin.woff2": ["fonts/inter-tight-latin-wght-normal.woff2", "font/woff2"],
  "fonts/inter-tight-latin-ext.woff2": [
    "fonts/inter-tight-latin-ext-wght-normal.woff2",
    "font/woff2",
  ],
  "fonts/jetbrains-mono-latin.woff2": [
    "fonts/jetbrains-mono-latin-wght-normal.woff2",
    "font/woff2",
  ],
  "fonts/jetbrains-mono-latin-ext.woff2": [
    "fonts/jetbrains-mono-latin-ext-wght-normal.woff2",
    "font/woff2",
  ],
};

const assets = new Map<string, Asset>();
const dir = assetDir();
for (const [name, [file, type]] of Object.entries(FILES)) {
  if (!dir || !existsSync(dir + file)) continue;
  const body = readFileSync(dir + file);
  assets.set(name, { body, type, hash: hashOf(body) });
}

/** URL of an asset with its content hash; null when the file is not installed. */
export function assetUrl(name: string): string | null {
  const a = assets.get(name);
  return a ? `${ASSET_PREFIX}${name}?v=${a.hash}` : null;
}

const LATIN =
  "U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD";
const LATIN_EXT =
  "U+0100-02BA,U+02BD-02C5,U+02C7-02CC,U+02CE-02D7,U+02DD-02FF,U+0304,U+0308,U+0329,U+1D00-1DBF,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF";

/** The fonts of flowplan.org and flowplan-admin, upright styles only (no italics are used). */
function fontFaces(): string {
  const faces: Array<[family: string, weight: string, base: string]> = [
    ["Inter", "100 900", "inter"],
    ["Inter Tight", "100 900", "inter-tight"],
    ["JetBrains Mono", "100 800", "jetbrains-mono"],
  ];
  let css = "";
  for (const [family, weight, base] of faces) {
    for (const [suffix, range] of [
      ["latin", LATIN],
      ["latin-ext", LATIN_EXT],
    ] as const) {
      const url = assetUrl(`fonts/${base}-${suffix}.woff2`);
      if (url) {
        css += `@font-face{font-family:"${family}";font-style:normal;font-display:swap;font-weight:${weight};src:url("${url}") format("woff2");unicode-range:${range}}\n`;
      }
    }
  }
  return css;
}

/** The font the first paint needs; preloaded by every page. */
export const PRELOAD_FONT = assetUrl("fonts/inter-latin.woff2");

/** The relay's own styles on top of flowplan-admin's UI: navigation, charts, sign-in, forms. */
const STYLES = `
/* ---------- Navigation (one level: the relay has six pages) ---------- */
.main-nav{padding:6px 10px 12px}
.sidebar-label{margin:12px 20px 4px;color:var(--muted);font-family:var(--font-mono);font-size:11px;font-weight:500;letter-spacing:.12em;text-transform:uppercase}
.nav-sec[aria-current="page"]{background:var(--card);color:var(--accent-strong);font-weight:600;box-shadow:inset 0 0 0 1px var(--border)}
.nav-sec[aria-current="page"] .icon{color:var(--blue)}
:root[data-theme="dark"] .nav-sec[aria-current="page"]{color:var(--blue)}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]) .nav-sec[aria-current="page"]{color:var(--blue)}}
.nav-sec .nav-dot{margin-left:auto}
.sidebar-foot{margin-top:auto}
form.sidebar-user{cursor:default}
form.sidebar-user:hover{background:none}
.topbar-tools .icon-button.phone-only{display:none}
.live-note .muted{color:var(--muted)}
.state-pill{display:inline-flex;align-items:center;gap:7px;font-weight:600;color:var(--text)}

/* ---------- Status and live values ---------- */
.ph-status .status-line+.status-line{margin-top:4px}
.st.state strong{font-weight:650}
.paused-notice{margin-bottom:18px}
.live-card .card-body{padding-top:4px}
.chart{position:relative}
.chart-axis{display:flex;justify-content:space-between;margin-top:6px;color:var(--chart-text);font-size:11px;font-variant-numeric:tabular-nums}
.chart-max{position:absolute;top:-2px;left:0;color:var(--chart-text);font-size:11px;font-variant-numeric:tabular-nums}
.live-toast{position:fixed;right:max(16px,env(safe-area-inset-right));bottom:max(16px,env(safe-area-inset-bottom));z-index:50;margin:0;padding:10px 14px;border:1px solid color-mix(in srgb,var(--err) 35%,var(--border));border-radius:14px;background:var(--card);color:var(--err);box-shadow:var(--shadow-pop);font-size:13px}
.mini-kv{display:flex;flex-wrap:wrap;gap:4px 18px;margin:14px 0 0;color:var(--secondary);font-size:13px}
.mini-kv strong{color:var(--text);font-variant-numeric:tabular-nums}
.signals{display:inline-flex;flex-wrap:wrap;gap:4px}
.reason-list{display:grid;gap:0;margin:0;padding:0;list-style:none;border-top:1px solid var(--border)}
.reason-list li{display:flex;align-items:center;gap:10px;min-height:48px;margin:0;padding:10px 20px;border-top:1px solid var(--border)}
.reason-list li:first-child{border-top:0}
.reason-list li>a{margin-left:auto}
.card.danger-zone{border-color:color-mix(in srgb,var(--err) 35%,var(--border))}
.card.danger-zone .card-head h2{color:var(--err)}

/* Sparklines: a line and a light wash (live chart of the overview). */
svg.spark{display:block;width:100%;height:32px;overflow:visible}
svg.spark.tall{height:170px}
svg.spark .line{fill:none;stroke:var(--chart-1);stroke-width:1.75;stroke-linejoin:round;stroke-linecap:round;vector-effect:non-scaling-stroke}
svg.spark .area{fill:var(--chart-1);fill-opacity:var(--chart-wash);stroke:none}
svg.spark .grid{stroke:var(--chart-grid);stroke-width:1;vector-effect:non-scaling-stroke}

/* ---------- Charts (server-rendered SVG) ---------- */
.card-tools{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;margin:0 0 14px}
.chart-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:26px 30px}
.chart-grid h3{margin:0 0 2px}
.chart-note{margin:0 0 10px;color:var(--muted);font-size:12.5px}
.chart-note .badge{margin-left:6px}
.tchart{margin:0;min-width:0}
.tchart-plot{display:grid;grid-template-columns:auto minmax(0,1fr);gap:8px;align-items:stretch}
.tchart-y{display:flex;flex-direction:column;justify-content:space-between;min-width:34px;margin:-7px 0;color:var(--chart-text);font-size:11px;line-height:14px;text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.tchart svg{display:block;width:100%;height:170px;overflow:visible}
.tchart .chart-axis{margin-left:42px}
.tchart .grid{stroke:var(--chart-grid);stroke-width:1;vector-effect:non-scaling-stroke}
.tchart .axis0{stroke:var(--chart-text);stroke-width:1;vector-effect:non-scaling-stroke;opacity:.6}
.tchart .ln{fill:none;stroke-width:1.9;stroke-linejoin:round;stroke-linecap:round;vector-effect:non-scaling-stroke}
.tchart .ln.dash{stroke-dasharray:5 4;stroke-width:1.5}
.tchart .dot{fill:none;stroke-width:6;stroke-linecap:round;vector-effect:non-scaling-stroke;width:auto;height:auto;border-radius:0;background:none;display:inline}
.tchart .hit{fill:transparent}
.tchart .hit:hover{fill:var(--chart-text);fill-opacity:.08}
.tchart-empty{display:grid;place-items:center;height:170px;border:1px dashed var(--hairline);border-radius:16px;color:var(--muted);font-size:13px;text-align:center;padding:0 16px}
.c1{--c:var(--chart-1)}.c2{--c:var(--chart-2)}.c3{--c:var(--chart-3)}.c4{--c:var(--chart-4)}.c5{--c:var(--chart-5)}.cother{--c:var(--chart-other)}.ccred{--c:var(--dot-err)}
.st-ok{--c:var(--chart-3)}.st-error{--c:var(--chart-2)}.st-rate_limited{--c:var(--chart-4)}.st-invalid{--c:var(--chart-5)}
.st-gone{--c:var(--chart-other)}.st-forbidden{--c:color-mix(in srgb,var(--chart-other) 45%,var(--bg))}
.tchart .ln,.tchart .dot{stroke:var(--c,var(--chart-1))}
.tchart .bar{fill:var(--c,var(--chart-1))}
.legend{display:flex;flex-wrap:wrap;gap:4px 16px;margin-top:10px;color:var(--secondary);font-size:12.5px}
.legend .key{display:inline-flex;align-items:center;gap:6px}
.legend .key::before{content:"";width:10px;height:10px;border-radius:3px;background:var(--c,var(--chart-1))}
.legend .key.dash::before{height:0;width:12px;border-top:2px dashed var(--c);border-radius:0;background:none}
.legend b{color:var(--text);font-weight:600;font-variant-numeric:tabular-nums}

/* ---------- Forms ---------- */
.field-row{display:flex;flex-wrap:wrap;align-items:flex-end;gap:12px 18px}
.field{display:grid;gap:4px;font-size:12.5px;color:var(--secondary)}
.field>span:first-child{font-weight:550}
.field-input{display:flex;align-items:center;gap:8px}
.field-input small{color:var(--muted);white-space:nowrap}
.field input[type=number]{width:120px}
.field.grow{flex:1 1 280px}.field.grow input,.field.grow select{width:100%}
.check{display:inline-flex;align-items:center;gap:9px;min-height:40px;color:var(--text);font-size:14px;font-weight:550;cursor:pointer}
.check input{width:18px;height:18px;min-height:0;margin:0;accent-color:var(--blue)}
.hint{margin:0;color:var(--secondary);font-size:13px}
.form-section.off .fs-rest{opacity:.55}
.actions{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin-top:18px}
.act-card .card-body{display:grid;gap:16px}
.act-card ul{margin:0}
.inline{display:inline}
.export-menu{position:relative}
.export-menu>summary{gap:6px;list-style:none}
.export-menu>summary::-webkit-details-marker{display:none}
.export-menu[open]>summary{background:var(--hover)}
.menu-list{display:grid;gap:2px;margin:0 -6px}
.menu-item{display:flex;align-items:center;gap:10px;width:100%;min-height:38px;padding:8px 10px;border:0;border-radius:8px;background:none;color:var(--text)!important;font:inherit;font-size:13.5px;text-align:left;text-decoration:none;cursor:pointer}
.menu-item:hover,.menu-item:focus-visible{background:var(--hover);text-decoration:none}
.menu-item.danger{color:var(--danger)!important}
.menu-item .icon{color:var(--muted)}
.row-menu>summary.icon-button{width:34px;height:34px;margin:-6px 0}
.row-menu .menu-panel{width:min(260px,calc(100vw - 32px))}
details[open]>summary[data-tip]::after{display:none}
.dl-table td:last-child .export-menu{display:inline-block}
.dl-actions{width:1%;white-space:nowrap;text-align:right}
.dl-card-actions{flex:none;margin-left:4px}
.card-intro{padding-top:16px}
.pager{display:flex;justify-content:flex-end;padding:12px 20px;border-top:1px solid var(--border)}

/* ---------- Sign-in and message pages (flowplan-admin's sign-in) ---------- */
.login{display:flex;flex-direction:column;align-items:center;min-height:100dvh;padding:38px;
background:radial-gradient(60rem 30rem at 85% -10%,var(--blue-light),transparent 70%),var(--surface)}
.login-brand{align-self:flex-start;display:flex;align-items:center;gap:10px;color:var(--text)!important;font-family:var(--font-display);font-size:23px;font-weight:650;letter-spacing:-.035em}
.login-brand:hover{text-decoration:none}
.login-brand .muted{font-weight:500;letter-spacing:-.01em}
.login-card{width:440px;max-width:100%;margin:auto;padding:45px 40px;border:1px solid var(--border);border-radius:22px;background:var(--card);text-align:center;box-shadow:0 10px 60px #273e6207}
.login-card.wide{width:600px;text-align:left}
.login-mark{display:flex;justify-content:center;margin:0 auto 24px}
.login-card.wide .login-mark{justify-content:flex-start}
.login-card .eyebrow{margin-bottom:10px}
.login-card h1{margin:0 0 17px;font-family:var(--font-display);font-size:36px;font-weight:650;letter-spacing:-.025em;line-height:1.08}
.login-card>p,.login-card li{color:var(--secondary);line-height:1.7}
.login-card>p{margin-bottom:24px}
.login-card .callout{text-align:left}
.login-card .fine{margin:22px 0 0}
.notice{color:var(--err)}

@media (max-width:1180px){.chart-grid{grid-template-columns:minmax(0,1fr)}}
@media (max-width:767px){
.topbar-tools .icon-button.phone-only{display:inline-grid}
.tchart svg{height:150px}
svg.spark.tall{height:130px}
.reason-list li{padding:10px 16px;flex-wrap:wrap}
.topbar .live-note.static{display:none}
.row-menu .menu-panel{width:auto}
.save-bar .save-note{display:none}
.dl-card-head{flex-wrap:wrap;row-gap:6px}
.dl-card-head>.dot{order:0}.dl-card-title{order:1;flex:1 1 calc(100% - 80px)}
.dl-card-actions{order:2}.dl-card-status{order:3;margin-left:0}
.dl-card-head>.dot+.dl-card-title~.dl-card-status{margin-left:17px}
.row-menu>summary.icon-button{width:44px;height:44px;margin:-8px -10px -8px 0}
.field input[type=number]{width:100%}
.field-row>.field{flex:1 1 calc(50% - 18px)}
.pager{padding:12px 16px}
.login{padding:max(28px,env(safe-area-inset-top)) 16px max(24px,env(safe-area-inset-bottom))}
.login-brand{align-self:center;margin-bottom:22px}
.login-card{margin:0 auto auto;padding:32px 22px}
.login-card h1{font-size:32px}
}
@media (prefers-reduced-motion:reduce){.live-note[data-state="live"]::before,.badge.running::before,.sk{animation:none}}
`;

export const ADMIN_CSS = fontFaces() + UI_CSS + STYLES;

/**
 * The page script: live values (polls the page's JSON every 5 s), filters
 * that apply on change, folded cards and scrolling tab rows. No innerHTML,
 * no eval; values are set as text.
 */
export const ADMIN_JS = `"use strict";
(function () {
  // ---- filters: submit on change (not inside the phone's bottom sheet) ----
  function isOpenPopover(el) { try { return el.matches(":popover-open"); } catch (x) { return false; } }
  document.addEventListener("change", function (e) {
    var el = e.target;
    if (el && el.form && el.form.hasAttribute("data-autosubmit") && !isOpenPopover(el.form)) {
      if (el.form.requestSubmit) el.form.requestSubmit(); else el.form.submit();
    }
  });

  // ---- folds (data-fold): folded on a phone unless the address points at them ----
  var phone = !!(window.matchMedia && matchMedia("(max-width: 480px)").matches);
  document.querySelectorAll("details[data-fold]").forEach(function (d) {
    if (phone && location.hash !== "#" + d.id) d.open = false;
  });

  // ---- scrolling tab rows (data-scroll-hints): fades and arrows ----
  function hint(nav) {
    var t = nav.querySelector(".tabs-track");
    if (!t) return;
    var more = [];
    if (t.scrollLeft > 2) more.push("left");
    if (t.scrollLeft + t.clientWidth < t.scrollWidth - 2) more.push("right");
    nav.setAttribute("data-more", more.join(" "));
  }
  document.querySelectorAll("[data-scroll-hints]").forEach(function (nav) {
    var t = nav.querySelector(".tabs-track"), cur = t && t.querySelector("[aria-current]");
    if (!t) return;
    if (cur) t.scrollLeft = Math.max(0, cur.offsetLeft - t.offsetLeft - (t.clientWidth - cur.offsetWidth) / 2);
    hint(nav);
    t.addEventListener("scroll", function () { hint(nav); }, { passive: true });
  });
  addEventListener("resize", function () { document.querySelectorAll("[data-scroll-hints]").forEach(hint); });
  document.addEventListener("click", function (e) {
    var b = e.target && e.target.closest ? e.target.closest("[data-scroll-by]") : null;
    if (!b) return;
    var t = b.parentNode.querySelector(".tabs-track");
    if (t) t.scrollBy({ left: Number(b.getAttribute("data-scroll-by")) * t.clientWidth * 0.7, behavior: "smooth" });
  });
  // An open menu closes when another one opens or on Escape.
  document.addEventListener("toggle", function (e) {
    var d = e.target;
    if (!d || !d.classList || !d.classList.contains("export-menu") || !d.open) return;
    document.querySelectorAll("details.export-menu[open]").forEach(function (o) { if (o !== d) o.open = false; });
  }, true);
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") document.querySelectorAll("details.export-menu[open]").forEach(function (o) { o.open = false; });
  });

  // ---- live values ----
  var main = document.querySelector("main[data-api]");
  if (!main) return;
  var api = main.getAttribute("data-api");
  var status = document.getElementById("live-status");
  var stopped = false;

  function get(o, path) {
    var parts = path.split(".");
    for (var i = 0; i < parts.length; i++) {
      if (o === null || o === undefined) return undefined;
      o = o[parts[i]];
    }
    return o;
  }
  function sum(o) { var s = 0; for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) s += o[k]; return s; }
  function num(n) { return (n || 0).toLocaleString("en-US"); }
  function ago(sec, nowMs) {
    if (!sec) return "never";
    var s = Math.max(0, Math.floor(nowMs / 1000 - sec));
    if (s < 60) return "just now";
    if (s < 3600) return Math.floor(s / 60) + " min ago";
    if (s < 86400) return Math.floor(s / 3600) + " h ago";
    return Math.floor(s / 86400) + " d ago";
  }
  function dur(s) {
    var d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    if (d > 0) return d + "d " + h + "h";
    if (h > 0) return h + "h " + m + "m";
    return m + "m";
  }
  function pct(part, total) {
    if (!total) return "\\u2013";
    var p = (part / total) * 100;
    return (p < 10 ? p.toFixed(1) : Math.round(p)) + "%";
  }
  var computed = {
    "@msgHour": function (d) { return num(sum(get(d, "messages.lastHour") || {})); },
    "@errHour": function (d) { var h = get(d, "messages.lastHour") || {}; return pct(h.error || 0, sum(h)); }
  };
  function setSpark(svg, values) {
    var line = svg.querySelector(".line");
    if (!line || !values || !values.length) return;
    var w = 120, h = 28, max = Math.max.apply(null, [1].concat(values)), n = Math.max(1, values.length - 1);
    var pts = values.map(function (v, i) {
      return ((i / n) * w).toFixed(1) + "," + (h - 1 - (v / max) * (h - 3)).toFixed(1);
    }).join(" ");
    line.setAttribute("points", pts);
    var area = svg.querySelector(".area");
    if (area) area.setAttribute("points", "0," + h + " " + pts + " " + w + "," + h);
    var label = svg.getAttribute("data-max") ? document.getElementById(svg.getAttribute("data-max")) : null;
    if (label) label.textContent = num(Math.max.apply(null, [0].concat(values)));
  }
  function update(d) {
    var now = d.generatedAt || Date.now();
    document.querySelectorAll("[data-k]").forEach(function (n) {
      var key = n.getAttribute("data-k");
      if (computed[key]) { n.textContent = computed[key](d); return; }
      var v = get(d, key), f = n.getAttribute("data-fmt");
      if (v === undefined) return;
      if (f === "num") n.textContent = num(v);
      else if (f === "dur") n.textContent = dur(v);
      else if (f === "agoms") n.textContent = v ? ago(v / 1000, now) : "never";
      else if (f === "clock") n.textContent = new Date(v).toISOString().slice(11, 19) + " UTC";
      else n.textContent = v === null ? "" : String(v);
    });
    document.querySelectorAll("[data-tone-k]").forEach(function (n) {
      var v = get(d, n.getAttribute("data-tone-k"));
      if (typeof v === "string") n.className = (n.getAttribute("data-tone-base") || "dot") + " " + v;
    });
    document.querySelectorAll("svg[data-s]").forEach(function (s) { setSpark(s, get(d, s.getAttribute("data-s"))); });
    var banner = document.getElementById("paused-banner");
    if (banner && "paused" in d) banner.hidden = !d.paused;
  }
  var live = document.getElementById("live-note");
  function show(msg) {
    if (status) { status.textContent = msg; status.hidden = !msg; }
    if (live) {
      live.setAttribute("data-state", stopped ? "paused" : msg ? "offline" : "live");
      var label = live.querySelector("span");
      if (label) label.textContent = stopped ? "Stopped" : msg ? "Offline" : "Live";
    }
  }
  function poll() {
    if (stopped || document.hidden) return;
    fetch(api, { credentials: "same-origin", headers: { accept: "application/json" }, cache: "no-store" })
      .then(function (r) {
        if (r.status === 401 || r.status === 403 || r.status === 404) {
          stopped = true;
          show("Session expired. Reload the page to sign in again.");
          return null;
        }
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then(function (d) { if (d) { update(d); show(""); } })
      .catch(function () { show("Connection lost, retrying\\u2026"); });
  }
  setInterval(poll, 5000);
  document.addEventListener("visibilitychange", function () { if (!document.hidden) poll(); });
})();
`;

assets.set("admin.css", {
  body: ADMIN_CSS,
  type: "text/css; charset=utf-8",
  hash: hashOf(ADMIN_CSS),
});
assets.set("admin.js", {
  body: ADMIN_JS,
  type: "text/javascript; charset=utf-8",
  hash: hashOf(ADMIN_JS),
});

export interface AssetResponse {
  status: number;
  body: string | Buffer;
  headers: Record<string, string>;
}

/**
 * GET/HEAD of /admin/assets/<name>: immutable for a year when ?v= names the
 * current content, otherwise revalidated on every use. Unknown names: null.
 */
export function serveAsset(pathname: string, version: string | null): AssetResponse | null {
  if (!pathname.startsWith(ASSET_PREFIX)) return null;
  const a = assets.get(pathname.slice(ASSET_PREFIX.length));
  if (!a) return null;
  return {
    status: 200,
    body: a.body,
    headers: {
      "content-type": a.type,
      "cache-control": version === a.hash ? IMMUTABLE : "no-cache",
      etag: `"${a.hash}"`,
    },
  };
}
