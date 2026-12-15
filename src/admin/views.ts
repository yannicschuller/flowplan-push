import {
  type DeviceHistory,
  type NotableInstance,
  PLATFORM_LABEL,
  PROVIDER_LABEL,
  PROVIDERS,
  RANGE_KEYS,
  type RangeKey,
} from "../analytics.ts";
import type { CredentialCheck } from "../push/types.ts";
import {
  ALERT_DEFAULTS,
  NOTABLE_DEFAULTS,
  NOTABLE_PREFIX,
  REPORT_FREQUENCIES,
  WEBHOOK_FORMATS,
} from "../settings.ts";
import { CREDENTIAL_REASONS, MESSAGE_STATUSES } from "../stats.ts";
import type { AuditEntry, AuditFilter } from "./actions.ts";
import { assetUrl, PRELOAD_FONT } from "./assets.ts";
import type { AuthzDiagnostics } from "./authz.ts";
import { barChart, fmtValue, lineChart } from "./charts.ts";
import {
  fmtAgo,
  fmtDuration,
  fmtNum,
  fmtPct,
  fmtTime,
  html,
  type SafeHtml,
  sparkline,
} from "./html.ts";
import { brandMark, type IconName, icon } from "./icons.ts";
import type { AdminSession } from "./sessions.ts";
import { providerFailing, type RelayStatus } from "./status.ts";
import type {
  AlertsView,
  DeliveryView,
  InstanceDetail,
  InstanceFilter,
  InstanceHistory,
  InstanceRow,
  ProtectionView,
  Summary,
} from "./summary.ts";
import {
  badge,
  card,
  dataList,
  empty,
  filterBar,
  formSection,
  moreLink,
  notice,
  pageHeader,
  type Row,
  saveBar,
  searchField,
  segmented,
  selectField,
  type Tone,
  tabs,
} from "./ui.ts";

/**
 * The admin pages in flowplan-admin's design (docs/ui.md there): a page
 * header with one status line and the main action, the one main list, the
 * rest folded or in tabs. Server-rendered, English only, no inline styles or
 * scripts (CSP), every value escaped by `html`.
 */

const ASSET_CSS = assetUrl("admin.css") ?? "/admin/assets/admin.css";
const ASSET_JS = assetUrl("admin.js") ?? "/admin/assets/admin.js";
const ICON = assetUrl("icon.svg");

type Crumb = [label: string, href?: string];

export type NavKey = "overview" | "delivery" | "instances" | "protection" | "alerts" | "audit";

/** What every signed-in page shows besides its content: the overall state and the pause. */
export interface Shell {
  status: RelayStatus;
  paused: { since: number; by: string; reason: string } | null;
  /** Result of the administrator's last action (after its redirect). */
  done?: { id: number; text: string };
}

interface PageOpts {
  title: string;
  session?: AdminSession | null;
  shell?: Shell;
  /** JSON endpoint the client script polls for live values. */
  api?: string;
  nav?: NavKey;
  /** Trail in the top bar (signed-in pages). */
  crumbs?: Crumb[];
  /** Extra <head> markup (meta refresh on the post-login page). */
  head?: SafeHtml;
}

const NAV: Array<{ key: NavKey; href: string; icon: IconName; label: string; short: string }> = [
  { key: "overview", href: "/admin", icon: "squaresFour", label: "Overview", short: "Overview" },
  {
    key: "delivery",
    href: "/admin/delivery",
    icon: "paperPlaneTilt",
    label: "Delivery",
    short: "Delivery",
  },
  {
    key: "instances",
    href: "/admin/instances",
    icon: "globe",
    label: "Instances",
    short: "Instances",
  },
  {
    key: "protection",
    href: "/admin/protection",
    icon: "shieldCheck",
    label: "Protection",
    short: "Protect",
  },
  { key: "alerts", href: "/admin/alerts", icon: "bell", label: "Alerts", short: "Alerts" },
  {
    key: "audit",
    href: "/admin/audit",
    icon: "clockCounterClockwise",
    label: "Audit log",
    short: "Audit",
  },
];

function htmlDocument(o: PageOpts, body: SafeHtml): string {
  return html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<title>${o.title} · Flowplan push relay</title>
${ICON ? html`<link rel="icon" href="${ICON}" type="image/svg+xml">` : ""}
${PRELOAD_FONT ? html`<link rel="preload" href="${PRELOAD_FONT}" as="font" type="font/woff2" crossorigin>` : ""}
<link rel="stylesheet" href="${ASSET_CSS}">
${o.head ?? ""}
<script src="${ASSET_JS}" defer></script>
</head>
${body}
</html>`.value;
}

function initial(s: AdminSession): string {
  const who = s.email ?? s.name ?? s.sub;
  return (who.match(/[\p{L}\p{N}]/u)?.[0] ?? "?").toUpperCase();
}

function csrfField(s: AdminSession): SafeHtml {
  return html`<input type="hidden" name="csrf" value="${s.csrf}">`;
}

/** The red notice on every page while sending is paused. */
function pausedNotice(p: Shell["paused"], hiddenUnlessPaused = false): SafeHtml {
  if (!p && !hiddenUnlessPaused) return html``;
  return html`<div id="paused-banner" class="callout error paused-notice" role="alert"${p ? "" : html` hidden`}>${icon("pauseCircle", 18)}<span><strong>Sending is paused.</strong> Every <code>POST /v1/send</code> answers <code>503 relay_paused</code> since ${p ? fmtTime(p.since) : "now"}, by <span data-k="paused.by">${p?.by ?? ""}</span>: <span data-k="paused.reason">${p?.reason ?? ""}</span>. ${moreLink("Resume sending", "/admin/act?action=resume_sending")}</span></div>`;
}

/** Signed-in pages: flowplan-admin's shell (sidebar, top bar, bottom bar on phones). */
export function page(o: PageOpts, body: SafeHtml): string {
  const s = o.session;
  if (!s) return entryPage(o, body);
  const who = s.email ?? s.name ?? s.sub;
  const crumbs: Crumb[] = o.crumbs ?? [[o.title]];
  const st = o.shell?.status;
  const signOut = (cls: string) =>
    html`<form method="post" action="/admin/logout" class="inline">${csrfField(s)}<button type="submit" class="icon-button${cls}" aria-label="Sign out" data-tip="Sign out">${icon("signOut", 18)}</button></form>`;
  return htmlDocument(
    o,
    html`<body>
<a class="skip" href="#main">Skip to content</a>
<div class="app">
<aside class="sidebar">
  <div class="sidebar-top"><a class="brand" href="/admin" aria-label="Flowplan push relay, overview">${brandMark(28)}<span>flowplan</span><small>push</small></a></div>
  <div class="sidebar-scroll">
  <p class="sidebar-label" id="nav-label">Push relay</p>
  <nav class="main-nav" aria-labelledby="nav-label">${NAV.map(
    (n) =>
      html`<a class="nav-sec" href="${n.href}"${o.nav === n.key ? html` aria-current="page"` : ""}>${icon(n.icon, 18)}${n.label}${
        n.key === "overview" && st && st.tone !== "ok"
          ? html`<span class="nav-dot ${st.tone === "error" ? "error" : "warn"}" title="${st.label}"></span>`
          : ""
      }</a>`,
  )}</nav>
  </div>
  <form method="post" action="/admin/logout" class="sidebar-user">
    ${csrfField(s)}
    <span class="avatar" aria-hidden="true">${initial(s)}</span>
    <span class="who" title="${s.sub}"><strong>${who}</strong><small>Relay administrator</small></span>
    <button type="submit" class="icon-button" aria-label="Sign out" data-tip="Sign out">${icon("signOut", 18)}</button>
  </form>
</aside>
<div class="content">
  <header class="topbar">
    <a class="mobile-brand" href="/admin">${brandMark(26)}<span>${o.nav ? (NAV.find((n) => n.key === o.nav)?.label ?? "Push relay") : "Push relay"}</span></a>
    <nav class="breadcrumb" aria-label="Breadcrumb"><a href="/admin">Push relay</a>${crumbs.map(
      ([label, href], i) =>
        html`<span class="sep" aria-hidden="true">/</span>${
          i === crumbs.length - 1
            ? html`<span aria-current="page">${label}</span>`
            : html`<a href="${href ?? "/admin"}">${label}</a>`
        }`,
    )}</nav>
    <div class="topbar-tools">
      ${o.api ? html`<span class="live-note" id="live-note" data-state="live" title="Live values refresh every 5 s"><span>Live</span></span>` : html`<span class="live-note static"><span>Every action is audited</span></span>`}
      ${signOut(" phone-only")}
    </div>
  </header>
  <main id="main" class="page"${o.api ? html` data-api="${o.api}"` : ""}>
<p id="live-status" class="live-toast" role="status" hidden></p>
${pausedNotice(o.shell?.paused ?? null, o.nav === "overview")}
${o.shell?.done ? notice("ok", html`Done (audit #${o.shell.done.id}): ${o.shell.done.text}`) : ""}
${body}
  </main>
</div>
<nav class="bottom-bar" aria-label="Pages">${NAV.map(
      (n) =>
        html`<a class="bottom-tab" href="${n.href}"${o.nav === n.key ? html` aria-current="page"` : ""}><span class="bottom-icon">${icon(n.icon, 20)}${
          n.key === "overview" && st && st.tone !== "ok"
            ? html`<span class="bottom-badge${st.tone === "error" ? "" : " warn"}" aria-label="${st.label}">!</span>`
            : ""
        }</span><span>${n.short}</span></a>`,
    )}</nav>
</div>
</body>`,
  );
}

/** Signed-out pages: flowplan-admin's sign-in screen (brand top left, one centred card). */
function entryPage(o: PageOpts, card: SafeHtml, wide = false): string {
  return htmlDocument(
    o,
    html`<body>
<main class="login" id="main">
  <a class="login-brand" href="/admin">${brandMark(32)}flowplan <span class="muted">· push relay</span></a>
  <section class="login-card${wide ? " wide" : ""}">
    <div class="login-mark">${brandMark(48)}</div>
${card}
  </section>
</main>
</body>`,
  );
}

export function loginPage(issuerHost: string, notice?: string): string {
  return entryPage(
    { title: "Sign in" },
    html`<p class="eyebrow">Flowplan push relay</p><h1>Push relay<br>administration</h1>
  <p>Deliveries, instances and abuse controls of this relay. Sign in with your organisation's identity provider (${issuerHost}).</p>
  ${notice ? html`<p class="callout error" role="alert">${icon("warningCircleBold", 18)}<span class="notice">${notice}</span></p>` : ""}
  <a class="button primary wide" href="/admin/login">${icon("signIn", 17)}Sign in with SSO</a>
  <p class="fine">Access is limited to configured administrators. Every action is audited.</p>`,
  );
}

export function messagePage(title: string, message: string, linkText = "Back"): string {
  return entryPage(
    { title },
    html`<h1>${title}</h1>
  <p>${message}</p>
  <a class="button wide" href="/admin">${linkText}</a>`,
  );
}

/**
 * Signed in at the provider, but no admin rule matched: shows what the
 * provider sent about this person (their own data only), so the ADMIN_*
 * variables can be set to match.
 */
export function deniedPage(d: AuthzDiagnostics, groupsConfigured: boolean): string {
  const groups = !d.groupsPresent
    ? html`<p>The token has no <code>${d.groupsClaim}</code> claim.${
        groupsConfigured
          ? html` Many providers only send groups for the <code>groups</code> scope (add it to <code>ADMIN_OIDC_SCOPES</code>) or need a groups mapper; Keycloak and Zitadel may use another claim name (<code>ADMIN_GROUPS_CLAIM</code>).`
          : ""
      }</p>`
    : d.groups.length === 0
      ? html`<p>The <code>${d.groupsClaim}</code> claim is empty.</p>`
      : html`<p>Groups in <code>${d.groupsClaim}</code>:</p><ul>${d.groups.map((g) => html`<li><code>${g}</code></li>`)}</ul>`;
  return entryPage(
    { title: "Not authorized" },
    html`<h1>Not authorized</h1>
  <p>Your account signed in successfully but is not an administrator of this relay. No admin rule matched what the identity provider sent:</p>
  <ul>
    <li>Subject (<code>ADMIN_SUBJECTS</code>): <code>${d.sub}</code></li>
    <li>E-mail (<code>ADMIN_EMAILS</code>): ${d.email ? html`<code>${d.email}</code>${d.emailVerified === false ? " – not verified, so it does not count" : ""}` : "none"}</li>
  </ul>
  ${groups}
  <p>Group names match regardless of case and of a leading slash.</p>
  <a class="button" href="/admin">Start again</a>`,
    true,
  );
}

/**
 * After the callback: a same-site navigation to /admin, so the SameSite=Strict
 * session cookie is sent (it is withheld on the cross-site redirect chain from the IdP).
 */
export function continuePage(): string {
  return entryPage(
    { title: "Signed in", head: html`<meta http-equiv="refresh" content="0;url=/admin">` },
    html`<h1>Signed in</h1>
  <p>Opening the dashboard …</p>
  <a class="button primary wide" href="/admin">Continue to the dashboard${icon("arrowRight", 17)}</a>`,
  );
}

// ---- small pieces ------------------------------------------------------------------

const STATUS_LABEL: Record<string, string> = {
  ok: "ok",
  gone: "gone",
  forbidden: "forbidden",
  invalid: "invalid",
  rate_limited: "rate limited",
  error: "error",
};

/** Badge tone of a delivery result. */
const STATUS_TONE: Record<string, Tone> = {
  ok: "ok",
  gone: "",
  forbidden: "",
  invalid: "warn",
  rate_limited: "warn",
  error: "error",
};

const NOTABLE_LABEL: Record<NotableInstance["kind"], [string, Tone]> = {
  errors: ["high error rate", "error"],
  jump: ["volume jump", "warn"],
  silent: ["silent", ""],
};

const STATE_DOT: Record<RelayStatus["tone"], Tone> = { ok: "ok", warn: "warn", error: "error" };

interface StItem {
  tone: Tone;
  value?: string | SafeHtml;
  text: string | SafeHtml;
  href?: string;
  /** data-k of the value (live update). */
  k?: string;
  fmt?: string;
  /** data-tone-k of the dot (live update of its tone). */
  toneK?: string;
  title?: string;
}

/** One status line (flowplan-admin's statusLine) whose values can update live. */
function statusLine(items: StItem[], label?: string): SafeHtml {
  return html`<p class="status-line"${label ? html` aria-label="${label}"` : ""}>${items.map(
    (i) => {
      const inner = html`<span class="dot ${i.tone}" aria-hidden="true"${i.toneK ? html` data-tone-k="${i.toneK}"` : ""}></span>${
        i.value !== undefined && i.value !== ""
          ? html`<strong${i.k ? html` data-k="${i.k}"` : ""}${i.fmt ? html` data-fmt="${i.fmt}"` : ""}>${i.value}</strong> `
          : ""
      }${i.text}`;
      const t = i.title ? html` title="${i.title}"` : "";
      return i.href
        ? html`<a class="st ${i.tone}" href="${i.href}"${t}>${inner}</a>`
        : html`<span class="st ${i.tone}"${t}>${inner}</span>`;
    },
  )}</p>`;
}

/** The overall state as the first item of a status line. */
function stateItem(st: RelayStatus, live = false): StItem {
  return {
    tone: STATE_DOT[st.tone],
    value: st.label,
    text: "",
    href: st.tone === "ok" ? undefined : "/admin#attention",
    k: live ? "status.label" : undefined,
    toneK: live ? "status.tone" : undefined,
  };
}

function rateTone(r: number | null): Tone {
  if (r === null) return "neutral";
  return r >= 98 ? "ok" : r >= 90 ? "warn" : "error";
}

function fmtRate(r: number | null): string {
  return r === null ? "–" : fmtValue(r, "pct");
}

function instanceLink(origin: string): SafeHtml {
  return html`<a href="/admin/instance?origin=${encodeURIComponent(origin)}">${origin}</a>`;
}

/** Link to the focused form of an action (GET; the action itself is a confirmed POST). */
function actHref(action: string, fields: Record<string, string> = {}, back?: string): string {
  const q = new URLSearchParams({ action, ...fields });
  if (back) q.set("back", back);
  return `/admin/act?${q.toString()}`;
}

/** The small menu of a row: open, block or unblock, delete registrations. */
function instanceMenu(r: { instance: string; blocked: unknown; devices: number }, back: string) {
  return html`<details class="export-menu row-menu end"><summary class="icon-button" aria-label="Actions for ${r.instance}" data-tip="Actions">${icon("dotsThree", 20)}</summary><div class="menu-panel"><span class="grabber" aria-hidden="true"></span><p class="menu-title break">${r.instance}</p><div class="menu-list">
  <a class="menu-item" href="/admin/instance?origin=${encodeURIComponent(r.instance)}">${icon("arrowRight", 15)}Open details</a>
  ${
    r.blocked
      ? html`<a class="menu-item" href="${actHref("unblock_instance", { origin: r.instance }, back)}">${icon("playCircle", 15)}Unblock …</a>`
      : html`<a class="menu-item danger" href="${actHref("block_instance", { origin: r.instance }, back)}">${icon("prohibit", 15)}Block …</a>`
  }
  ${r.devices > 0 ? html`<a class="menu-item danger" href="${actHref("delete_instance", { origin: r.instance }, back)}">${icon("trash", 15)}Delete ${fmtNum(r.devices)} registrations …</a>` : ""}
</div></div></details>`;
}

function kvList(obj: Record<string, number>, none = "none"): SafeHtml {
  const entries = Object.entries(obj).sort((a, b) => b[1] - a[1]);
  if (!entries.length) return html`<p class="muted small">${none}</p>`;
  return html`<dl class="kv">${entries.map(([k, v]) => html`<dt>${k}</dt><dd>${fmtNum(v)}</dd>`)}</dl>`;
}

function sum(r: Record<string, number>): number {
  return Object.values(r).reduce((a, b) => a + b, 0);
}

function auditList(entries: AuditEntry[], withIp: boolean, emptyText: string): SafeHtml {
  return dataList({
    label: "Audit log",
    titleLabel: "Action",
    columns: [
      { key: "when", label: "When" },
      { key: "who", label: "Who" },
      { key: "reason", label: "Reason" },
      ...(withIp
        ? [
            { key: "ip", label: "IP", card: "more" as const, cls: "mono" },
            { key: "details", label: "Details", card: "more" as const, cls: "mono small break" },
          ]
        : []),
    ],
    rows: entries.map(
      (e): Row => ({
        key: String(e.id),
        title: html`<span class="tag">${e.action}</span>`,
        sub: e.target ? html`<span class="mono break">${e.target}</span>` : "",
        cells: {
          when: html`<span class="nowrap">${fmtTime(e.at)}</span>`,
          who: e.actor,
          reason: e.reason ?? "",
          ip: e.ip ?? "",
          details: e.details ? JSON.stringify(e.details) : "",
        },
      }),
    ),
    empty: html`<div class="card-body">${empty("No entries", emptyText, "clockCounterClockwise")}</div>`,
  });
}

// ---- overview ---------------------------------------------------------------------

export function overviewPage(s: AdminSession, d: Summary, done?: { id: number; text: string }) {
  const now = d.generatedAt;
  const m = d.messages;
  const hourTotal = sum(m.lastHour);
  const shell: Shell = { status: d.status, paused: d.paused, done };
  const prov = (key: "apns" | "fcm"): StItem => {
    const p = d.providers[key];
    const name = key === "apns" ? "APNs" : "FCM";
    if (!p.configured) return { tone: "neutral", text: `${name} not configured` };
    return providerFailing(p)
      ? { tone: "error", value: name, text: "failing", href: "/admin/delivery" }
      : {
          tone: "ok",
          value: name,
          text: p.lastOkAt ? "delivering" : "idle",
          href: "/admin/delivery",
        };
  };
  const failing = d.notable.filter((n) => n.kind !== "silent").length;
  const primary = d.paused
    ? html`<a class="button primary" href="/admin/act?action=resume_sending">${icon("playCircle", 16)}Resume sending …</a>`
    : html`<a class="button primary danger" href="/admin/act?action=pause_sending">${icon("pauseCircle", 16)}Pause all sending …</a>`;
  const reasons = d.status.reasons;
  return page(
    {
      title: "Overview",
      session: s,
      shell,
      api: "/admin/api/summary",
      nav: "overview",
      crumbs: [["Overview"]],
    },
    html`${pageHeader({
      eyebrow: "Push relay",
      title: "Overview",
      status: statusLine(
        [
          stateItem(d.status, true),
          ...(d.paused ? [] : [{ tone: "ok" as Tone, text: "Sending active" }]),
          prov("apns"),
          prov("fcm"),
          {
            tone: rateTone(d.deliveryRate24h),
            value: fmtRate(d.deliveryRate24h),
            text: "delivered (24 h)",
            href: "/admin/delivery",
          },
          {
            tone: "neutral",
            value: fmtNum(d.devices.total),
            text: html`devices · +${fmtNum(d.devices.new24h)} in 24 h`,
            k: "devices.total",
            fmt: "num",
          },
          {
            tone: failing ? "warn" : "neutral",
            value: fmtNum(d.devices.instances),
            text: d.notable.length ? `instances · ${d.notable.length} notable` : "instances",
            href: d.notable.length ? "/admin/instances?status=notable" : "/admin/instances",
          },
        ],
        "State of the relay",
      ),
      primary,
    })}
${card({
  id: "attention",
  title: reasons.length ? "Needs attention" : "Attention",
  icon: "warningCircle",
  description: reasons.length
    ? "What keeps the relay from “All fine”, most important first."
    : undefined,
  extra: reasons.length
    ? badge(String(reasons.length), d.status.tone === "error" ? "error" : "warn")
    : "",
  body: reasons.length
    ? html`<ul class="reason-list">${reasons.map(
        (r) =>
          html`<li><span class="dot ${STATE_DOT[r.tone]}" aria-hidden="true"></span><span>${r.text}</span>${moreLink("Open", r.href)}</li>`,
      )}</ul>${
        d.notable.length
          ? dataList({
              label: "Notable instances",
              titleLabel: "Instance",
              statusLabel: "Why",
              columns: [{ key: "what", label: "What" }],
              rows: d.notable.slice(0, 10).map((n) => ({
                key: `${n.kind}:${n.instance}`,
                title: instanceLink(n.instance),
                status: badge(NOTABLE_LABEL[n.kind][0], NOTABLE_LABEL[n.kind][1]),
                cells: { what: n.detail },
                actions: instanceMenu(
                  {
                    instance: n.instance,
                    blocked: d.blocked.some((b) => b.origin === n.instance),
                    devices: 0,
                  },
                  "/admin",
                ),
              })),
            })
          : ""
      }${d.notable.length > 10 ? html`<div class="pager">${moreLink(`All ${d.notable.length} notable instances`, "/admin/instances?status=notable")}</div>` : ""}`
    : html`<div class="card-body"><p class="all-clear">${icon("checkCircle", 18)}<strong>All fine.</strong><span>No alert is active, both providers answer and no instance crosses a threshold.</span></p></div>`,
})}
${card({
  cls: "live-card",
  title: "Messages per minute",
  icon: "chartBar",
  description: "Last 60 minutes, all instances and results.",
  extra: html`<span class="muted small">max <span id="max-msg">${fmtNum(Math.max(0, ...m.perMinute))}</span>/min</span>`,
  body: html`<div class="card-body"><div class="chart">
    ${sparkline(m.perMinute, "s-all", "messages per minute, last 60 minutes", "messages.perMinute", { tall: true, maxId: "max-msg" })}
    <div class="chart-axis" aria-hidden="true"><span>60 min ago</span><span>30 min</span><span>now</span></div>
  </div>
  <p class="mini-kv"><span><strong data-k="@msgHour">${fmtNum(hourTotal)}</strong> messages in the last hour</span><span><strong data-k="@errHour">${fmtPct(m.lastHour.error ?? 0, hourTotal)}</strong> errors</span><span><strong data-k="registrations.lastHour" data-fmt="num">${fmtNum(d.registrations.lastHour)}</strong> registrations</span><span>v${d.version}${d.commit ? html` · <span class="mono">${d.commit.slice(0, 12)}</span>` : ""} · up <span data-k="uptimeSeconds" data-fmt="dur">${fmtDuration(d.uptimeSeconds)}</span></span></p></div>`,
})}
${card({
  id: "recent-actions",
  title: "Recent admin actions",
  icon: "clockCounterClockwise",
  fold: "closed",
  extra: moreLink("Audit log", "/admin/audit"),
  body: auditList(d.audit.slice(0, 5), false, "Sign-ins, sign-outs and every action appear here."),
})}
<p class="fine">Live values refresh every 5 s. Updated <span data-k="generatedAt" data-fmt="clock">${new Date(now).toISOString().slice(11, 19)} UTC</span>.</p>`,
  );
}

// ---- delivery ---------------------------------------------------------------------

const PROVIDER_NAME = { apns: "APNs (iOS)", fcm: "FCM (Android)" } as const;
const STATUS_CLS: Record<string, string> = Object.fromEntries(
  MESSAGE_STATUSES.map((st) => [st, `st-${st}`]),
);
const PROVIDER_CLS: Record<string, string> = {
  apns: "c1",
  fcm: "c3",
  "apns:p50": "c1",
  "apns:p95": "c1 dash",
  "fcm:p50": "c3",
  "fcm:p95": "c3 dash",
};
const PLATFORM_CLS: Record<string, string> = {
  ios: "c1",
  "ios-liveactivity": "c5",
  "ios-widgets": "c4",
  android: "c3",
  unifiedpush: "c2",
};
const CHANGE_CLS: Record<string, string> = {
  registered: "c3",
  gone: "c2",
  expired: "cother",
  deleted: "c5",
};
const RANGE_TEXT: Record<RangeKey, string> = {
  "1h": "last hour",
  "24h": "last 24 hours",
  "7d": "last 7 days",
  "30d": "last 30 days",
};
const RANGE_SHORT: Record<RangeKey, string> = {
  "1h": "1 h",
  "24h": "24 h",
  "7d": "7 days",
  "30d": "30 days",
};
const TYPE_TEXT: Record<string, string> = {
  alert: "Alert",
  background: "Background",
  liveactivity: "Live Activity",
  widgets: "Widgets",
  call: "Call (ring)",
  call_end: "Call ended",
};

export const DELIVERY_TABS = ["results", "providers", "types", "devices"] as const;
export type DeliveryTab = (typeof DELIVERY_TABS)[number];

function totalsExtra(totals: Record<string, number>): Record<string, string> {
  return Object.fromEntries(Object.entries(totals).map(([k, v]) => [k, fmtNum(v)]));
}

function deviceCharts(dv: DeviceHistory, scope: string): SafeHtml {
  const changeTotals: Record<string, number> = {};
  for (const sr of dv.changes.series)
    changeTotals[sr.key] = sr.values.reduce((a: number, b) => a + (b ?? 0), 0);
  return html`<div class="card-body"><div class="chart-grid">
    <div><h3>Active devices by platform</h3><p class="chart-note">Used within 30 days, daily snapshot.</p>
    ${lineChart(dv.active, { label: `active devices per day, ${scope}`, cls: PLATFORM_CLS, empty: "No daily snapshot yet: the first one is written when the relay starts, then every hour." })}</div>
    <div><h3>New and removed per day</h3><p class="chart-note">Above the line: new registrations. Below: removed.</p>
    ${barChart(dv.changes, { label: `new and removed devices per day, ${scope}`, negative: ["gone", "expired", "deleted"], cls: CHANGE_CLS, extra: totalsExtra(changeTotals), empty: "No registrations or removals in this period." })}</div>
  </div></div>
  ${dataList({
    label: "Devices per platform and environment",
    titleLabel: "Platform",
    columns: [
      { key: "env", label: "Environment" },
      { key: "total", label: "Registered", num: true },
      { key: "active", label: "Active (30 d)", num: true },
      { key: "new", label: "New", num: true, card: "more" },
      { key: "gone", label: "Gone", num: true, card: "more" },
      { key: "expired", label: "Expired", num: true, card: "more" },
      { key: "deleted", label: "Unregistered or deleted", num: true, card: "more" },
    ],
    rows: dv.table.map((r) => ({
      key: `${r.platform}:${r.environment}`,
      title: PLATFORM_LABEL[r.platform] ?? r.platform,
      cells: {
        env: html`<span class="tag">${r.environment}</span>`,
        total: fmtNum(r.total),
        active: fmtNum(r.active),
        new: fmtNum(r.registered),
        gone: fmtNum(r.gone),
        expired: fmtNum(r.expired),
        deleted: fmtNum(r.deleted),
      },
    })),
  })}`;
}

function providerBadge(h: DeliveryView["providers"][number]["health"]): SafeHtml {
  if (!h.configured) return badge("not configured");
  if (providerFailing(h)) return badge("failing", "error");
  return h.lastOkAt ? badge("delivering", "ok") : badge("no traffic yet", "info");
}

function checkNotice(results: CredentialCheck[] | null, id: number): SafeHtml {
  if (!results) return html``;
  if (results.length === 0)
    return notice("warn", "No push provider is configured: nothing to check.");
  const bad = results.some((r) => r.ok === false);
  const unknown = results.some((r) => r.ok === null);
  return notice(
    bad ? "error" : unknown ? "warn" : "ok",
    html`Credential check (audit #${id}): ${results.map(
      (r, i) =>
        html`${i ? " · " : ""}<strong>${r.provider === "apns" ? "APNs" : "FCM"}</strong> ${
          r.ok === true ? "accepted" : r.ok === false ? "refused" : "no answer"
        } (<span class="mono">${r.detail}</span>)`,
    )}. No notification was sent.`,
  );
}

export function deliveryPage(
  s: AdminSession,
  shell: Shell,
  v: DeliveryView,
  tab: DeliveryTab,
  checked?: { id: number; results: CredentialCheck[] | null },
  allFailures = false,
): string {
  const shownFailures = allFailures ? v.failures : v.failures.slice(0, 5);
  const o = v.overview;
  const failed1h = v.providers.reduce((a, p) => a + p.failed1h, 0);
  const cred = v.providers.reduce((a, p) => a + p.credentialErrors, 0);
  const base = (t: DeliveryTab, r: RangeKey) => `/admin/delivery?range=${r}&tab=${t}`;
  const msgTotal = sum(o.totals);
  let tabBody: SafeHtml;
  if (tab === "providers") {
    const successExtra: Record<string, string> = {};
    const latExtra: Record<string, string> = {};
    for (const p of PROVIDERS) {
      successExtra[p] =
        o.successTotals[p] === null
          ? "no traffic"
          : `${fmtValue(o.successTotals[p], "pct")} of ${fmtNum(o.attempts[p])}`;
      latExtra[`${p}:p50`] = fmtValue(o.latencyTotals[p].p50, "ms");
      latExtra[`${p}:p95`] = fmtValue(o.latencyTotals[p].p95, "ms");
    }
    const reasonChart = (p: (typeof PROVIDERS)[number]) => {
      const extra: Record<string, string> = {};
      const cls: Record<string, string> = {};
      const palette = ["c1", "c2", "c4", "c5", "c3"];
      let next = 0;
      for (const sr of o.errorReasons[p].series) {
        extra[sr.key] = fmtNum(sr.values.reduce((a: number, b) => a + (b ?? 0), 0));
        const [, status, reason = ""] = sr.key.split(":");
        cls[sr.key] =
          status === "error" && CREDENTIAL_REASONS[p].includes(reason)
            ? "ccred"
            : sr.key.endsWith(":other")
              ? "cother"
              : (palette[next++ % palette.length] as string);
      }
      return html`<div><h3>${PROVIDER_LABEL[p]}: failures by reason</h3>
    <p class="chart-note">Status error and invalid, by the provider's reason.${o.credentialErrors[p] ? html` <span class="badge error">${fmtNum(o.credentialErrors[p])} credential errors</span>` : ""}</p>
    ${barChart(o.errorReasons[p], { label: `${PROVIDER_LABEL[p]} failures by reason`, extra, cls, empty: `No ${PROVIDER_LABEL[p]} failures in this period.` })}</div>`;
    };
    tabBody = card({
      title: "Providers",
      description: `Delivered share and response time of Apple's and Google's push services, ${RANGE_TEXT[o.range]}.`,
      body: html`<div class="card-body"><div class="chart-grid">
    <div><h3>Delivery rate</h3><p class="chart-note">Delivered ÷ handed to the provider (ok, gone, invalid, error).</p>
    ${lineChart(o.successRate, { label: `delivery rate per provider, ${RANGE_TEXT[o.range]}`, format: "pct", yMax: 100, cls: PROVIDER_CLS, extra: successExtra, empty: "No deliveries in this period." })}</div>
    <div><h3>Response time</h3><p class="chart-note">p50 (solid) and p95 (dashed) per request, incl. one retry.</p>
    ${lineChart(o.latency, { label: `provider response time, ${RANGE_TEXT[o.range]}`, format: "ms", cls: PROVIDER_CLS, extra: latExtra, empty: "No provider requests in this period." })}</div>
    ${reasonChart("apns")}
    ${reasonChart("fcm")}
  </div></div>`,
    });
  } else if (tab === "types") {
    tabBody = card({
      title: "By message type",
      description: html`Messages per type (PROTOCOL §3), ${RANGE_TEXT[o.range]}. Refused: forbidden or rate limited before a provider was asked.`,
      body: dataList({
        label: "Messages by type",
        titleLabel: "Type",
        columns: [
          { key: "sent", label: "Messages", num: true },
          { key: "rate", label: "Delivered", num: true },
          { key: "failed", label: "Failed", num: true },
          { key: "refused", label: "Refused", num: true, card: "more" },
        ],
        rows: v.types
          .filter((t) => t.sent > 0)
          .map((t) => ({
            key: t.type,
            title: TYPE_TEXT[t.type] ?? t.type,
            sub: html`<span class="mono">${t.type}</span>`,
            tone: t.failed > 0 && t.failed * 10 >= t.sent ? "warn" : "ok",
            cells: {
              sent: fmtNum(t.sent),
              rate: fmtPct(t.delivered, t.sent),
              failed: fmtNum(t.failed),
              refused: fmtNum(t.refused),
            },
          })),
        empty: html`<div class="card-body">${empty("No typed messages in this period", "Message types are counted since this version of the relay.", "chartBar")}</div>`,
      }),
    });
  } else if (tab === "devices") {
    tabBody = card({
      title: "Devices",
      description: `Registrations per day, ${v.devices.days} days. Counts only, no per-device history.`,
      body: deviceCharts(v.devices, "all instances"),
    });
  } else {
    tabBody = card({
      title: "Messages by result",
      description: html`${o.label}: <strong>${fmtNum(msgTotal)}</strong> messages, ${fmtPct(o.totals.error ?? 0, msgTotal)} errors. Point at a bar for its numbers.`,
      body: html`<div class="card-body">${barChart(o.messages, { label: `messages by result, ${RANGE_TEXT[o.range]}`, cls: STATUS_CLS, extra: totalsExtra(o.totals), empty: "No messages in this period." })}</div>`,
    });
  }
  const now = v.generatedAt;
  return page(
    { title: "Delivery", session: s, shell, nav: "delivery", crumbs: [["Delivery"]] },
    html`${pageHeader({
      eyebrow: "Push relay",
      title: "Delivery",
      status: statusLine(
        [
          stateItem(shell.status),
          ...v.providers.map(
            (p): StItem =>
              p.health.configured
                ? {
                    tone: rateTone(p.rate24h),
                    value: fmtRate(p.rate24h),
                    text: `${p.provider === "apns" ? "APNs" : "FCM"} delivered (24 h)`,
                  }
                : {
                    tone: "neutral",
                    text: `${p.provider === "apns" ? "APNs" : "FCM"} not configured`,
                  },
          ),
          {
            tone: failed1h ? "warn" : "ok",
            value: fmtNum(failed1h),
            text: "failed (1 h)",
            href: "#failures",
          },
          { tone: cred ? "error" : "ok", value: fmtNum(cred), text: "credential errors (24 h)" },
        ],
        "Delivery",
      ),
      actions: html`<form method="post" action="/admin/credentials/check" class="inline">${csrfField(s)}<button type="submit" class="button small"${v.providers.some((p) => p.health.configured) ? "" : html` disabled`}>${icon("key", 15)}Check credentials</button></form>`,
    })}
${checked ? checkNotice(checked.results, checked.id) : ""}
${card({
  id: "providers",
  title: "Providers",
  icon: "pulse",
  description:
    "Apple (APNs) and Google (FCM): how their answers look right now. “Check credentials” proves the keys work without sending a notification.",
  body: dataList({
    label: "Provider health",
    titleLabel: "Provider",
    columns: [
      { key: "rate1h", label: "1 h", num: true, cls: "nowrap" },
      { key: "rate24h", label: "24 h", num: true, cls: "nowrap" },
      { key: "p95", label: "p95", num: true, cls: "nowrap" },
      {
        key: "cred",
        label: "Key errors",
        short: "Credential errors 24 h",
        num: true,
        card: "more",
      },
    ],
    rows: v.providers.map((p) => ({
      key: p.provider,
      title: PROVIDER_NAME[p.provider],
      sub: p.health.configured
        ? html`last ok ${p.health.lastOkAt ? fmtAgo(p.health.lastOkAt / 1000, now) : "never"} · last error ${p.health.lastErrorAt ? fmtAgo(p.health.lastErrorAt / 1000, now) : "never"}${p.health.lastErrorReason ? html` <span class="mono">${p.health.lastErrorReason}</span>` : ""}${p.health.errorStreak ? html` · ${fmtNum(p.health.errorStreak)} failed in a row` : ""}`
        : html`set <code>${p.provider === "apns" ? "APNS_KEY" : "FCM_SERVICE_ACCOUNT"}</code> to deliver`,
      status: providerBadge(p.health),
      cells: {
        rate1h: p.sent1h
          ? html`${fmtRate(p.rate1h)} <small class="muted">of ${fmtNum(p.sent1h)}</small>`
          : "–",
        rate24h: p.attempts24h
          ? html`${fmtRate(p.rate24h)} <small class="muted">of ${fmtNum(p.attempts24h)}</small>`
          : "–",
        p95: fmtValue(p.p95, "ms"),
        cred: fmtNum(p.credentialErrors),
      },
    })),
  }),
})}
${card({
  id: "failures",
  title: "Recent failures",
  icon: "warningCircle",
  description:
    "Deliveries with status error or invalid, newest first (the last 50 since the start, in memory). No device data.",
  extra: v.failures.length ? badge(String(v.failures.length), "warn") : "",
  fold: v.failures.length ? "open" : "closed",
  body: html`${dataList({
    label: "Recent failures",
    titleLabel: "Reason",
    statusLabel: "Result",
    columns: [
      { key: "when", label: "When" },
      { key: "provider", label: "Provider" },
      { key: "platform", label: "Platform", card: "more" },
    ],
    rows: shownFailures.map((f, i) => ({
      key: `${f.at}:${i}`,
      title: html`<span class="mono">${f.reason}</span>`,
      sub: instanceLink(f.instance),
      status: badge(STATUS_LABEL[f.status] ?? f.status, STATUS_TONE[f.status] ?? ""),
      cells: {
        when: fmtAgo(f.at / 1000, now),
        provider: f.provider === "none" ? "–" : PROVIDER_LABEL[f.provider],
        platform: PLATFORM_LABEL[f.platform] ?? f.platform,
      },
    })),
    empty: html`<div class="card-body">${empty("No failed deliveries", "Nothing failed since the relay started.", "shieldCheck")}</div>`,
  })}${v.failures.length > shownFailures.length ? html`<div class="pager">${moreLink(`All ${v.failures.length}`, `/admin/delivery?range=${o.range}&tab=${tab}&failures=all#failures`)}</div>` : ""}`,
})}
<div class="card-tools">${tabs(
      "Views",
      DELIVERY_TABS.map((t) => ({
        label: {
          results: "Results",
          providers: "Providers",
          types: "Message types",
          devices: "Devices",
        }[t],
        href: base(t, o.range),
        current: t === tab,
      })),
    )}${segmented(
      "Range",
      RANGE_KEYS.map((r) => ({
        label: RANGE_SHORT[r],
        href: base(tab, r),
        current: r === o.range,
      })),
      "small",
    )}</div>
${tabBody}`,
  );
}

// ---- instances --------------------------------------------------------------------

const INSTANCE_STATUS_TEXT: Record<string, string> = {
  notable: "Notable",
  blocked: "Blocked",
  silent: "Silent",
  abuse: "Abuse signals",
};
const INSTANCE_SORT_TEXT: Record<string, string> = {
  volume: "Most messages",
  errors: "Highest error rate",
  devices: "Most devices",
  abuse: "Most abuse signals",
  seen: "Recently seen",
};

function signalBadges(r: InstanceRow): SafeHtml {
  const out: SafeHtml[] = [];
  if (r.blocked) out.push(badge("blocked", "error"));
  for (const n of r.signals.notable)
    out.push(badge(NOTABLE_LABEL[n.kind][0], NOTABLE_LABEL[n.kind][1]));
  if (r.signals.authFailures24h >= 10)
    out.push(badge(`${fmtNum(r.signals.authFailures24h)} auth failures`, "warn"));
  if (r.signals.rateLimited24h > 0)
    out.push(badge(`${fmtNum(r.signals.rateLimited24h)} rate limited`, "warn"));
  if (r.signals.registrations24h >= 200)
    out.push(badge(`${fmtNum(r.signals.registrations24h)} registrations`, "warn"));
  return out.length ? html`<span class="signals">${out}</span>` : html``;
}

export function instancesPage(
  s: AdminSession,
  shell: Shell,
  list: { rows: InstanceRow[]; total: number; counts: Record<string, number> },
  f: InstanceFilter,
  generatedAt: number,
): string {
  const q = new URLSearchParams();
  if (f.q) q.set("q", f.q);
  if (f.status) q.set("status", f.status);
  if (f.sort) q.set("sort", f.sort);
  const without = (k: string) => {
    const c = new URLSearchParams(q);
    c.delete(k);
    const t = c.toString();
    return `/admin/instances${t ? `?${t}` : ""}`;
  };
  const back = `/admin/instances${q.toString() ? `?${q}` : ""}`;
  const c = list.counts;
  const active: Array<{ label: string; removeHref: string }> = [];
  if (f.q) active.push({ label: `“${f.q}”`, removeHref: without("q") });
  if (f.status)
    active.push({
      label: INSTANCE_STATUS_TEXT[f.status] ?? f.status,
      removeHref: without("status"),
    });
  if (f.sort)
    active.push({ label: INSTANCE_SORT_TEXT[f.sort] ?? f.sort, removeHref: without("sort") });
  return page(
    { title: "Instances", session: s, shell, nav: "instances", crumbs: [["Instances"]] },
    html`${pageHeader({
      eyebrow: "Push relay",
      title: "Instances",
      status: statusLine(
        [
          {
            tone: "neutral",
            value: fmtNum(c.all ?? 0),
            text: "instances",
            href: "/admin/instances",
          },
          {
            tone: c.notable ? "warn" : "ok",
            value: fmtNum(c.notable ?? 0),
            text: "notable",
            href: "/admin/instances?status=notable",
          },
          {
            tone: c.abuse ? "error" : "ok",
            value: fmtNum(c.abuse ?? 0),
            text: "with abuse signals",
            href: "/admin/instances?status=abuse&sort=abuse",
          },
          {
            tone: c.blocked ? "error" : "neutral",
            value: fmtNum(c.blocked ?? 0),
            text: "blocked",
            href: "/admin/instances?status=blocked",
          },
        ],
        "Instances",
      ),
      primary: html`<a class="button primary" href="${actHref("block_instance", {}, back)}">${icon("prohibit", 16)}Block an instance …</a>`,
    })}
${filterBar({
  id: "instance-filter",
  action: "/admin/instances",
  label: "Filter instances",
  fields: html`${searchField("q", f.q ?? "", "Search instances")}${selectField(
    "status",
    "Status",
    f.status ?? null,
    Object.entries(INSTANCE_STATUS_TEXT).map(([k, l]) => [k, `${l} (${fmtNum(c[k] ?? 0)})`]),
    "All instances",
  )}${selectField("sort", "Sort", f.sort ?? "volume", Object.entries(INSTANCE_SORT_TEXT), null)}`,
  active,
  resetHref: "/admin/instances",
})}
${card({
  body: dataList({
    label: "Instances",
    titleLabel: "Instance",
    columns: [
      { key: "m24", label: "24 h", num: true },
      { key: "devices", label: "Devices", num: true },
      { key: "err", label: "Errors", num: true },
      { key: "m1", label: "1 h", short: "Messages 1 h", num: true, card: "more" },
      { key: "auth", label: "Auth fails", short: "Auth failures 24 h", num: true, card: "more" },
      { key: "rl", label: "Limited", short: "Rate limited 24 h", num: true, card: "more" },
      { key: "seen", label: "Seen", short: "Last seen", card: "more" },
    ],
    rows: list.rows.map((r) => ({
      key: r.instance,
      title: instanceLink(r.instance),
      sub: signalBadges(r),
      tone: r.blocked
        ? "error"
        : r.signals.notable.some((n) => n.kind === "errors")
          ? "error"
          : r.signals.score > 0
            ? "warn"
            : r.signals.notable.length
              ? "neutral"
              : "ok",
      cells: {
        m1: fmtNum(r.messages1h),
        m24: fmtNum(r.messages24h),
        devices: fmtNum(r.devices),
        err: fmtPct(r.errors24h, r.messages24h),
        auth: fmtNum(r.signals.authFailures24h),
        rl: fmtNum(r.signals.rateLimited24h),
        seen: r.lastSeen ? fmtAgo(r.lastSeen, generatedAt) : "–",
      },
      actions: instanceMenu(r, back),
    })),
    empty: html`<div class="card-body">${empty(
      list.total ? "No instance matches" : "No instances yet",
      list.total
        ? "Change or reset the filters."
        : "Instances appear when an app registers a device for them.",
      "globe",
    )}</div>`,
  }),
})}
<p class="fine">Abuse signals over 24 hours: at least 10 failed authentications, any rate-limited message, 200 registrations or more, and the notable thresholds of the Alerts page.</p>`,
  );
}

// ---- instance detail --------------------------------------------------------------

export function instancePage(
  s: AdminSession,
  shell: Shell,
  d: InstanceDetail,
  h: InstanceHistory,
): string {
  const now = d.generatedAt;
  const t24 = sum(d.messages.last24h);
  const enc = encodeURIComponent(d.instance);
  const back = `/admin/instance?origin=${enc}`;
  const total = Object.values(h.totals).reduce((a, b) => a + b, 0);
  const primary = d.blocked
    ? html`<a class="button primary" href="${actHref("unblock_instance", { origin: d.instance }, back)}">${icon("playCircle", 16)}Unblock …</a>`
    : html`<a class="button primary danger" href="${actHref("block_instance", { origin: d.instance }, back)}">${icon("prohibit", 16)}Block …</a>`;
  return page(
    {
      title: d.instance,
      session: s,
      shell,
      api: `/admin/api/instance?origin=${enc}`,
      nav: "instances",
      crumbs: [["Instances", "/admin/instances"], ["Instance"]],
    },
    html`${pageHeader({
      eyebrow: html`<a href="/admin/instances">Instances</a>`,
      title: d.instance,
      status: statusLine(
        [
          d.blocked
            ? {
                tone: "error",
                value: "Blocked",
                text: d.blocked.expiresAt
                  ? `until ${fmtTime(d.blocked.expiresAt)}`
                  : "until unblocked",
              }
            : h.notable.length
              ? {
                  tone: "warn",
                  value: "Notable",
                  text: h.notable.map((n) => NOTABLE_LABEL[n.kind][0]).join(", "),
                }
              : { tone: "ok", text: "No signals" },
          {
            tone: "neutral",
            value: fmtNum(d.devices.total),
            text: `devices (${
              Object.entries(d.devices.byPlatform)
                .map(([k, n]) => `${PLATFORM_LABEL[k] ?? k} ${fmtNum(n)}`)
                .join(", ") || "none"
            })`,
            k: "devices.total",
            fmt: "num",
          },
          { tone: "neutral", value: fmtNum(t24), text: "messages (24 h)" },
          {
            tone: t24 && (d.messages.last24h.error ?? 0) * 5 >= t24 ? "error" : "ok",
            value: fmtPct(d.messages.last24h.error ?? 0, t24),
            text: "errors",
          },
          { tone: "neutral", value: fmtAgo(d.devices.lastUsed, now), text: "last device activity" },
        ],
        "Instance",
      ),
      actions: html`${segmented(
        "Range",
        (["24h", "7d", "30d"] as const).map((r) => ({
          label: RANGE_SHORT[r],
          href: `${back}&range=${r}`,
          current: r === h.range,
        })),
        "small",
      )}${d.devices.total ? html`<a class="button small danger" href="${actHref("delete_instance", { origin: d.instance }, back)}">${icon("trash", 15)}Delete registrations …</a>` : ""}`,
      primary,
    })}
${d.blocked ? notice("error", html`<strong>Blocked</strong> since ${fmtTime(d.blocked.createdAt)} ${d.blocked.expiresAt ? html`until ${fmtTime(d.blocked.expiresAt)}` : "until unblocked"}, by ${d.blocked.createdBy ?? "–"}: ${d.blocked.reason ?? ""}`) : ""}
${h.notable.length ? notice("warn", html`<strong>Notable:</strong> ${h.notable.map((n) => n.detail).join(" · ")}`) : ""}
${card({
  title: "Messages by result",
  icon: "chartBar",
  description: html`${RANGE_TEXT[h.range]}: <strong>${fmtNum(total)}</strong> messages, ${fmtPct(h.totals.error ?? 0, total)} errors · last message ${h.lastMessage ? fmtAgo(h.lastMessage, now) : "none in 30 days"}.`,
  body: html`<div class="card-body">${barChart(h.messages, { label: `messages by result of ${d.instance}`, cls: STATUS_CLS, extra: totalsExtra(h.totals), empty: "No messages in this period." })}</div>`,
})}
${card({
  id: "results",
  title: "Results",
  description: "Deliveries by result over 1 hour, 24 hours and 30 days.",
  fold: "closed",
  body: dataList({
    label: "Results",
    titleLabel: "Result",
    columns: [
      { key: "h1", label: "1 h", num: true },
      { key: "h24", label: "24 h", num: true },
      { key: "d30", label: "30 d", num: true },
    ],
    rows: MESSAGE_STATUSES.map((st) => ({
      key: st,
      title: badge(STATUS_LABEL[st] ?? st, STATUS_TONE[st] ?? ""),
      cells: {
        h1: fmtNum(d.messages.lastHour[st] ?? 0),
        h24: fmtNum(d.messages.last24h[st] ?? 0),
        d30: fmtNum(d.messages.last30d[st] ?? 0),
      },
    })),
  }),
})}
${card({
  id: "signals",
  title: "Abuse signals, 24 h",
  description: "Failed authentications by reason and rate-limit hits by scope.",
  fold: "closed",
  extra:
    sum(d.authFailures24h) + sum(d.rateLimited24h)
      ? badge(fmtNum(sum(d.authFailures24h) + sum(d.rateLimited24h)), "warn")
      : "",
  body: html`<div class="card-body"><div class="grid2"><div><h3>Auth failures</h3>${kvList(d.authFailures24h)}</div><div><h3>Rate-limit hits</h3>${kvList(d.rateLimited24h)}</div></div>
  <dl class="kv"><dt>Registrations, 24 h</dt><dd>${fmtNum(d.registrations24h)}</dd><dt>First registration</dt><dd>${fmtTime(d.devices.firstRegistered)}</dd><dt>Latest registration</dt><dd>${fmtTime(d.devices.lastRegistered)}</dd></dl></div>`,
})}
${card({
  id: "devices",
  title: "Devices",
  description: `Per day, ${h.devices.days} days (kept per instance for 90 days).`,
  fold: "closed",
  body: deviceCharts(h.devices, d.instance),
})}
${card({
  id: "events",
  title: "Recent events",
  description: html`The latest ${d.events.length > 20 ? "20 of " : ""}${fmtNum(d.events.length)}, in memory since the start, anonymized: hashed short device ids, truncated IPs.`,
  fold: "open",
  body: dataList({
    label: "Recent events",
    titleLabel: "Event",
    columns: [
      { key: "when", label: "When" },
      { key: "device", label: "Device", cls: "mono" },
      { key: "ip", label: "IP", cls: "mono" },
    ],
    rows: d.events.slice(0, 20).map((e, i) => ({
      key: `${e.at}:${i}`,
      title: e.detail,
      sub: html`<span class="tag">${e.kind}</span>`,
      cells: { when: fmtAgo(e.at / 1000, now), device: e.device ?? "", ip: e.ip ?? "" },
    })),
    empty: html`<div class="card-body">${empty("No events", "Nothing happened since the relay started.", "tray")}</div>`,
  }),
})}`,
  );
}

// ---- protection -------------------------------------------------------------------

export const PROTECTION_TABS = ["networks", "instances", "ranges"] as const;
export type ProtectionTab = (typeof PROTECTION_TABS)[number];

export function protectionPage(
  s: AdminSession,
  shell: Shell,
  v: ProtectionView,
  tab: ProtectionTab,
): string {
  const now = v.generatedAt;
  const back = `/admin/protection?tab=${tab}`;
  const auth = sum(v.authFailures);
  const rl = sum(v.rateLimited);
  const refused = sum(v.refused);
  const busiest = v.networks[0];
  let body: SafeHtml;
  if (tab === "instances") {
    body = dataList({
      label: "Blocked instances",
      titleLabel: "Instance",
      columns: [
        { key: "since", label: "Since" },
        { key: "until", label: "Until" },
        { key: "by", label: "By", card: "more" },
      ],
      rows: v.blocked.map((b) => ({
        key: b.origin,
        title: instanceLink(b.origin),
        sub: b.reason ?? "",
        tone: "error",
        cells: {
          since: fmtTime(b.createdAt),
          until: b.expiresAt ? fmtTime(b.expiresAt) : "until unblocked",
          by: b.createdBy ?? "–",
        },
        actions: html`<a class="button small" href="${actHref("unblock_instance", { origin: b.origin }, back)}">Unblock …</a>`,
      })),
      empty: html`<div class="card-body">${empty("No blocked instances", "Every instance may send.", "shieldCheck")}</div>`,
    });
  } else if (tab === "ranges") {
    body = dataList({
      label: "Blocked IP ranges",
      titleLabel: "Range",
      columns: [
        { key: "until", label: "Until" },
        { key: "by", label: "By", card: "more" },
      ],
      rows: v.blockedIps.map((b) => ({
        key: b.cidr,
        title: html`<span class="mono">${b.cidr}</span>`,
        sub: b.reason ?? "",
        tone: "error",
        cells: { until: fmtTime(b.expiresAt), by: b.createdBy ?? "–" },
        actions: html`<a class="button small" href="${actHref("unblock_ip", { cidr: b.cidr }, back)}">Unblock …</a>`,
      })),
      empty: html`<div class="card-body">${empty("No blocked IP ranges", "Registrations are accepted from every address.", "shieldCheck")}</div>`,
    });
  } else {
    body = dataList({
      label: "Registrations by network",
      titleLabel: "Network",
      columns: [
        { key: "regs", label: "Registrations 1 h", short: "1 h", num: true },
        { key: "inst", label: "Instances", num: true },
        { key: "last", label: "Last" },
      ],
      rows: v.networks.map((n) => ({
        key: n.prefix,
        title: html`<span class="mono">${n.prefix}</span>`,
        sub: html`${n.instances.join(", ")}${n.instanceCount > n.instances.length ? ` and ${n.instanceCount - n.instances.length} more` : ""}`,
        status: n.blocked ? badge("blocked", "error") : "",
        tone: n.registrations >= 50 ? "warn" : "neutral",
        cells: {
          regs: fmtNum(n.registrations),
          inst: fmtNum(n.instanceCount),
          last: fmtAgo(n.last / 1000, now),
        },
        actions: n.blocked
          ? html`<a class="button small" href="${actHref("unblock_ip", { cidr: n.prefix }, back)}">Unblock …</a>`
          : html`<a class="button small danger" href="${actHref("block_prefix", { cidr: n.prefix }, back)}">${icon("prohibit", 14)}Block range …</a>`,
      })),
      empty: html`<div class="card-body">${empty("No registrations in the last hour", "Registrations are grouped by /24 (IPv4) and /48 (IPv6) network, in memory only.", "globe")}</div>`,
    });
  }
  return page(
    { title: "Protection", session: s, shell, nav: "protection", crumbs: [["Protection"]] },
    html`${pageHeader({
      eyebrow: "Push relay",
      title: "Protection",
      status: statusLine(
        [
          {
            tone: auth ? "warn" : "ok",
            value: fmtNum(auth),
            text: "auth failures (1 h)",
            href: "#refused",
          },
          {
            tone: rl ? "warn" : "ok",
            value: fmtNum(rl),
            text: "rate-limit hits (1 h)",
            href: "#refused",
          },
          {
            tone: refused ? "warn" : "neutral",
            value: fmtNum(refused),
            text: "refused (1 h)",
            href: "#refused",
          },
          {
            tone: v.blocked.length ? "error" : "neutral",
            value: fmtNum(v.blocked.length),
            text: "blocked instances",
            href: "/admin/protection?tab=instances",
          },
          {
            tone: v.blockedIps.length ? "error" : "neutral",
            value: fmtNum(v.blockedIps.length),
            text: "blocked ranges",
            href: "/admin/protection?tab=ranges",
          },
          ...(busiest
            ? [
                {
                  tone: (busiest.registrations >= 50 ? "warn" : "neutral") as Tone,
                  value: fmtNum(busiest.registrations),
                  text: html`registrations from <span class="mono">${busiest.prefix}</span> (1 h)`,
                  href: "/admin/protection?tab=networks",
                },
              ]
            : []),
        ],
        "Protection",
      ),
      actions: html`<a class="button small" href="${actHref("block_instance", {}, back)}">${icon("prohibit", 15)}Block an instance …</a>`,
      primary: html`<a class="button primary" href="${actHref("block_ip", {}, back)}">${icon("prohibit", 16)}Block an IP range …</a>`,
    })}
${tabs(
  "Lists",
  PROTECTION_TABS.map((t) => ({
    label: {
      networks: "Registrations by network",
      instances: "Blocked instances",
      ranges: "Blocked IP ranges",
    }[t],
    href: `/admin/protection?tab=${t}`,
    current: t === tab,
    count:
      t === "instances"
        ? v.blocked.length
        : t === "ranges"
          ? v.blockedIps.length
          : v.networks.length,
  })),
)}
${card({
  description:
    tab === "networks"
      ? "Registrations of the last hour by /24 (IPv4) or /48 (IPv6) network, in memory only. A block refuses new registrations from that network; sends are signed and not affected."
      : tab === "ranges"
        ? "New registrations from these ranges get 403 ip_blocked. Blocks expire by themselves."
        : "Their send requests get 403 instance_blocked, apps cannot register for them. Registrations are kept.",
  title: {
    networks: "Registrations by network",
    instances: "Blocked instances",
    ranges: "Blocked IP ranges",
  }[tab],
  body,
})}
${card({
  id: "refused",
  title: "Refused in the last hour",
  icon: "shieldWarning",
  fold: "closed",
  extra: auth + rl + refused ? badge(fmtNum(auth + rl + refused), "warn") : "",
  body: html`<div class="card-body"><div class="grid3"><div><h3>Auth failures by reason</h3>${kvList(v.authFailures)}</div><div><h3>Rate-limit hits by scope</h3>${kvList(v.rateLimited)}</div><div><h3>Refused requests</h3>${kvList(v.refused)}</div></div></div>`,
})}
${card({
  id: "maintenance",
  title: "Maintenance",
  icon: "broom",
  fold: "closed",
  extra: v.expiredRegistrations ? badge(`${fmtNum(v.expiredRegistrations)} expired`, "info") : "",
  body: html`<div class="card-body"><p class="hint">Registrations whose 180-day lifetime ended, and expired blocks, are deleted every hour. ${fmtNum(v.expiredRegistrations)} expired registrations are waiting now.</p><div class="actions"><a class="button small" href="${actHref("purge_expired", {}, back)}">${icon("broom", 15)}Purge expired registrations …</a></div></div>`,
})}`,
  );
}

// ---- actions: focused form and confirmation ---------------------------------------

export type ActionField = "origin" | "cidr" | "duration" | "durationTemp" | "reason";

export interface ActionFormView {
  action: string;
  title: string;
  description: string;
  consequences: string[];
  fields: ActionField[];
  danger: boolean;
  prefill: Record<string, string>;
  back: string;
}

function durationSelect(allowPermanent: boolean, value?: string): SafeHtml {
  const opts: Array<[string, string]> = [
    ...(allowPermanent ? ([["permanent", "until unblocked"]] as Array<[string, string]>) : []),
    ["1h", "1 hour"],
    ["24h", "24 hours"],
    ["7d", "7 days"],
    ["30d", "30 days"],
  ];
  const v = value ?? (allowPermanent ? "permanent" : "24h");
  return html`<label class="field"><span>Duration</span><select name="duration">${opts.map(([k, l]) => html`<option value="${k}"${k === v ? html` selected` : ""}>${l}</option>`)}</select></label>`;
}

export function actionFormPage(s: AdminSession, shell: Shell, v: ActionFormView): string {
  const p = v.prefill;
  const inputs = v.fields.map((f) => {
    if (f === "origin")
      return html`<label class="field grow"><span>Instance</span><input name="origin" value="${p.origin ?? ""}" required maxlength="255" placeholder="https://instance.example.com" autocomplete="off"${p.origin ? html` readonly` : ""}></label>`;
    if (f === "cidr")
      return html`<label class="field grow"><span>${v.action === "block_prefix" ? "Network" : "IP address or range"}</span><input name="cidr" value="${p.cidr ?? ""}" required maxlength="64" placeholder="203.0.113.0/24" autocomplete="off"${p.cidr ? html` readonly` : ""}></label>`;
    if (f === "duration") return durationSelect(true, p.duration);
    if (f === "durationTemp") return durationSelect(false, p.duration);
    return html`<label class="field grow"><span>Reason (required, kept in the audit log)</span><input name="reason" required minlength="3" maxlength="500" autocomplete="off" value="${p.reason ?? ""}"></label>`;
  });
  return page(
    { title: v.title, session: s, shell, crumbs: [[v.title]] },
    html`${pageHeader({ eyebrow: "Action", title: v.title, status: html`<p class="ph-lede">${v.description}</p>` })}
<form method="post" action="/admin/action" class="card act-card${v.danger ? " danger-zone" : ""}">
  <header class="card-head"><div><h2>What happens</h2></div></header>
  <div class="card-body">
  <ul>${v.consequences.map((x) => html`<li>${x}</li>`)}</ul>
  ${csrfField(s)}
  <input type="hidden" name="action" value="${v.action}">
  <input type="hidden" name="step" value="review">
  <input type="hidden" name="back" value="${v.back}">
  <div class="field-row">${inputs}</div>
  <div class="actions"><button type="submit" class="button primary${v.danger ? " danger" : ""}">${icon("arrowRight", 16)}Review</button><a class="button ghost" href="${v.back}">Cancel</a></div>
  <p class="fine">Next you confirm on a summary page. Nothing happens before that.</p>
  </div>
</form>`,
  );
}

export interface ConfirmView {
  action: string;
  title: string;
  description: string;
  consequences: string[];
  fields: Record<string, string>;
  token: string;
  danger: boolean;
  back: string;
}

export function confirmPage(s: AdminSession, c: ConfirmView, shell?: Shell): string {
  const confirm = html`<form method="post" action="/admin/action" class="inline">
    ${csrfField(s)}
    <input type="hidden" name="action" value="${c.action}">
    <input type="hidden" name="step" value="execute">
    <input type="hidden" name="confirm" value="${c.token}">
    <input type="hidden" name="back" value="${c.back}">
    ${Object.entries(c.fields).map(([k, v]) => html`<input type="hidden" name="${k}" value="${v}">`)}
    <button type="submit" class="button primary${c.danger ? " danger" : ""}">Confirm: ${c.title}</button>
  </form>`;
  return page(
    { title: `Confirm: ${c.title}`, session: s, shell, crumbs: [["Confirm"]] },
    html`${pageHeader({
      eyebrow: "Confirm",
      title: c.title,
      status: html`<p class="ph-lede">${c.description}</p>`,
      actions: html`<a class="button ghost" href="${c.back}">Cancel</a>`,
      primary: confirm,
    })}
<section class="card${c.danger ? " danger-zone" : ""} confirm">
  <header class="card-head"><div><h2>What happens</h2></div></header>
  <div class="card-body">
  <ul>${c.consequences.map((x) => html`<li>${x}</li>`)}</ul>
  <dl class="kv wide">${Object.entries(c.fields).map(([k, v]) => html`<dt>${k}</dt><dd class="break">${v}</dd>`)}</dl>
  <p class="fine">This confirmation expires in 5 minutes.</p>
  </div>
</section>`,
  );
}

// ---- audit ------------------------------------------------------------------------

export const AUDIT_PERIODS: Record<string, [string, number]> = {
  "24h": ["Last 24 hours", 86400],
  "7d": ["Last 7 days", 7 * 86400],
  "30d": ["Last 30 days", 30 * 86400],
};

export function auditQuery(f: AuditFilter & { period?: string }): URLSearchParams {
  const q = new URLSearchParams();
  if (f.q) q.set("q", f.q);
  if (f.action) q.set("action", f.action);
  if (f.actor) q.set("actor", f.actor);
  if (f.period) q.set("period", f.period);
  return q;
}

export function auditPage(
  s: AdminSession,
  shell: Shell,
  entries: AuditEntry[],
  f: AuditFilter & { period?: string },
  facets: { actions: string[]; actors: string[] },
  count: number,
  nextBefore: number | null,
): string {
  const q = auditQuery(f);
  const qs = q.toString();
  const without = (k: string) => {
    const c = new URLSearchParams(q);
    c.delete(k);
    const t = c.toString();
    return `/admin/audit${t ? `?${t}` : ""}`;
  };
  const active: Array<{ label: string; removeHref: string }> = [];
  if (f.q) active.push({ label: `“${f.q}”`, removeHref: without("q") });
  if (f.action) active.push({ label: f.action, removeHref: without("action") });
  if (f.actor) active.push({ label: f.actor, removeHref: without("actor") });
  if (f.period)
    active.push({ label: AUDIT_PERIODS[f.period]?.[0] ?? f.period, removeHref: without("period") });
  const exp = (fmt: string) => `/admin/audit/export?format=${fmt}${qs ? `&${qs}` : ""}`;
  const last = entries[0];
  return page(
    { title: "Audit log", session: s, shell, nav: "audit", crumbs: [["Audit log"]] },
    html`${pageHeader({
      eyebrow: "Push relay",
      title: "Audit log",
      status: html`<p class="ph-lede">Append-only: the database refuses updates and deletes. Sign-ins, sign-outs and every action are recorded.</p>${statusLine(
        [
          {
            tone: "neutral",
            value: fmtNum(count),
            text: active.length ? "matching entries" : "entries",
          },
          ...(last
            ? [
                {
                  tone: "neutral" as Tone,
                  value: fmtTime(last.at),
                  text: `latest, by ${last.actor}`,
                },
              ]
            : []),
        ],
        "Audit log",
      )}`,
      actions: html`<details class="export-menu end"><summary class="button small">${icon("downloadSimple", 15)}Export${icon("caretDown", 13)}</summary><div class="menu-panel"><span class="grabber" aria-hidden="true"></span><p class="menu-title">Export ${active.length ? "the filtered" : "all"} entries</p><div class="menu-list"><a class="menu-item" href="${exp("csv")}">${icon("downloadSimple", 15)}CSV (spreadsheet)</a><a class="menu-item" href="${exp("json")}">${icon("downloadSimple", 15)}JSON</a></div><p class="menu-note">At most 10,000 entries. The export itself is recorded in the audit log.</p></div></details>`,
    })}
${filterBar({
  id: "audit-filter",
  action: "/admin/audit",
  label: "Filter the audit log",
  fields: html`${searchField("q", f.q ?? "", "Search target, reason, who")}${selectField(
    "action",
    "Action",
    f.action ?? null,
    facets.actions.map((a) => [a, a]),
    "All actions",
  )}${selectField(
    "actor",
    "Who",
    f.actor ?? null,
    facets.actors.map((a) => [a, a]),
    "Everyone",
  )}${selectField(
    "period",
    "Period",
    f.period ?? null,
    Object.entries(AUDIT_PERIODS).map(([k, [l]]) => [k, l]),
    "All time",
  )}`,
  active,
  resetHref: "/admin/audit",
})}
${card({
  body: html`${auditList(entries, true, active.length ? "No entry matches the filters." : "Sign-ins, sign-outs and every action appear here.")}${
    nextBefore
      ? html`<div class="pager"><a class="button small" href="/admin/audit?${qs ? `${qs}&` : ""}before=${nextBefore}">Older entries${icon("arrowRight", 15)}</a></div>`
      : ""
  }`,
})}`,
  );
}

// ---- alerts -----------------------------------------------------------------------

function numField(
  name: string,
  label: string,
  value: number,
  min: number,
  max: number,
  unit = "",
  step = "1",
): SafeHtml {
  return html`<label class="field"><span>${label}</span><span class="field-input"><input type="number" name="${name}" value="${value}" min="${min}" max="${max}" step="${step}" required>${unit ? html`<small>${unit}</small>` : ""}</span></label>`;
}

function checkField(name: string, label: string, on: boolean): SafeHtml {
  return html`<label class="check"><input type="checkbox" name="${name}"${on ? html` checked` : ""}><span>${label}</span></label>`;
}

function selectBox(
  name: string,
  label: string,
  value: string,
  options: Array<[string, string]>,
): SafeHtml {
  return html`<label class="field"><span>${label}</span><select name="${name}">${options.map(([v, l]) => html`<option value="${v}"${v === value ? html` selected` : ""}>${l}</option>`)}</select></label>`;
}

export const ALERT_RULE_TEXT: Record<string, string> = {
  "provider:apns": "APNs failing",
  "provider:fcm": "FCM failing",
  error_rate: "Error rate",
  "credentials:apns": "APNs credentials refused",
  "credentials:fcm": "FCM credentials refused",
  auth_failures: "Auth failures",
  paused: "Sending paused",
  stale_key: "Old storage key",
  notable: "Notable instances",
};

const WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

export function alertsPage(
  s: AdminSession,
  shell: Shell,
  v: AlertsView,
  result?: { tone: "ok" | "error"; text: string },
): string {
  const a = v.settings;
  const n = v.notable;
  const ch = v.channels;
  const activeN = v.states.filter((x) => x.active).length;
  const report =
    a.reportFrequency === "off"
      ? "off"
      : a.reportFrequency === "daily"
        ? `daily at ${String(a.reportHour).padStart(2, "0")}:00 UTC`
        : `${WEEKDAYS[a.reportWeekday - 1]}s at ${String(a.reportHour).padStart(2, "0")}:00 UTC`;
  const N = NOTABLE_PREFIX;
  return page(
    { title: "Alerts", session: s, shell, nav: "alerts", crumbs: [["Alerts"]] },
    html`${pageHeader({
      eyebrow: "Push relay",
      title: "Alerts",
      status: statusLine(
        [
          {
            tone: activeN ? "error" : "ok",
            value: fmtNum(activeN),
            text: activeN === 1 ? "active problem" : "active problems",
            href: "#state",
          },
          ch.email
            ? {
                tone: a.emailEnabled ? "ok" : "neutral",
                value: "E-mail",
                text: a.emailEnabled ? `to ${ch.emailTo.join(", ")}` : "switched off",
              }
            : { tone: "neutral", text: "E-mail not configured" },
          ch.webhook
            ? {
                tone: a.webhookEnabled ? "ok" : "neutral",
                value: "Webhook",
                text: a.webhookEnabled ? a.webhookFormat : "switched off",
              }
            : { tone: "neutral", text: "Webhook not configured" },
          {
            tone: a.reportFrequency === "off" ? "neutral" : ch.email ? "ok" : "warn",
            value: "Report",
            text: `${report}${v.lastReportAt ? ` · last ${fmtAgo(v.lastReportAt / 1000, Date.now())}` : ""}`,
            href: "#report",
          },
        ],
        "Alerts",
      ),
      actions: html`<form method="post" action="/admin/alerts/test" class="inline">${csrfField(s)}<button class="button small"${ch.email || ch.webhook ? "" : html` disabled`}>${icon("paperPlaneTilt", 15)}Send test alert</button></form><form method="post" action="/admin/alerts/report" class="inline">${csrfField(s)}<button class="button small"${ch.email ? "" : html` disabled`}>${icon("paperPlaneTilt", 15)}Send report now</button></form>`,
    })}
${result ? notice(result.tone, result.text) : ""}
${card({
  id: "state",
  title: "Current state",
  icon: "bell",
  fold: activeN ? "open" : "closed",
  extra: activeN ? badge(`${activeN} active`, "error") : badge("all ok", "ok"),
  description:
    "Evaluated every minute. One alert per problem within the cooldown, and a resolved message when it is over.",
  body: dataList({
    label: "Alert rules",
    titleLabel: "Problem",
    statusLabel: "State",
    columns: [
      { key: "value", label: "Value" },
      { key: "since", label: "Since", card: "more" },
      { key: "sent", label: "Last alert sent", card: "more" },
    ],
    rows: Object.keys(ALERT_RULE_TEXT).map((key) => {
      const st = v.states.find((x) => x.key === key);
      return {
        key,
        title: ALERT_RULE_TEXT[key] ?? key,
        sub: html`<span class="mono">${key}</span>`,
        status: st?.active ? badge("active", "error") : badge("ok", "ok"),
        cells: {
          value: st?.value ?? "–",
          since: st?.active ? fmtTime(st.since) : "–",
          sent: st?.lastSentAt ? fmtTime(st.lastSentAt) : "never",
        },
      };
    }),
  }),
})}
<form method="post" action="/admin/alerts" class="settings-form" id="settings">
  ${csrfField(s)}<input type="hidden" name="form" value="all">
  ${formSection({
    id: "channels",
    title: "Channels",
    description: html`Destinations and passwords come from the environment only (<code>SMTP_*</code>, <code>ALERT_EMAIL_TO</code>, <code>ALERT_WEBHOOK_URL</code>) and are never shown or stored.`,
    body: html`<div class="field-row">${checkField("emailEnabled", ch.email ? "Send e-mails" : "Send e-mails (not configured)", a.emailEnabled)}${checkField("webhookEnabled", ch.webhook ? "Call the webhook" : "Call the webhook (not configured)", a.webhookEnabled)}</div>
    <div class="field-row">${selectBox(
      "webhookFormat",
      "Webhook format",
      a.webhookFormat,
      WEBHOOK_FORMATS.map((f) => [
        f,
        { json: "JSON (generic)", discord: "Discord", ntfy: "ntfy" }[f],
      ]),
    )}${numField("cooldownMinutes", "Cooldown per problem", a.cooldownMinutes, 5, 10080, "min")}</div>`,
  })}
  ${formSection({
    id: "delivery-rules",
    title: "Delivery",
    description: "Apple and Google answering badly, or refusing the relay's own credentials.",
    body: html`${checkField("providerEnabled", "Provider failing (APNs or FCM)", a.providerEnabled)}
    <p class="hint">Deliveries through one provider fail with status error this many times in a row, without a single success.</p>
    <div class="field-row">${numField("providerErrorStreak", "Failures in a row", a.providerErrorStreak, 1, 10000)}</div>
    ${checkField("errorRateEnabled", "Overall error rate", a.errorRateEnabled)}
    <p class="hint">Share of messages with status error, over all instances.</p>
    <div class="field-row">${numField("errorRatePct", "Above", a.errorRatePct, 1, 100, "%")}${numField("errorRateMinutes", "Over", a.errorRateMinutes, 5, 120, "min")}${numField("errorRateMinMessages", "With at least", a.errorRateMinMessages, 1, 1000000, "messages")}</div>
    ${checkField("credentialsEnabled", "APNs key / FCM credentials refused", a.credentialsEnabled)}
    <p class="hint">Apple or Google refuse the relay's own credentials (InvalidProviderToken, ExpiredProviderToken, Forbidden, UNAUTHENTICATED, PERMISSION_DENIED, THIRD_PARTY_AUTH_ERROR, a refused OAuth token …).</p>
    <div class="field-row">${numField("credentialsMinErrors", "At least", a.credentialsMinErrors, 1, 10000, "errors")}${numField("credentialsMinutes", "Within", a.credentialsMinutes, 5, 120, "min")}</div>`,
  })}
  ${formSection({
    id: "abuse-rules",
    title: "Abuse",
    body: html`${checkField("authEnabled", "Spike in authentication failures", a.authEnabled)}
    <p class="hint">Send requests with a bad signature, stale timestamp, unknown key or replay.</p>
    <div class="field-row">${numField("authFailures", "At least", a.authFailures, 1, 1000000, "failures")}${numField("authMinutes", "Within", a.authMinutes, 5, 120, "min")}</div>`,
  })}
  ${formSection({
    id: "operations",
    title: "Operations",
    body: html`${checkField("pauseEnabled", "Sending is paused", a.pauseEnabled)}
    <p class="hint">The kill switch is on for this long – so a forgotten pause does not go unnoticed.</p>
    <div class="field-row">${numField("pauseMinutes", "Paused for at least", a.pauseMinutes, 0, 10080, "min")}</div>
    ${checkField("staleKeyEnabled", "Registrations use an old storage key", a.staleKeyEnabled)}
    <p class="hint">After a change of <code>RELAY_STORAGE_KEY</code>, until <code>admin rotate-keys</code> has re-encrypted every registration.</p>
    ${checkField("notableEnabled", "Notable instances", a.notableEnabled)}
    <p class="hint">An instance crosses one of the thresholds below (off by default: the dashboard shows them anyway).</p>`,
  })}
  ${formSection({
    id: "notable",
    title: "Notable instances",
    description:
      "Thresholds for the instances worth a look (Overview, Instances, the alert above).",
    body: html`<div class="field-row">${numField(`${N}errorRatePct`, "Error rate in 24 h", n.errorRatePct, 1, 100, "%")}${numField(`${N}errorMinMessages`, "With at least", n.errorMinMessages, 1, 1000000, "messages")}</div>
    <div class="field-row">${numField(`${N}jumpFactor`, "Last hour above", n.jumpFactor, 1.5, 1000, "× the 7-day hourly median", "0.5")}${numField(`${N}jumpMinMessages`, "With at least", n.jumpMinMessages, 1, 1000000, "messages")}</div>
    <div class="field-row">${numField(`${N}silentDays`, "Silent: no messages for", n.silentDays, 1, 29, "days")}</div>
    <p class="hint">Silent counts only instances that sent before (statistics reach back 30 days) and still have registered devices. Defaults: ${NOTABLE_DEFAULTS.errorRatePct}%, ${NOTABLE_DEFAULTS.jumpFactor}×, ${NOTABLE_DEFAULTS.silentDays} days.</p>`,
  })}
  ${formSection({
    id: "report",
    title: "Report by e-mail",
    description: ch.email
      ? html`A summary of the period (messages, delivery rate, devices, instances, notable instances, alerts, abuse, admin actions) to ${ch.emailTo.join(", ")}. Counts and instance origins only.`
      : html`Needs e-mail (<code>SMTP_HOST</code>, <code>SMTP_FROM</code>, <code>ALERT_EMAIL_TO</code>).`,
    body: html`<div class="field-row">${selectBox(
      "reportFrequency",
      "Send",
      a.reportFrequency,
      REPORT_FREQUENCIES.map((f) => [
        f,
        { off: "Never", daily: "Every day", weekly: "Every week" }[f],
      ]),
    )}${selectBox(
      "reportHour",
      "At (UTC)",
      String(a.reportHour),
      Array.from({ length: 24 }, (_, h) => [String(h), `${String(h).padStart(2, "0")}:00`]),
    )}${selectBox(
      "reportWeekday",
      "Weekly on",
      String(a.reportWeekday),
      WEEKDAYS.map((d, i) => [String(i + 1), d]),
    )}</div>`,
  })}
  ${saveBar({
    label: "Save alert settings",
    note: html`Defaults: cooldown ${ALERT_DEFAULTS.cooldownMinutes} min, ${ALERT_DEFAULTS.providerErrorStreak} failures in a row, ${ALERT_DEFAULTS.errorRatePct}% over ${ALERT_DEFAULTS.errorRateMinutes} min. Every change is audited.`,
  })}
</form>
<p class="fine">Alerts and reports carry counts, problem names and instance origins only, never device data or IP addresses.</p>`,
  );
}
