import {
  type DeviceHistory,
  type NotableInstance,
  PLATFORM_LABEL,
  PROVIDER_LABEL,
  PROVIDERS,
  RANGE_KEYS,
  type RangeKey,
} from "../analytics.ts";
import { ALERT_DEFAULTS, NOTABLE_DEFAULTS, WEBHOOK_FORMATS } from "../settings.ts";
import { CREDENTIAL_REASONS, MESSAGE_STATUSES } from "../stats.ts";
import type { AuditEntry } from "./actions.ts";
import { assetUrl, PRELOAD_FONT } from "./assets.ts";
import type { AuthzDiagnostics } from "./authz.ts";
import { barChart, fmtValue, lineChart, rangeSwitch } from "./charts.ts";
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
import type { AlertsView, InstanceDetail, InstanceHistory, Summary, Trends } from "./summary.ts";

const ASSET_CSS = assetUrl("admin.css") ?? "/admin/assets/admin.css";
const ASSET_JS = assetUrl("admin.js") ?? "/admin/assets/admin.js";
const ICON = assetUrl("icon.svg");

type Crumb = [label: string, href?: string];

interface PageOpts {
  title: string;
  session?: AdminSession | null;
  /** JSON endpoint the client script polls for live values. */
  api?: string;
  nav?: "dashboard" | "audit" | "instance" | "alerts";
  /** Trail in the top bar (signed-in pages). */
  crumbs?: Crumb[];
  /** Extra <head> markup (meta refresh on the post-login page). */
  head?: SafeHtml;
}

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

/** Signed-in pages: the app's shell with sidebar, top bar and content column. */
export function page(o: PageOpts, body: SafeHtml): string {
  const s = o.session;
  if (!s) return entryPage(o, body);
  const who = s.email ?? s.name ?? s.sub;
  const crumbs: Crumb[] = o.crumbs ?? [[o.title]];
  const navLink = (href: string, key: PageOpts["nav"], name: IconName, label: string) =>
    html`<a href="${href}"${o.nav === key ? html` aria-current="page"` : ""}>${icon(name, 18)}${label}</a>`;
  return htmlDocument(
    o,
    html`<body>
<a class="skip" href="#main">Skip to content</a>
<div class="app">
<aside class="sidebar">
  <div class="sidebar-top"><a class="brand" href="/admin" aria-label="Flowplan push relay, dashboard">${brandMark(28)}<span>flowplan</span><small>push relay</small></a></div>
  <p class="sidebar-label" id="nav-label">Administration</p>
  <nav class="main-nav" aria-labelledby="nav-label">
    ${navLink("/admin", "dashboard", "squaresFour", "Dashboard")}
    ${navLink("/admin/alerts", "alerts", "bell", "Alerts")}
    ${navLink("/admin/audit", "audit", "clockCounterClockwise", "Audit log")}
  </nav>
  <form method="post" action="/admin/logout" class="sidebar-user">
    <input type="hidden" name="csrf" value="${s.csrf}">
    <span class="avatar" aria-hidden="true">${initial(s)}</span>
    <span class="who" title="${s.sub}"><strong>${who}</strong><small>Relay administrator</small></span>
    <button type="submit" class="icon-button" title="Sign out" aria-label="Sign out">${icon("signOut", 18)}</button>
  </form>
</aside>
<div class="content">
  <header class="topbar">
    <nav class="breadcrumb" aria-label="Breadcrumb"><span>Push relay</span>${crumbs.map(
      ([label, href], i) =>
        html`<span class="sep" aria-hidden="true">/</span>${
          i === crumbs.length - 1
            ? html`<span aria-current="page">${label}</span>`
            : html`<a href="${href ?? "/admin"}">${label}</a>`
        }`,
    )}</nav>
    <span class="topbar-note">Every action is audited</span>
  </header>
  <main id="main" class="page"${o.api ? html` data-api="${o.api}"` : ""}>
<p id="live-status" class="live-toast" role="status" hidden></p>
${body}
  </main>
</div>
</div>
</body>`,
  );
}

/** Signed-out pages: the app's sign-in screen (brand top left, one centred card). */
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

function liveBadge(): SafeHtml {
  return html`<span class="live-badge live" id="live-badge"><span data-live-text>Live</span><span class="muted">· every 5 s</span></span>`;
}

function pageHead(
  name: IconName,
  title: string,
  description: SafeHtml | string,
  actions: SafeHtml | "" = "",
  tone = "",
): SafeHtml {
  return html`<div class="page-head">
  <span class="head-icon${tone ? ` ${tone}` : ""}" aria-hidden="true">${icon(name, 24)}</span>
  <div><h1 class="break">${title}</h1><p>${description}</p></div>
  ${actions ? html`<div class="head-actions">${actions}</div>` : ""}
</div>`;
}

function cardHead(title: string, description?: SafeHtml | string, extra?: SafeHtml): SafeHtml {
  return html`<header class="card-head"><div><h2>${title}</h2>${description ? html`<p>${description}</p>` : ""}</div>${extra ?? ""}</header>`;
}

function empty(title: string, text: string, name: IconName = "tray"): SafeHtml {
  return html`<div class="empty"><span class="tone-icon" aria-hidden="true">${icon(name, 18)}</span><div><strong>${title}</strong><p>${text}</p></div></div>`;
}

export function loginPage(issuerHost: string, notice?: string): string {
  return entryPage(
    { title: "Sign in" },
    html`<h1>Push relay<br>administration</h1>
  <p>Sign in with your organisation's identity provider (${issuerHost}).</p>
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

const STATUS_LABEL: Record<string, string> = {
  ok: "ok",
  gone: "gone",
  forbidden: "forbidden",
  invalid: "invalid",
  rate_limited: "rate limited",
  error: "error",
};

/** Badge tone of a delivery result (the app's status badges). */
const STATUS_TONE: Record<string, string> = {
  ok: "ok",
  gone: "",
  forbidden: "",
  invalid: "",
  rate_limited: "warn",
  error: "error",
};

function kv(obj: Record<string, number>, path: string, empty = "none"): SafeHtml {
  const entries = Object.entries(obj).sort((a, b) => b[1] - a[1]);
  if (entries.length === 0) return html`<p class="muted small" data-kv="${path}">${empty}</p>`;
  return html`<dl class="kv" data-kv="${path}">${entries.map(
    ([k, v]) => html`<dt>${k}</dt><dd>${fmtNum(v)}</dd>`,
  )}</dl>`;
}

function sum(r: Record<string, number>): number {
  return Object.values(r).reduce((a, b) => a + b, 0);
}

type ProviderState = "off" | "bad" | "good" | "idle";

function providerState(p: Summary["providers"]["apns"]): ProviderState {
  return !p.configured
    ? "off"
    : p.lastErrorAt && (!p.lastOkAt || p.lastErrorAt > p.lastOkAt)
      ? "bad"
      : p.lastOkAt
        ? "good"
        : "idle";
}

const PROVIDER_TONE: Record<ProviderState, string> = {
  off: "",
  bad: "error",
  good: "ok",
  idle: "info",
};

function providerTile(
  name: string,
  key: "apns" | "fcm",
  logo: IconName,
  p: Summary["providers"]["apns"],
  now: number,
) {
  const state = providerState(p);
  const label = {
    off: "not configured",
    bad: "last delivery failed",
    good: "delivering",
    idle: "no traffic yet",
  }[state];
  return html`<div class="health-tile ${PROVIDER_TONE[state]}" data-health="${key}">
  <span class="tone-icon" aria-hidden="true">${icon(logo, 17)}</span>
  <div class="tile-text"><strong>${name}</strong><small>${label}</small>
  <small>last ok <span data-k="providers.${key}.lastOkAt" data-fmt="agoms">${p.lastOkAt ? fmtAgo(p.lastOkAt / 1000, now) : "never"}</span> · last error <span data-k="providers.${key}.lastErrorAt" data-fmt="agoms">${p.lastErrorAt ? fmtAgo(p.lastErrorAt / 1000, now) : "never"}</span>
  <span class="mono" data-k="providers.${key}.lastErrorReason">${p.lastErrorReason ?? ""}</span></small></div>
</div>`;
}

function csrfField(s: AdminSession): SafeHtml {
  return html`<input type="hidden" name="csrf" value="${s.csrf}">`;
}

function reasonField(placeholder = "Reason (required, kept in the audit log)"): SafeHtml {
  return html`<input name="reason" required minlength="3" maxlength="500" placeholder="${placeholder}" aria-label="Reason (kept in the audit log)" autocomplete="off">`;
}

function durationSelect(allowPermanent: boolean): SafeHtml {
  return html`<select name="duration" aria-label="Duration">
  ${allowPermanent ? html`<option value="permanent">until unblocked</option>` : ""}
  <option value="1h">1 hour</option>
  <option value="24h"${allowPermanent ? "" : html` selected`}>24 hours</option>
  <option value="7d">7 days</option>
  <option value="30d">30 days</option>
</select>`;
}

function auditTable(entries: AuditEntry[], withIp: boolean): SafeHtml {
  if (entries.length === 0)
    return html`<div class="card-body">${empty("No admin actions yet", "Sign-ins, sign-outs and every action appear here.", "clockCounterClockwise")}</div>`;
  return html`<div class="table-scroll"><table class="audit">
<thead><tr><th>#</th><th>When</th><th>Who</th><th>Action</th><th>Target</th><th>Reason</th>${withIp ? html`<th>IP</th><th>Details</th>` : ""}</tr></thead>
<tbody>${entries.map(
    (e) => html`<tr>
  <td class="mono">${e.id}</td><td class="nowrap">${fmtTime(e.at)}</td><td>${e.actor}</td>
  <td><span class="tag">${e.action}</span></td><td class="mono break">${e.target ?? ""}</td><td>${e.reason ?? ""}</td>
  ${withIp ? html`<td class="mono">${e.ip ?? ""}</td><td class="mono small break">${e.details ? JSON.stringify(e.details) : ""}</td>` : ""}
</tr>`,
  )}</tbody></table></div>`;
}

function topRows(top: Summary["top"], now: number, blocked: Set<string>): SafeHtml {
  if (top.length === 0) return html`<tr><td colspan="6" class="empty">No instances yet.</td></tr>`;
  return html`${top.map(
    (t) => html`<tr>
  <td class="break"><a href="/admin/instance?origin=${encodeURIComponent(t.instance)}">${t.instance}</a>${blocked.has(t.instance) ? html`<span class="badge error">blocked</span>` : ""}</td>
  <td class="num">${fmtNum(t.messages1h)}</td><td class="num">${fmtNum(t.messages24h)}</td>
  <td class="num">${fmtNum(t.devices)}</td><td class="num">${fmtPct(t.errors24h, t.messages24h)}</td>
  <td class="nowrap">${t.lastSeen ? fmtAgo(t.lastSeen, now) : "–"}</td>
</tr>`,
  )}`;
}

/** One line on the state of the relay, as the app's live strip says it. */
function relayState(d: Summary): { tone: string; icon: IconName; text: string } {
  const problems: string[] = [];
  if (d.paused) problems.push("Sending is paused");
  if (!d.dbOk) problems.push("Database unavailable");
  if (providerState(d.providers.apns) === "bad") problems.push("APNs: last delivery failed");
  if (providerState(d.providers.fcm) === "bad") problems.push("FCM: last delivery failed");
  if (problems.length) return { tone: "error", icon: "xCircleBold", text: problems.join(" · ") };
  if (!d.providers.apns.configured && !d.providers.fcm.configured)
    return { tone: "warn", icon: "warningCircleBold", text: "No push provider configured" };
  return { tone: "ok", icon: "checkCircleBold", text: "All fine" };
}

export function dashboardPage(
  s: AdminSession,
  d: Summary,
  t: Trends,
  done?: { id: number; text: string },
): string {
  const now = d.generatedAt;
  const m = d.messages;
  const hourTotal = sum(m.lastHour);
  const blockedSet = new Set(d.blocked.map((b) => b.origin));
  const state = relayState(d);
  return page(
    {
      title: "Dashboard",
      session: s,
      api: "/admin/api/summary",
      nav: "dashboard",
      crumbs: [["Dashboard"]],
    },
    html`
${pageHead("paperPlaneTilt", "Push relay", "Deliveries, registrations and abuse controls of this relay.", liveBadge())}
${done ? html`<p class="callout ok" role="status">${icon("checkCircleBold", 18)}<span>Done (audit #${done.id}): ${done.text}</span></p>` : ""}
<div id="paused-banner" class="callout error" role="alert"${d.paused ? "" : html` hidden`}>
  ${icon("pauseCircle", 20)}
  <p class="break"><strong>Sending is paused.</strong> Every <code>POST /v1/send</code> answers
  <code>503 relay_paused</code>.
  <span data-k="paused.reason">${d.paused?.reason ?? ""}</span> (by <span data-k="paused.by">${d.paused?.by ?? ""}</span>)</p>
</div>

<section class="live-strip" aria-label="State of the relay">
  <div class="live-strip-state">
    <div class="state-head ${state.tone}">
      <span class="tone-icon" aria-hidden="true">${icon(state.icon, 20)}</span>
      <div><strong>${state.text}</strong>
      <small>v${d.version}${d.commit ? html` · <span class="mono">${d.commit.slice(0, 12)}</span>` : ""} · running for <span data-k="uptimeSeconds" data-fmt="dur">${fmtDuration(d.uptimeSeconds)}</span></small></div>
    </div>
    <div class="kpi-grid">
      <div class="kpi"><strong data-k="@msgHour">${fmtNum(hourTotal)}</strong><span>Messages, last hour</span></div>
      <div class="kpi"><strong data-k="@errHour">${fmtPct(m.lastHour.error ?? 0, hourTotal)}</strong><span>Error rate (1 h)</span></div>
      <div class="kpi"><strong data-k="devices.total" data-fmt="num">${fmtNum(d.devices.total)}</strong><span>Registered devices</span></div>
      <div class="kpi"><strong data-k="devices.instances" data-fmt="num">${fmtNum(d.devices.instances)}</strong><span>Instances</span></div>
    </div>
  </div>
  <div class="live-strip-chart">
    <header><h2>Messages per minute</h2><span class="muted small">last 60 minutes</span></header>
    <div class="chart">
      <span class="chart-max">max <span id="max-msg">${fmtNum(Math.max(0, ...m.perMinute))}</span>/min</span>
      ${sparkline(m.perMinute, "s-all", "messages per minute, last 60 minutes", "messages.perMinute", { tall: true, maxId: "max-msg" })}
      <div class="chart-axis" aria-hidden="true"><span>60 min ago</span><span>30 min</span><span>now</span></div>
    </div>
  </div>
</section>

${activeAlertsCallout(t)}
${notableCard(t.notable, t.notableSettings)}

<h2 class="group-title">Delivery</h2>
<section class="health-tiles" aria-label="Health">
  ${providerTile("APNs (iOS)", "apns", "appleLogo", d.providers.apns, now)}
  ${providerTile("FCM (Android)", "fcm", "androidLogo", d.providers.fcm, now)}
  <div class="health-tile ${d.dbOk ? "ok" : "error"}"><span class="tone-icon" aria-hidden="true">${icon("database", 17)}</span>
    <div class="tile-text"><strong>Database</strong><small>${d.dbOk ? "ok" : "unavailable"}</small></div></div>
  <div class="health-tile info"><span class="tone-icon" aria-hidden="true">${icon("clock", 17)}</span>
    <div class="tile-text"><strong>Uptime</strong><small><span data-k="uptimeSeconds" data-fmt="dur">${fmtDuration(d.uptimeSeconds)}</span> · <span class="mono">${d.version}${d.commit ? html` · ${d.commit.slice(0, 12)}` : ""}</span></small></div></div>
</section>

<section class="card">
  ${cardHead("Delivery results", "Per minute over the last 60 minutes, with the last hour and the last 24 hours.")}
  <div class="card-body"><div class="kpi-grid statuses">
  ${MESSAGE_STATUSES.map(
    (st) => html`<div class="kpi">
    <span class="badge ${STATUS_TONE[st] ?? ""}">${STATUS_LABEL[st]}</span>
    <div class="value"><span data-k="messages.lastHour.${st}" data-fmt="num">${fmtNum(m.lastHour[st] ?? 0)}</span> <small>/ h</small></div>
    ${sparkline(m.byStatusPerMinute[st] ?? [], `st-${st}`, `${st} per minute`, `messages.byStatusPerMinute.${st}`)}
    <small>24 h: <span data-k="messages.last24h.${st}" data-fmt="num">${fmtNum(m.last24h[st] ?? 0)}</span></small>
  </div>`,
  )}
  </div></div>
</section>

${trendsSection(t)}

<h2 class="group-title">Traffic</h2>
<section class="kpi-grid cards">
  <div class="kpi"><strong data-k="devices.new24h" data-fmt="num">${fmtNum(d.devices.new24h)}</strong><span>New registrations, 24 h</span>
    <small><span data-k="devices.total" data-fmt="num">${fmtNum(d.devices.total)}</span> devices in all</small>
    ${kv(d.devices.byPlatform, "devices.byPlatform")}</div>
  <div class="kpi"><strong data-k="@authHour">${fmtNum(sum(d.authFailures.lastHour))}</strong><span>Auth failures, last hour</span>
    ${sparkline(d.authFailures.perMinute, "s-bad", "auth failures per minute", "authFailures.perMinute")}${kv(d.authFailures.lastHour, "authFailures.lastHour")}</div>
  <div class="kpi"><strong data-k="@rlHour">${fmtNum(sum(d.rateLimited.lastHour))}</strong><span>Rate-limit hits, last hour</span>
    ${sparkline(d.rateLimited.perMinute, "s-warn", "rate-limit hits per minute", "rateLimited.perMinute")}${kv(d.rateLimited.lastHour, "rateLimited.lastHour")}</div>
  <div class="kpi"><strong>${fmtNum(sum(d.refused.lastHour))}</strong><span>Refused, last hour</span>
    <small>blocked instances and IP ranges</small>${kv(d.refused.lastHour, "refused.lastHour")}</div>
</section>

<section class="card">
  ${cardHead("Top instances", "By messages in the last 24 hours.")}
  <div class="table-scroll"><table>
    <thead><tr><th>Instance</th><th class="num">Msgs 1 h</th><th class="num">Msgs 24 h</th><th class="num">Devices</th><th class="num">Errors 24 h</th><th>Last seen</th></tr></thead>
    <tbody data-table="top">${topRows(d.top, now, blockedSet)}</tbody>
  </table></div>
</section>

<h2 class="group-title">Controls</h2>
<section class="grid2">
  <div class="card danger-zone">
    ${cardHead("Emergency", "Stops every delivery at once. Registrations keep working.")}
    <div class="card-body">
    <div class="control">${
      d.paused
        ? html`<h3>Resume sending</h3><p>Sending has been paused since ${fmtTime(d.paused.since)} by ${d.paused.by}.</p>
    <form method="post" action="/admin/action" class="inline-form">${csrfField(s)}
      <input type="hidden" name="action" value="resume_sending"><input type="hidden" name="step" value="review">
      ${reasonField()}<button class="button primary">${icon("playCircle", 17)}Resume sending…</button></form>`
        : html`<h3>Kill switch</h3><p>Every send request is refused with <code>503 relay_paused</code>
      (Retry-After 300 s) until resumed. Use it if credentials leak or the relay is abused at scale.</p>
    <form method="post" action="/admin/action" class="inline-form">${csrfField(s)}
      <input type="hidden" name="action" value="pause_sending"><input type="hidden" name="step" value="review">
      ${reasonField()}<button class="button danger">${icon("pauseCircle", 17)}Pause all sending…</button></form>`
    }</div>
    <div class="control"><h3>Maintenance</h3><p>Deletes registrations whose expiry has passed, and expired blocks.</p>
    <form method="post" action="/admin/action" class="inline-form">${csrfField(s)}
      <input type="hidden" name="action" value="purge_expired"><input type="hidden" name="step" value="review">
      ${reasonField()}<button class="button">${icon("broom", 17)}Purge expired registrations…</button></form></div>
    </div>
  </div>
  <div class="card">
    ${cardHead("Block", "Refuse an instance, or registrations from an IP range. Every step is confirmed and audited.")}
    <div class="card-body">
    <div class="control"><h3>Block an instance</h3>
    <form method="post" action="/admin/action" class="inline-form">${csrfField(s)}
      <input type="hidden" name="action" value="block_instance"><input type="hidden" name="step" value="review">
      <input name="origin" required placeholder="https://instance.example.com" aria-label="Instance origin" autocomplete="off" maxlength="255">
      ${durationSelect(true)}${reasonField()}<button class="button danger">${icon("prohibit", 17)}Block…</button></form></div>
    <div class="control"><h3>Block an IP range for registrations</h3>
    <form method="post" action="/admin/action" class="inline-form">${csrfField(s)}
      <input type="hidden" name="action" value="block_ip"><input type="hidden" name="step" value="review">
      <input name="cidr" required placeholder="203.0.113.7 or 203.0.113.0/24" aria-label="IP address or range" autocomplete="off" maxlength="64">
      ${durationSelect(false)}${reasonField()}<button class="button danger">${icon("prohibit", 17)}Block…</button></form></div>
    </div>
  </div>
</section>

<section class="card">
  ${cardHead("Blocked instances", "Their send requests are refused.")}
  ${
    d.blocked.length === 0
      ? html`<div class="card-body">${empty("No blocked instances", "Every instance may send.", "shieldCheck")}</div>`
      : html`<div class="table-scroll"><table><thead><tr><th>Instance</th><th>Since</th><th>Until</th><th>By</th><th>Reason</th><th><span class="sr-only">Unblock</span></th></tr></thead><tbody>
    ${d.blocked.map(
      (
        b,
      ) => html`<tr><td class="break"><a href="/admin/instance?origin=${encodeURIComponent(b.origin)}">${b.origin}</a></td>
      <td class="nowrap">${fmtTime(b.createdAt)}</td><td class="nowrap">${b.expiresAt ? fmtTime(b.expiresAt) : "permanent"}</td>
      <td>${b.createdBy ?? "–"}</td><td>${b.reason ?? ""}</td>
      <td><form method="post" action="/admin/action" class="row-form">${csrfField(s)}
        <input type="hidden" name="action" value="unblock_instance"><input type="hidden" name="step" value="review">
        <input type="hidden" name="origin" value="${b.origin}">${reasonField("Reason")}<button class="button compact">Unblock…</button></form></td></tr>`,
    )}</tbody></table></div>`
  }
</section>
<section class="card">
  ${cardHead("Blocked IP ranges", "Registrations only.")}
  ${
    d.blockedIps.length === 0
      ? html`<div class="card-body">${empty("No blocked IP ranges", "Registrations are accepted from every address.", "shieldCheck")}</div>`
      : html`<div class="table-scroll"><table><thead><tr><th>Range</th><th>Until</th><th>By</th><th>Reason</th><th><span class="sr-only">Unblock</span></th></tr></thead><tbody>
    ${d.blockedIps.map(
      (
        b,
      ) => html`<tr><td class="mono">${b.cidr}</td><td class="nowrap">${fmtTime(b.expiresAt)}</td><td>${b.createdBy ?? "–"}</td><td>${b.reason ?? ""}</td>
      <td><form method="post" action="/admin/action" class="row-form">${csrfField(s)}
        <input type="hidden" name="action" value="unblock_ip"><input type="hidden" name="step" value="review">
        <input type="hidden" name="cidr" value="${b.cidr}">${reasonField("Reason")}<button class="button compact">Unblock…</button></form></td></tr>`,
    )}</tbody></table></div>`
  }
</section>

<section class="card">
  ${cardHead("Recent admin actions", undefined, html`<a class="fix-link" href="/admin/audit">Full audit log${icon("arrowRight", 14)}</a>`)}
  ${auditTable(d.audit, false)}
</section>
<p class="fine">Live values refresh every 5 s. Updated <span data-k="generatedAt" data-fmt="clock">${new Date(now).toISOString().slice(11, 19)} UTC</span>.</p>
`,
  );
}

export function instancePage(s: AdminSession, d: InstanceDetail, h: InstanceHistory): string {
  const now = d.generatedAt;
  const t24 = sum(d.messages.last24h);
  const enc = encodeURIComponent(d.instance);
  return page(
    {
      title: d.instance,
      session: s,
      api: `/admin/api/instance?origin=${enc}`,
      nav: "instance",
      crumbs: [["Dashboard", "/admin"], ["Instance"]],
    },
    html`
<nav class="crumbs" aria-label="Breadcrumb"><a href="/admin">Dashboard</a>${icon("caretRight", 12)}<span>Instance</span></nav>
${pageHead("globe", d.instance, "Registrations, deliveries and recent events of this Flowplan instance.", liveBadge())}
${
  d.blocked
    ? html`<p class="callout error" role="alert">${icon("prohibit", 18)}<span><strong>Blocked</strong> since ${fmtTime(d.blocked.createdAt)} ${d.blocked.expiresAt ? html`until ${fmtTime(d.blocked.expiresAt)}` : "until unblocked"}, by ${d.blocked.createdBy ?? "–"}: ${d.blocked.reason ?? ""}</span></p>`
    : ""
}
<section class="kpi-grid cards">
  <div class="kpi"><strong data-k="devices.total" data-fmt="num">${fmtNum(d.devices.total)}</strong><span>Devices</span>
    ${kv(d.devices.byPlatform, "devices.byPlatform")}${kv(d.devices.byEnvironment, "devices.byEnvironment")}</div>
  <div class="kpi"><strong>${fmtNum(t24)}</strong><span>Messages, 24 h</span>
    ${sparkline(d.messages.perHour, "s-all", "messages per hour", "messages.perHour")}<small>per hour · errors ${fmtPct(d.messages.last24h.error ?? 0, t24)}</small></div>
  <div class="kpi"><strong data-k="@msgHour">${fmtNum(sum(d.messages.lastHour))}</strong><span>Messages, last hour</span>
    ${sparkline(d.messages.perMinute, "s-all", "messages per minute", "messages.perMinute")}${kv(d.messages.lastHour, "messages.lastHour")}</div>
  <div class="kpi"><strong>${fmtNum(d.registrations24h)}</strong><span>Registrations, 24 h</span>
    <dl class="kv"><dt>first</dt><dd>${fmtTime(d.devices.firstRegistered)}</dd><dt>latest</dt><dd>${fmtTime(d.devices.lastRegistered)}</dd><dt>last used</dt><dd>${fmtAgo(d.devices.lastUsed, now)}</dd></dl></div>
</section>
${
  h.notable.length
    ? html`<p class="callout warn" role="status">${icon("warningCircleBold", 18)}<span><strong>Notable:</strong> ${h.notable.map((n) => n.detail).join(" · ")}</span></p>`
    : ""
}
${instanceHistorySection(d, h)}
<section class="grid2">
  <div class="card">${cardHead("Results", "Deliveries by result.")}
    <div class="table-scroll"><table><thead><tr><th>Status</th><th class="num">1 h</th><th class="num">24 h</th><th class="num">30 d</th></tr></thead><tbody>
    ${MESSAGE_STATUSES.map(
      (
        st,
      ) => html`<tr><td><span class="badge ${STATUS_TONE[st] ?? ""}">${STATUS_LABEL[st]}</span></td><td class="num">${fmtNum(d.messages.lastHour[st] ?? 0)}</td>
      <td class="num">${fmtNum(d.messages.last24h[st] ?? 0)}</td><td class="num">${fmtNum(d.messages.last30d[st] ?? 0)}</td></tr>`,
    )}</tbody></table></div>
    <div class="card-body"><div class="control"><h3>Auth failures, 24 h</h3>${kv(d.authFailures24h, "authFailures24h")}</div>
    <div class="control"><h3>Rate-limit hits, 24 h</h3>${kv(d.rateLimited24h, "rateLimited24h")}</div></div>
  </div>
  <div class="card danger-zone">${cardHead("Actions", "Confirmed on the next page and kept in the audit log.")}
    <div class="card-body">
    <div class="control">${
      d.blocked
        ? html`<h3>Unblock</h3><form method="post" action="/admin/action" class="inline-form">${csrfField(s)}
      <input type="hidden" name="action" value="unblock_instance"><input type="hidden" name="step" value="review">
      <input type="hidden" name="origin" value="${d.instance}">${reasonField()}<button class="button primary">Unblock…</button></form>`
        : html`<h3>Block this instance</h3><form method="post" action="/admin/action" class="inline-form">${csrfField(s)}
      <input type="hidden" name="action" value="block_instance"><input type="hidden" name="step" value="review">
      <input type="hidden" name="origin" value="${d.instance}">${durationSelect(true)}${reasonField()}<button class="button danger">${icon("prohibit", 17)}Block instance…</button></form>`
    }</div>
    <div class="control"><h3>Delete registrations</h3><form method="post" action="/admin/action" class="inline-form">${csrfField(s)}
      <input type="hidden" name="action" value="delete_instance"><input type="hidden" name="step" value="review">
      <input type="hidden" name="origin" value="${d.instance}">${reasonField()}<button class="button danger">${icon("trash", 17)}Delete all ${fmtNum(d.devices.total)} registrations…</button></form></div>
    </div>
  </div>
</section>
<section class="card">${cardHead("Recent events", "In memory since the start, anonymized: hashed short device ids, truncated IPs.")}
  <div class="table-scroll"><table><thead><tr><th>When</th><th>Event</th><th>Detail</th><th>Device</th><th>IP</th></tr></thead>
  <tbody data-table="events">${
    d.events.length === 0
      ? html`<tr><td colspan="5" class="empty">No events since the relay started.</td></tr>`
      : d.events.map(
          (e) =>
            html`<tr><td class="nowrap">${fmtAgo(e.at / 1000, now)}</td><td><span class="tag">${e.kind}</span></td><td>${e.detail}</td><td class="mono">${e.device ?? ""}</td><td class="mono">${e.ip ?? ""}</td></tr>`,
        )
  }</tbody></table></div>
</section>`,
  );
}

export function auditPage(
  s: AdminSession,
  entries: AuditEntry[],
  nextBefore: number | null,
): string {
  return page(
    { title: "Audit log", session: s, nav: "audit", crumbs: [["Audit log"]] },
    html`${pageHead("clockCounterClockwise", "Audit log", "Append-only: the database refuses updates and deletes of audit rows. Sign-ins, sign-outs and every action are recorded.")}
<section class="card">${auditTable(entries, true)}
${nextBefore ? html`<div class="card-body actions"><a class="button compact" href="/admin/audit?before=${nextBefore}">Older entries${icon("arrowRight", 15)}</a></div>` : ""}
</section>`,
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
}

export function confirmPage(s: AdminSession, c: ConfirmView): string {
  return page(
    { title: `Confirm: ${c.title}`, session: s, crumbs: [["Dashboard", "/admin"], ["Confirm"]] },
    html`<nav class="crumbs" aria-label="Breadcrumb"><a href="/admin">Dashboard</a>${icon("caretRight", 12)}<span>Confirm</span></nav>
${pageHead(c.danger ? "warning" : "shieldCheck", c.title, c.description, "", c.danger ? "danger" : "")}
<section class="card${c.danger ? " danger-zone" : ""} confirm">
  ${cardHead("What happens")}
  <div class="card-body">
  <ul>${c.consequences.map((x) => html`<li>${x}</li>`)}</ul>
  <dl class="kv wide">${Object.entries(c.fields).map(([k, v]) => html`<dt>${k}</dt><dd class="break">${v}</dd>`)}</dl>
  <form method="post" action="/admin/action" class="actions">
    ${csrfField(s)}
    <input type="hidden" name="action" value="${c.action}">
    <input type="hidden" name="step" value="execute">
    <input type="hidden" name="confirm" value="${c.token}">
    ${Object.entries(c.fields).map(([k, v]) => html`<input type="hidden" name="${k}" value="${v}">`)}
    <button type="submit" class="button ${c.danger ? "danger-solid" : "primary"}">Confirm: ${c.title}</button>
    <a class="button" href="/admin">Cancel</a>
  </form>
  <p class="fine">This confirmation expires in 5 minutes.</p>
  </div>
</section>`,
  );
}

// ---- analytics: trends, notable instances, instance history, alerts ----------

/** Badge tone and bar colour class per delivery status. */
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

function totalsExtra(totals: Record<string, number>): Record<string, string> {
  return Object.fromEntries(Object.entries(totals).map(([k, v]) => [k, fmtNum(v)]));
}

function activeAlertsCallout(t: Trends): SafeHtml {
  if (t.activeAlerts.length === 0) return html``;
  return html`<p class="callout error" role="alert">${icon("bell", 18)}<span><strong>${t.activeAlerts.length === 1 ? "1 active alert" : `${t.activeAlerts.length} active alerts`}:</strong>
  ${t.activeAlerts.map((a, i) => html`${i ? " · " : ""}<span class="mono">${a.key}</span> (${a.value ?? ""}, since ${fmtTime(a.since)})`)}
  <a class="fix-link" href="/admin/alerts">Alerts${icon("arrowRight", 14)}</a></span></p>`;
}

const NOTABLE_LABEL: Record<NotableInstance["kind"], [string, string]> = {
  errors: ["high error rate", "error"],
  jump: ["volume jump", "warn"],
  silent: ["silent", ""],
};

function notableCard(list: NotableInstance[], ns: Trends["notableSettings"]): SafeHtml {
  const rules = `Error rate ≥ ${ns.errorRatePct}% in 24 h (≥ ${fmtNum(ns.errorMinMessages)} messages) · last hour > ${ns.jumpFactor}× the 7-day hourly median (≥ ${fmtNum(ns.jumpMinMessages)} messages) · silent for ${ns.silentDays} days with devices left.`;
  return html`<section class="card" id="notable">
  ${cardHead("Notable instances", rules, html`<a class="fix-link" href="/admin/alerts#notable">Thresholds${icon("arrowRight", 14)}</a>`)}
  ${
    list.length === 0
      ? html`<div class="card-body">${empty("Nothing notable", "No instance crosses a threshold right now.", "shieldCheck")}</div>`
      : html`<div class="table-scroll"><table><thead><tr><th>Instance</th><th>Why</th><th>What</th></tr></thead><tbody>${list.map(
          (
            n,
          ) => html`<tr><td class="break"><a href="/admin/instance?origin=${encodeURIComponent(n.instance)}">${n.instance}</a></td>
      <td><span class="badge ${NOTABLE_LABEL[n.kind][1]}">${NOTABLE_LABEL[n.kind][0]}</span></td><td>${n.detail}</td></tr>`,
        )}</tbody></table></div>`
  }
</section>`;
}

function deviceCharts(dv: DeviceHistory, scope: string): SafeHtml {
  const changeTotals: Record<string, number> = {};
  for (const sr of dv.changes.series)
    changeTotals[sr.key] = sr.values.reduce((a: number, b) => a + (b ?? 0), 0);
  return html`<div class="chart-grid">
    <div><h3>Active devices by platform</h3><p class="chart-note">Used within 30 days, daily snapshot.</p>
    ${lineChart(dv.active, { label: `active devices per day, ${scope}`, cls: PLATFORM_CLS, empty: "No daily snapshot yet: the first one is written when the relay starts, then every hour." })}</div>
    <div><h3>New and removed per day</h3><p class="chart-note">Above the line: new registrations. Below: removed.</p>
    ${barChart(dv.changes, { label: `new and removed devices per day, ${scope}`, negative: ["gone", "expired", "deleted"], cls: CHANGE_CLS, extra: totalsExtra(changeTotals), empty: "No registrations or removals in this period." })}</div>
  </div>
  ${
    dv.table.length
      ? html`<div class="table-scroll"><table><thead><tr><th>Platform</th><th>Environment</th><th class="num">Registered</th><th class="num">Active (30 d)</th><th class="num">New</th><th class="num">Gone</th><th class="num">Expired</th><th class="num">Unregistered or deleted</th></tr></thead><tbody>${dv.table.map(
          (
            r,
          ) => html`<tr><td>${PLATFORM_LABEL[r.platform] ?? r.platform}</td><td><span class="tag">${r.environment}</span></td>
          <td class="num">${fmtNum(r.total)}</td><td class="num">${fmtNum(r.active)}</td><td class="num">${fmtNum(r.registered)}</td>
          <td class="num">${fmtNum(r.gone)}</td><td class="num">${fmtNum(r.expired)}</td><td class="num">${fmtNum(r.deleted)}</td></tr>`,
        )}</tbody></table></div>`
      : ""
  }`;
}

function trendsSection(t: Trends): SafeHtml {
  const o = t.overview;
  const msgTotal = Object.values(o.totals).reduce((a, b) => a + b, 0);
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
  const reasonCard = (p: (typeof PROVIDERS)[number]) => {
    const rt = o.reasonTotals[p];
    const extra: Record<string, string> = {};
    const cls: Record<string, string> = {};
    const palette = ["c1", "c2", "c4", "c5", "c3"];
    let next = 0;
    for (const sr of o.errorReasons[p].series) {
      extra[sr.key] = fmtNum(sr.values.reduce((a: number, b) => a + (b ?? 0), 0));
      const [, status, reason = ""] = sr.key.split(":");
      // Credential errors always in the error colour, so an incident stands out.
      cls[sr.key] =
        status === "error" && CREDENTIAL_REASONS[p].includes(reason)
          ? "ccred"
          : sr.key.endsWith(":other")
            ? "cother"
            : (palette[next++ % palette.length] as string);
    }
    return html`<div><h3>${PROVIDER_LABEL[p]}: failures by reason</h3>
    <p class="chart-note">Status error and invalid, by the provider's reason.${o.credentialErrors[p] ? html` <span class="badge error">${fmtNum(o.credentialErrors[p])} credential errors</span>` : ""}</p>
    ${barChart(o.errorReasons[p], { label: `${PROVIDER_LABEL[p]} failures by reason`, extra, cls, empty: rt.length ? "No failures in this period." : `No ${PROVIDER_LABEL[p]} failures in this period.` })}</div>`;
  };
  return html`<div class="group-head" id="trends"><h2 class="group-title">Trends</h2>${rangeSwitch("/admin", o.range, RANGE_KEYS, "#trends")}</div>
<section class="card">
  ${cardHead("Messages by result", html`${o.label}: <strong>${fmtNum(msgTotal)}</strong> messages, ${fmtPct(o.totals.error ?? 0, msgTotal)} errors. Hover a bar for its numbers.`)}
  <div class="card-body">${barChart(o.messages, { label: `messages by result, ${RANGE_TEXT[o.range]}`, cls: STATUS_CLS, extra: totalsExtra(o.totals), empty: "No messages in this period." })}</div>
</section>
<section class="card">
  ${cardHead("Providers", "Delivered share and response time of Apple's and Google's push services.")}
  <div class="card-body"><div class="chart-grid">
    <div><h3>Delivery rate</h3><p class="chart-note">Delivered ÷ handed to the provider (ok, gone, invalid, error).</p>
    ${lineChart(o.successRate, { label: `delivery rate per provider, ${RANGE_TEXT[o.range]}`, format: "pct", yMax: 100, cls: PROVIDER_CLS, extra: successExtra, empty: "No deliveries in this period." })}</div>
    <div><h3>Response time</h3><p class="chart-note">p50 (solid) and p95 (dashed) per request, incl. one retry.</p>
    ${lineChart(o.latency, { label: `provider response time, ${RANGE_TEXT[o.range]}`, format: "ms", cls: PROVIDER_CLS, extra: latExtra, empty: "No provider requests in this period." })}</div>
    ${reasonCard("apns")}
    ${reasonCard("fcm")}
  </div></div>
</section>
<section class="card">
  ${cardHead("Devices", html`Registrations per day, ${t.devices.days} days${t.range === "1h" || t.range === "24h" ? " (daily data: shown for 7 days)" : ""}. Counts only, no per-device history.`)}
  <div class="card-body">${deviceCharts(t.devices, "all instances")}</div>
</section>`;
}

function instanceHistorySection(d: InstanceDetail, h: InstanceHistory): SafeHtml {
  const total = Object.values(h.totals).reduce((a, b) => a + b, 0);
  const base = `/admin/instance?origin=${encodeURIComponent(d.instance)}`;
  return html`<div class="group-head" id="history"><h2 class="group-title">History</h2>${rangeSwitch(base, h.range, ["24h", "7d", "30d"], "#history")}</div>
<section class="card">
  ${cardHead("Messages by result", html`${RANGE_TEXT[h.range]}: <strong>${fmtNum(total)}</strong> messages, ${fmtPct(h.totals.error ?? 0, total)} errors · last message ${h.lastMessage ? fmtAgo(h.lastMessage, d.generatedAt) : "none in 30 days"} · last device activity ${fmtAgo(d.devices.lastUsed, d.generatedAt)}.`)}
  <div class="card-body">${barChart(h.messages, { label: `messages by result of ${d.instance}`, cls: STATUS_CLS, extra: totalsExtra(h.totals), empty: "No messages in this period." })}</div>
</section>
<section class="card">
  ${cardHead("Devices", `Per day, ${h.devices.days} days (kept per instance for 90 days).`)}
  <div class="card-body">${deviceCharts(h.devices, d.instance)}</div>
</section>`;
}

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

const ALERT_RULE_TEXT: Record<string, string> = {
  "provider:apns": "APNs failing",
  "provider:fcm": "FCM failing",
  error_rate: "Error rate",
  "credentials:apns": "APNs credentials",
  "credentials:fcm": "FCM credentials",
  auth_failures: "Auth failures",
};

export function alertsPage(
  s: AdminSession,
  v: AlertsView,
  notice?: { tone: "ok" | "error"; text: string },
): string {
  const a = v.settings;
  const n = v.notable;
  const ch = v.channels;
  return page(
    { title: "Alerts", session: s, nav: "alerts", crumbs: [["Alerts"]] },
    html`${pageHead("bell", "Alerts", "Thresholds for alerts by e-mail and webhook, and for notable instances. Every change is audited.")}
${notice ? html`<p class="callout ${notice.tone}" role="status">${icon(notice.tone === "ok" ? "checkCircleBold" : "warningCircleBold", 18)}<span>${notice.text}</span></p>` : ""}
<section class="health-tiles two" aria-label="Alert channels">
  <div class="health-tile ${ch.email ? (a.emailEnabled ? "ok" : "") : ""}"><span class="tone-icon" aria-hidden="true">${icon("paperPlaneTilt", 17)}</span>
    <div class="tile-text"><strong>E-mail</strong><small>${ch.email ? html`SMTP configured · to ${ch.emailTo.join(", ")}${a.emailEnabled ? "" : " · switched off below"}` : html`not configured (<code>SMTP_HOST</code>, <code>SMTP_FROM</code>, <code>ALERT_EMAIL_TO</code>)`}</small></div></div>
  <div class="health-tile ${ch.webhook ? (a.webhookEnabled ? "ok" : "") : ""}"><span class="tone-icon" aria-hidden="true">${icon("globe", 17)}</span>
    <div class="tile-text"><strong>Webhook</strong><small>${ch.webhook ? html`<code>ALERT_WEBHOOK_URL</code> is set (not shown: it may contain a token) · format ${a.webhookFormat}${a.webhookEnabled ? "" : " · switched off below"}` : html`not configured (<code>ALERT_WEBHOOK_URL</code>)`}</small></div></div>
</section>

<section class="card">
  ${cardHead("Current state", "Evaluated every minute. One alert per problem within the cooldown, and a resolved message when it is over.", html`<form method="post" action="/admin/alerts/test" class="inline-form">${csrfField(s)}<button class="button compact"${ch.email || ch.webhook ? "" : html` disabled`}>${icon("paperPlaneTilt", 15)}Send test alert</button></form>`)}
  <div class="table-scroll"><table><thead><tr><th>Problem</th><th>State</th><th>Value</th><th>Since</th><th>Last alert sent</th></tr></thead><tbody>${Object.keys(
    ALERT_RULE_TEXT,
  ).map((key) => {
    const st = v.states.find((x) => x.key === key);
    return html`<tr><td>${ALERT_RULE_TEXT[key]} <span class="mono muted">${key}</span></td>
      <td>${st?.active ? html`<span class="badge error">active</span>` : html`<span class="badge ok">ok</span>`}</td>
      <td>${st?.value ?? "–"}</td><td class="nowrap">${st?.active ? fmtTime(st.since) : "–"}</td><td class="nowrap">${st?.lastSentAt ? fmtTime(st.lastSentAt) : "never"}</td></tr>`;
  })}</tbody></table></div>
</section>

<form method="post" action="/admin/alerts" class="card settings-form">
  ${csrfField(s)}<input type="hidden" name="form" value="alerts">
  ${cardHead("Alert rules", "Each rule can be switched off. Numbers outside the shown bounds are refused.")}
  <div class="card-body">
  <fieldset><legend>Channels</legend>
    <div class="field-row">${checkField("emailEnabled", "Send e-mails", a.emailEnabled)}${checkField("webhookEnabled", "Call the webhook", a.webhookEnabled)}
    <label class="field"><span>Webhook format</span><select name="webhookFormat">${WEBHOOK_FORMATS.map((f) => html`<option value="${f}"${a.webhookFormat === f ? html` selected` : ""}>${{ json: "JSON (generic)", discord: "Discord", ntfy: "ntfy" }[f]}</option>`)}</select></label>
    ${numField("cooldownMinutes", "Cooldown per problem", a.cooldownMinutes, 5, 10080, "min")}</div>
  </fieldset>
  <fieldset><legend>${checkField("providerEnabled", "Provider failing (APNs or FCM)", a.providerEnabled)}</legend>
    <p class="hint">Deliveries through one provider fail with status error this many times in a row, without a single success.</p>
    <div class="field-row">${numField("providerErrorStreak", "Failures in a row", a.providerErrorStreak, 1, 10000)}</div>
  </fieldset>
  <fieldset><legend>${checkField("errorRateEnabled", "Overall error rate", a.errorRateEnabled)}</legend>
    <p class="hint">Share of messages with status error, over all instances.</p>
    <div class="field-row">${numField("errorRatePct", "Above", a.errorRatePct, 1, 100, "%")}${numField("errorRateMinutes", "Over", a.errorRateMinutes, 5, 120, "min")}${numField("errorRateMinMessages", "With at least", a.errorRateMinMessages, 1, 1000000, "messages")}</div>
  </fieldset>
  <fieldset><legend>${checkField("credentialsEnabled", "APNs key / FCM credentials refused", a.credentialsEnabled)}</legend>
    <p class="hint">Apple or Google refuse the relay's own credentials (InvalidProviderToken, ExpiredProviderToken, Forbidden, UNAUTHENTICATED, PERMISSION_DENIED, THIRD_PARTY_AUTH_ERROR, a refused OAuth token …).</p>
    <div class="field-row">${numField("credentialsMinErrors", "At least", a.credentialsMinErrors, 1, 10000, "errors")}${numField("credentialsMinutes", "Within", a.credentialsMinutes, 5, 120, "min")}</div>
  </fieldset>
  <fieldset><legend>${checkField("authEnabled", "Spike in authentication failures", a.authEnabled)}</legend>
    <p class="hint">Send requests with a bad signature, stale timestamp, unknown key or replay.</p>
    <div class="field-row">${numField("authFailures", "At least", a.authFailures, 1, 1000000, "failures")}${numField("authMinutes", "Within", a.authMinutes, 5, 120, "min")}</div>
  </fieldset>
  <div class="actions"><button class="button primary">Save alert rules</button><span class="fine">Defaults: cooldown ${ALERT_DEFAULTS.cooldownMinutes} min, ${ALERT_DEFAULTS.providerErrorStreak} failures in a row, ${ALERT_DEFAULTS.errorRatePct}% over ${ALERT_DEFAULTS.errorRateMinutes} min, ${ALERT_DEFAULTS.authFailures} auth failures in ${ALERT_DEFAULTS.authMinutes} min.</span></div>
  </div>
</form>

<form method="post" action="/admin/alerts" class="card settings-form" id="notable">
  ${csrfField(s)}<input type="hidden" name="form" value="notable">
  ${cardHead("Notable instances", "Shown on the dashboard (no alerts): instances worth a look.")}
  <div class="card-body">
  <fieldset><legend>High error rate</legend><div class="field-row">${numField("errorRatePct", "Error rate in 24 h", n.errorRatePct, 1, 100, "%")}${numField("errorMinMessages", "With at least", n.errorMinMessages, 1, 1000000, "messages")}</div></fieldset>
  <fieldset><legend>Sudden jump in volume</legend><div class="field-row">${numField("jumpFactor", "Last hour above", n.jumpFactor, 1.5, 1000, "× the 7-day hourly median", "0.5")}${numField("jumpMinMessages", "With at least", n.jumpMinMessages, 1, 1000000, "messages")}</div></fieldset>
  <fieldset><legend>Silent</legend><div class="field-row">${numField("silentDays", "No messages for", n.silentDays, 1, 29, "days")}</div>
  <p class="hint">Only instances that sent before (statistics reach back 30 days) and still have registered devices.</p></fieldset>
  <div class="actions"><button class="button primary">Save thresholds</button><span class="fine">Defaults: ${NOTABLE_DEFAULTS.errorRatePct}%, ${NOTABLE_DEFAULTS.jumpFactor}×, ${NOTABLE_DEFAULTS.silentDays} days.</span></div>
  </div>
</form>
<p class="fine">Secrets stay in the environment: the SMTP password and the webhook URL are never shown or stored. Alerts carry counts and problem names only, never device data or IP addresses.</p>`,
  );
}
