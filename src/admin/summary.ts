import type { AlertEngine, AlertStateRow } from "../alerts.ts";
import type {
  Analytics,
  Chart,
  DeviceHistory,
  NotableInstance,
  Overview,
  RangeKey,
} from "../analytics.ts";
import type { Store } from "../db.ts";
import type { CredentialCheck } from "../push/types.ts";
import {
  type AlertSettings,
  getAlertSettings,
  getNotableSettings,
  type NotableSettings,
} from "../settings.ts";
import {
  type FailureEvent,
  MESSAGE_STATUSES,
  MESSAGE_TYPES,
  type PrefixActivity,
  type ProviderHealth,
  providerOf,
  type StatsCollector,
} from "../stats.ts";
import type { AdminActions, AuditEntry } from "./actions.ts";
import { deriveStatus, type RelayStatus } from "./status.ts";

export interface DashboardDeps {
  store: Store;
  stats: StatsCollector;
  actions: AdminActions;
  analytics: Analytics;
  alerts: AlertEngine;
  /** "Check credentials": one validation request per configured provider, no notification. */
  checkCredentials: () => Promise<CredentialCheck[]>;
  version: string;
  commit: string | null;
  startedAt: number;
  now?: () => number;
}

export interface Summary {
  generatedAt: number;
  version: string;
  commit: string | null;
  uptimeSeconds: number;
  dbOk: boolean;
  paused: { since: number; by: string; reason: string } | null;
  providers: { apns: ProviderHealth; fcm: ProviderHealth };
  devices: { total: number; byPlatform: Record<string, number>; new24h: number; instances: number };
  registrations: { lastHour: number; last24h: number };
  messages: {
    /** All statuses per minute, last 60 minutes (oldest first). */
    perMinute: number[];
    byStatusPerMinute: Record<string, number[]>;
    lastHour: Record<string, number>;
    last24h: Record<string, number>;
  };
  authFailures: { perMinute: number[]; lastHour: Record<string, number> };
  rateLimited: { perMinute: number[]; lastHour: Record<string, number> };
  refused: { lastHour: Record<string, number> };
  top: ReturnType<StatsCollector["topInstances"]>;
  blocked: ReturnType<Store["listBlocked"]>;
  blockedIps: ReturnType<Store["listBlockedIps"]>;
  audit: AuditEntry[];
  /** The overall state (page header of every page). */
  status: RelayStatus;
  notable: NotableInstance[];
  /** Delivered ÷ handed to a provider over 24 h, all providers. */
  deliveryRate24h: number | null;
}

function sum(r: Record<string, number>): number {
  return Object.values(r).reduce((a, b) => a + b, 0);
}

export function buildSummary(d: DashboardDeps): Summary {
  const now = (d.now ?? Date.now)();
  const { store, stats } = d;
  let dbOk = true;
  try {
    store.db.prepare("SELECT 1").get();
  } catch {
    dbOk = false;
  }
  const nowS = store.nowSeconds();
  const byPlatform = Object.fromEntries(
    (
      store.db
        .prepare("SELECT platform, COUNT(*) AS n FROM devices GROUP BY platform")
        .all() as Array<{
        platform: string;
        n: number;
      }>
    ).map((r) => [r.platform, r.n]),
  );
  const new24h = (
    store.db
      .prepare("SELECT COUNT(*) AS n FROM devices WHERE created_at > ?")
      .get(nowS - 86400) as {
      n: number;
    }
  ).n;
  const instances = (
    store.db.prepare("SELECT COUNT(DISTINCT instance) AS n FROM devices").get() as { n: number }
  ).n;
  const byStatusPerMinute: Record<string, number[]> = {};
  for (const s of MESSAGE_STATUSES) byStatusPerMinute[s] = stats.minuteSeries("msg", [s]);
  return {
    generatedAt: now,
    version: d.version,
    commit: d.commit,
    uptimeSeconds: Math.max(0, Math.floor((now - d.startedAt) / 1000)),
    dbOk,
    paused: store.getPause(),
    providers: {
      apns: { ...stats.providers.apns },
      fcm: { ...stats.providers.fcm },
    },
    devices: {
      total: sum(byPlatform),
      byPlatform,
      new24h,
      instances,
    },
    registrations: {
      lastHour: sum(stats.lastMinutes("reg")),
      last24h: sum(stats.lastHours("reg")),
    },
    messages: {
      perMinute: stats.minuteSeries("msg", null),
      byStatusPerMinute,
      lastHour: stats.lastMinutes("msg"),
      last24h: stats.lastHours("msg"),
    },
    authFailures: {
      perMinute: stats.minuteSeries("auth", null),
      lastHour: stats.lastMinutes("auth"),
    },
    rateLimited: {
      perMinute: stats.minuteSeries("rl", null),
      lastHour: stats.lastMinutes("rl"),
    },
    refused: { lastHour: stats.lastMinutes("refused") },
    top: stats.topInstances(25),
    blocked: store.listBlocked(),
    blockedIps: store.listBlockedIps(),
    audit: d.actions.listAudit(10),
    ...stateOf(d, dbOk),
  };
}

/** Delivered ÷ handed to a provider (ok, gone, invalid, error) from global msgp counts. */
function deliveryRate(msgp: Record<string, number>, provider?: "apns" | "fcm"): number | null {
  let ok = 0;
  let attempts = 0;
  for (const [k, n] of Object.entries(msgp)) {
    const [platform = "", status = ""] = k.split(":");
    const prov = providerOf(platform);
    if (prov === "none" || (provider && prov !== provider)) continue;
    if (!["ok", "gone", "invalid", "error"].includes(status)) continue;
    attempts += n;
    if (status === "ok") ok += n;
  }
  return attempts ? (ok / attempts) * 100 : null;
}

/** Overall state, notable instances and the 24-hour delivery rate (shared by every page). */
export function stateOf(
  d: DashboardDeps,
  dbOk = true,
): { status: RelayStatus; notable: NotableInstance[]; deliveryRate24h: number | null } {
  const notable = d.analytics.notable(getNotableSettings(d.store));
  const status = deriveStatus({
    paused: d.store.getPause(),
    dbOk,
    providers: { apns: d.stats.providers.apns, fcm: d.stats.providers.fcm },
    activeAlerts: d.alerts.states().filter((a) => a.active),
    notable,
  });
  return { status, notable, deliveryRate24h: deliveryRate(d.stats.lastHours("msgp")) };
}

// ---- instances list --------------------------------------------------------------

export const INSTANCE_STATUS_FILTERS = ["notable", "blocked", "silent", "abuse"] as const;
export const INSTANCE_SORTS = ["volume", "errors", "devices", "abuse", "seen"] as const;

export interface InstanceFilter {
  q?: string;
  status?: (typeof INSTANCE_STATUS_FILTERS)[number];
  sort?: (typeof INSTANCE_SORTS)[number];
}

/** Signals that an instance misbehaves or is abused, from the last 24 hours. */
export interface AbuseSignals {
  authFailures24h: number;
  rateLimited24h: number;
  registrations24h: number;
  /** Notable kinds (high error rate, volume jump, silent). */
  notable: NotableInstance[];
  /** Weight for sorting: higher is more suspicious. */
  score: number;
}

export interface InstanceRow {
  instance: string;
  messages1h: number;
  messages24h: number;
  errors24h: number;
  devices: number;
  lastSeen: number | null;
  blocked: ReturnType<Store["listBlocked"]>[number] | null;
  signals: AbuseSignals;
}

/** Thresholds for an abuse badge (24 h). */
export const ABUSE_AUTH_FAILURES = 10;
export const ABUSE_REGISTRATIONS = 200;

export function buildInstanceList(
  d: DashboardDeps,
  f: InstanceFilter = {},
): { rows: InstanceRow[]; total: number; counts: Record<string, number> } {
  const { stats, store } = d;
  const top = stats.topInstances(1000);
  const hour = Math.floor((d.now ?? Date.now)() / 3_600_000);
  const per = new Map<string, Record<string, number>>();
  for (const r of store.db
    .prepare(
      `SELECT instance, kind, SUM(count) AS n FROM stats_hourly
       WHERE instance != '' AND kind IN ('auth', 'rl', 'reg') AND hour > ? GROUP BY instance, kind`,
    )
    .all(hour - 24) as Array<{ instance: string; kind: string; n: number }>) {
    const m = per.get(r.instance) ?? {};
    m[r.kind] = r.n;
    per.set(r.instance, m);
  }
  const notable = d.analytics.notable(getNotableSettings(store), 1000);
  const blocked = new Map(store.listBlocked().map((b) => [b.origin, b]));
  const names = new Set(top.map((t) => t.instance));
  // Blocked instances without devices or traffic are still listed.
  for (const b of blocked.keys()) names.add(b);
  const rows: InstanceRow[] = [...names].map((instance) => {
    const t = top.find((x) => x.instance === instance) ?? {
      instance,
      messages1h: 0,
      messages24h: 0,
      errors24h: 0,
      devices: 0,
      lastSeen: null,
    };
    const m = per.get(instance) ?? {};
    const nb = notable.filter((n) => n.instance === instance);
    const authFailures24h = m.auth ?? 0;
    const rateLimited24h = m.rl ?? 0;
    const registrations24h = m.reg ?? 0;
    const score =
      authFailures24h +
      rateLimited24h +
      (registrations24h >= ABUSE_REGISTRATIONS ? registrations24h : 0) +
      nb.filter((n) => n.kind !== "silent").length * 100;
    return {
      ...t,
      blocked: blocked.get(instance) ?? null,
      signals: { authFailures24h, rateLimited24h, registrations24h, notable: nb, score },
    };
  });
  const isAbuse = (r: InstanceRow) =>
    r.signals.authFailures24h >= ABUSE_AUTH_FAILURES ||
    r.signals.rateLimited24h > 0 ||
    r.signals.registrations24h >= ABUSE_REGISTRATIONS ||
    r.signals.notable.some((n) => n.kind !== "silent");
  const counts = {
    all: rows.length,
    notable: rows.filter((r) => r.signals.notable.length > 0).length,
    blocked: rows.filter((r) => r.blocked).length,
    silent: rows.filter((r) => r.signals.notable.some((n) => n.kind === "silent")).length,
    abuse: rows.filter(isAbuse).length,
  };
  const q = (f.q ?? "").trim().toLowerCase();
  let out = rows.filter((r) => !q || r.instance.toLowerCase().includes(q));
  if (f.status === "notable") out = out.filter((r) => r.signals.notable.length > 0);
  if (f.status === "blocked") out = out.filter((r) => r.blocked);
  if (f.status === "silent")
    out = out.filter((r) => r.signals.notable.some((n) => n.kind === "silent"));
  if (f.status === "abuse") out = out.filter(isAbuse);
  const errRate = (r: InstanceRow) => (r.messages24h ? r.errors24h / r.messages24h : 0);
  const sorters: Record<string, (a: InstanceRow, b: InstanceRow) => number> = {
    volume: (a, b) => b.messages24h - a.messages24h || b.devices - a.devices,
    errors: (a, b) => errRate(b) - errRate(a) || b.errors24h - a.errors24h,
    devices: (a, b) => b.devices - a.devices,
    abuse: (a, b) => b.signals.score - a.signals.score,
    seen: (a, b) => (b.lastSeen ?? 0) - (a.lastSeen ?? 0),
  };
  out.sort(
    (a, b) =>
      (sorters[f.sort ?? "volume"] ?? sorters.volume)?.(a, b) ||
      a.instance.localeCompare(b.instance),
  );
  return { rows: out, total: rows.length, counts };
}

// ---- delivery ------------------------------------------------------------------------

export interface ProviderRow {
  provider: "apns" | "fcm";
  health: ProviderHealth;
  sent1h: number;
  failed1h: number;
  rate1h: number | null;
  rate24h: number | null;
  attempts24h: number;
  p95: number | null;
  credentialErrors: number;
}

export interface TypeRow {
  type: string;
  sent: number;
  delivered: number;
  failed: number;
  refused: number;
}

export interface DeliveryView {
  generatedAt: number;
  range: RangeKey;
  overview: Overview;
  devices: DeviceHistory;
  providers: ProviderRow[];
  failures: FailureEvent[];
  types: TypeRow[];
}

const RANGE_HOURS: Record<RangeKey, number> = { "1h": 1, "24h": 24, "7d": 168, "30d": 720 };

export function buildDelivery(d: DashboardDeps, range: RangeKey): DeliveryView {
  const o = d.analytics.overview(range);
  const day = range === "24h" ? o : d.analytics.overview("24h");
  const msgp1h = d.stats.lastMinutes("msgp");
  const providers = (["apns", "fcm"] as const).map((p): ProviderRow => {
    let sent = 0;
    let failed = 0;
    for (const [k, n] of Object.entries(msgp1h)) {
      const [platform = "", status = ""] = k.split(":");
      if (providerOf(platform) !== p) continue;
      if (["ok", "gone", "invalid", "error"].includes(status)) sent += n;
      if (status === "error" || status === "invalid") failed += n;
    }
    return {
      provider: p,
      health: { ...d.stats.providers[p] },
      sent1h: sent,
      failed1h: failed,
      rate1h: deliveryRate(msgp1h, p),
      rate24h: day.successTotals[p],
      attempts24h: day.attempts[p],
      p95: day.latencyTotals[p].p95,
      credentialErrors: day.credentialErrors[p],
    };
  });
  const hours = RANGE_HOURS[range];
  const raw = range === "1h" ? d.stats.lastMinutes("mtype") : d.stats.lastHours("mtype", "", hours);
  const types: TypeRow[] = MESSAGE_TYPES.map((type) => {
    const r: TypeRow = { type, sent: 0, delivered: 0, failed: 0, refused: 0 };
    for (const [k, n] of Object.entries(raw)) {
      const [t, status = ""] = k.split(":");
      if (t !== type) continue;
      r.sent += n;
      if (status === "ok") r.delivered += n;
      else if (status === "error" || status === "invalid") r.failed += n;
      else if (status === "forbidden" || status === "rate_limited") r.refused += n;
    }
    return r;
  });
  return {
    generatedAt: (d.now ?? Date.now)(),
    range,
    overview: o,
    devices: d.analytics.devices(range === "30d" ? 30 : 7),
    providers,
    failures: d.stats.recentFailures(),
    types,
  };
}

// ---- protection ----------------------------------------------------------------------

export interface ProtectionView {
  generatedAt: number;
  blocked: ReturnType<Store["listBlocked"]>;
  blockedIps: ReturnType<Store["listBlockedIps"]>;
  networks: Array<PrefixActivity & { blocked: boolean }>;
  authFailures: Record<string, number>;
  rateLimited: Record<string, number>;
  refused: Record<string, number>;
  expiredRegistrations: number;
}

export function buildProtection(d: DashboardDeps): ProtectionView {
  const { store, stats } = d;
  const blockedIps = store.listBlockedIps();
  const ranges = new Set(blockedIps.map((b) => b.cidr));
  const expired = (
    store.db
      .prepare("SELECT COUNT(*) AS n FROM devices WHERE expires_at <= ?")
      .get(store.nowSeconds()) as { n: number }
  ).n;
  return {
    generatedAt: (d.now ?? Date.now)(),
    blocked: store.listBlocked(),
    blockedIps,
    networks: stats.registrationPrefixes(30).map((n) => ({ ...n, blocked: ranges.has(n.prefix) })),
    authFailures: stats.lastMinutes("auth"),
    rateLimited: stats.lastMinutes("rl"),
    refused: stats.lastMinutes("refused"),
    expiredRegistrations: expired,
  };
}

export interface InstanceDetail {
  instance: string;
  generatedAt: number;
  blocked: ReturnType<Store["listBlocked"]>[number] | null;
  devices: {
    total: number;
    byPlatform: Record<string, number>;
    byEnvironment: Record<string, number>;
    firstRegistered: number | null;
    lastRegistered: number | null;
    lastUsed: number | null;
  };
  messages: {
    lastHour: Record<string, number>;
    last24h: Record<string, number>;
    last30d: Record<string, number>;
    perMinute: number[];
    perHour: number[];
    errorsPerHour: number[];
  };
  registrations24h: number;
  authFailures24h: Record<string, number>;
  rateLimited24h: Record<string, number>;
  events: ReturnType<StatsCollector["recentEvents"]>;
}

export function buildInstanceDetail(d: DashboardDeps, instance: string): InstanceDetail {
  const { store, stats } = d;
  const group = (col: "platform" | "environment") =>
    Object.fromEntries(
      (
        store.db
          .prepare(
            `SELECT ${col} AS k, COUNT(*) AS n FROM devices WHERE instance = ? GROUP BY ${col}`,
          )
          .all(instance) as Array<{ k: string; n: number }>
      ).map((r) => [r.k, r.n]),
    );
  const agg = store.db
    .prepare(
      "SELECT COUNT(*) AS n, MIN(created_at) AS first, MAX(created_at) AS last, MAX(last_used_at) AS used FROM devices WHERE instance = ?",
    )
    .get(instance) as { n: number; first: number | null; last: number | null; used: number | null };
  return {
    instance,
    generatedAt: (d.now ?? Date.now)(),
    blocked: store.listBlocked().find((b) => b.origin === instance) ?? null,
    devices: {
      total: agg.n,
      byPlatform: group("platform"),
      byEnvironment: group("environment"),
      firstRegistered: agg.first,
      lastRegistered: agg.last,
      lastUsed: agg.used,
    },
    messages: {
      lastHour: stats.lastMinutes("msg", instance),
      last24h: stats.lastHours("msg", instance, 24),
      last30d: stats.lastHours("msg", instance, 30 * 24),
      perMinute: stats.minuteSeries("msg", null, instance),
      perHour: stats.hourSeries("msg", null, instance, 24),
      errorsPerHour: stats.hourSeries("msg", ["error"], instance, 24),
    },
    registrations24h: sum(stats.lastHours("reg", instance, 24)),
    authFailures24h: stats.lastHours("auth", instance, 24),
    rateLimited24h: stats.lastHours("rl", instance, 24),
    events: stats.recentEvents(instance),
  };
}

export interface Trends {
  range: RangeKey;
  overview: Overview;
  devices: DeviceHistory;
  notable: NotableInstance[];
  notableSettings: NotableSettings;
  activeAlerts: AlertStateRow[];
}

/** Charts of the dashboard for one range; devices per day (7 days for the short ranges). */
export function buildTrends(d: DashboardDeps, range: RangeKey): Trends {
  const notableSettings = getNotableSettings(d.store);
  return {
    range,
    overview: d.analytics.overview(range),
    devices: d.analytics.devices(range === "30d" ? 30 : 7),
    notable: d.analytics.notable(notableSettings),
    notableSettings,
    activeAlerts: d.alerts.states().filter((s) => s.active),
  };
}

export interface InstanceHistory {
  range: RangeKey;
  messages: Chart;
  totals: Record<string, number>;
  devices: DeviceHistory;
  /** Unix seconds of the end of the last hour with a message (30-day statistics). */
  lastMessage: number | null;
  notable: NotableInstance[];
}

export function buildInstanceHistory(
  d: DashboardDeps,
  instance: string,
  range: RangeKey,
): InstanceHistory {
  const m = d.analytics.messages(range, instance);
  const last = d.store.db
    .prepare("SELECT MAX(hour) AS h FROM stats_hourly WHERE instance = ? AND kind = 'msg'")
    .get(instance) as { h: number | null };
  const nowS = d.store.nowSeconds();
  return {
    range,
    messages: m.chart,
    totals: m.totals,
    devices: d.analytics.devices(range === "30d" ? 30 : 7, instance),
    lastMessage: last.h === null ? null : Math.min((last.h + 1) * 3600, nowS),
    notable: d.analytics
      .notable(getNotableSettings(d.store))
      .filter((n) => n.instance === instance),
  };
}

export interface AlertsView {
  settings: AlertSettings;
  notable: NotableSettings;
  channels: AlertEngine["channels"];
  states: AlertStateRow[];
  /** Unix ms of the last e-mail report. */
  lastReportAt: number | null;
}

export function buildAlertsView(d: DashboardDeps): AlertsView {
  return {
    settings: getAlertSettings(d.store),
    notable: getNotableSettings(d.store),
    channels: d.alerts.channels,
    states: d.alerts.states(),
    lastReportAt: d.alerts.lastReportAt(),
  };
}
