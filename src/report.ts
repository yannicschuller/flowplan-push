import { deriveStatus } from "./admin/status.ts";
import type { AlertStateRow } from "./alerts.ts";
import { type Analytics, PLATFORM_LABEL, PROVIDER_LABEL, PROVIDERS } from "./analytics.ts";
import type { Store } from "./db.ts";
import { type AlertSettings, getNotableSettings } from "./settings.ts";
import { MESSAGE_STATUSES, MESSAGE_TYPES, type StatsCollector } from "./stats.ts";

/**
 * The daily or weekly report by e-mail (alert settings "Report"): one plain
 * text message with the state of the relay over the period. Aggregates and
 * instance origins only – never device data, tokens or IP addresses.
 */

export type ReportPeriod = "daily" | "weekly";

export interface ReportDeps {
  store: Store;
  stats: StatsCollector;
  analytics: Analytics;
  alertStates: () => AlertStateRow[];
  publicUrl: string;
  now?: () => number;
}

export interface Report {
  period: ReportPeriod;
  subject: string;
  text: string;
}

const HOUR_MS = 3_600_000;

/**
 * Start (unix ms) of the latest report slot at or before `nowMs`: every day
 * at `reportHour` UTC, or every week on `reportWeekday` (1 = Monday) at that hour.
 */
export function latestReportSlot(s: AlertSettings, nowMs: number): number | null {
  if (s.reportFrequency === "off") return null;
  const d = new Date(nowMs);
  let slot = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), s.reportHour);
  if (slot > nowMs) slot -= 24 * HOUR_MS;
  if (s.reportFrequency === "weekly") {
    // getUTCDay: 0 = Sunday … 6 = Saturday → 1 = Monday … 7 = Sunday
    const weekday = new Date(slot).getUTCDay() || 7;
    slot -= ((weekday - s.reportWeekday + 7) % 7) * 24 * HOUR_MS;
  }
  return slot;
}

/**
 * Whether a report is due: a slot passed since the last report, and not more
 * than 6 hours ago (a relay that was down for a day does not send a stale
 * report when it starts again).
 */
export function reportDue(s: AlertSettings, nowMs: number, lastSentMs: number | null): boolean {
  const slot = latestReportSlot(s, nowMs);
  if (slot === null) return false;
  if (nowMs - slot > 6 * HOUR_MS) return false;
  return lastSentMs === null || lastSentMs < slot;
}

const num = (n: number | null | undefined) => (n ?? 0).toLocaleString("en-US");
const pct = (part: number, total: number) => {
  if (!total) return "–";
  const p = (part / total) * 100;
  return `${p < 10 ? p.toFixed(1) : Math.round(p)} %`;
};
const sum = (r: Record<string, number>) => Object.values(r).reduce((a, b) => a + b, 0);
const utc = (ms: number) => `${new Date(ms).toISOString().slice(0, 16).replace("T", " ")} UTC`;

export function buildReport(d: ReportDeps, period: ReportPeriod): Report {
  const now = (d.now ?? Date.now)();
  const hours = period === "daily" ? 24 : 7 * 24;
  const range = period === "daily" ? "24h" : "7d";
  const { store, stats, analytics } = d;
  const o = analytics.overview(range);
  const total = sum(o.totals);
  const notable = analytics.notable(getNotableSettings(store));
  const active = d.alertStates().filter((a) => a.active);
  const paused = store.getPause();
  const p = stats.providers;
  const status = deriveStatus({
    paused,
    dbOk: true,
    providers: { apns: p.apns, fcm: p.fcm },
    activeAlerts: active,
    notable,
  });

  const lines: string[] = [];
  const title = `Flowplan push relay – ${period} report`;
  lines.push(title, `Period: ${utc(now - hours * HOUR_MS)} – ${utc(now)}`, "");
  lines.push(`State: ${status.label}`);
  for (const r of status.reasons) lines.push(`  - ${r.text}`);
  lines.push("");

  lines.push(
    `Messages: ${num(total)} (${MESSAGE_STATUSES.map((st) => `${st} ${num(o.totals[st])}`).join(" · ")})`,
  );
  lines.push(
    `Delivery rate: ${PROVIDERS.map((pr) =>
      o.successTotals[pr] === null
        ? `${PROVIDER_LABEL[pr]} no traffic`
        : `${PROVIDER_LABEL[pr]} ${(o.successTotals[pr] as number).toFixed(1)} % of ${num(o.attempts[pr])}`,
    ).join(" · ")}`,
  );
  lines.push(
    `Response time p95: ${PROVIDERS.map((pr) => `${PROVIDER_LABEL[pr]} ${o.latencyTotals[pr].p95 === null ? "–" : `${o.latencyTotals[pr].p95} ms`}`).join(" · ")}`,
  );
  const cred = PROVIDERS.filter((pr) => o.credentialErrors[pr] > 0);
  if (cred.length)
    lines.push(
      `Credential errors: ${cred.map((pr) => `${PROVIDER_LABEL[pr]} ${num(o.credentialErrors[pr])}`).join(" · ")}`,
    );
  const types = stats.lastHours("mtype", "", hours);
  const byType = MESSAGE_TYPES.map((t) => {
    const n = sum(Object.fromEntries(Object.entries(types).filter(([k]) => k.startsWith(`${t}:`))));
    return [t, n] as const;
  }).filter(([, n]) => n > 0);
  if (byType.length) lines.push(`By type: ${byType.map(([t, n]) => `${t} ${num(n)}`).join(" · ")}`);
  lines.push("");

  const dv = analytics.devices(period === "daily" ? 1 : 7);
  const reg = dv.table.reduce(
    (a, r) => ({
      total: a.total + r.total,
      registered: a.registered + r.registered,
      gone: a.gone + r.gone,
      expired: a.expired + r.expired,
      deleted: a.deleted + r.deleted,
    }),
    { total: 0, registered: 0, gone: 0, expired: 0, deleted: 0 },
  );
  lines.push(
    `Devices: ${num(store.deviceCount())} registered (+${num(reg.registered)} new, −${num(reg.gone)} uninstalled, −${num(reg.expired)} expired, −${num(reg.deleted)} unregistered or deleted)`,
  );
  const platforms = dv.table
    .filter((r) => r.total > 0)
    .map((r) => `${PLATFORM_LABEL[r.platform] ?? r.platform} ${r.environment} ${num(r.total)}`);
  if (platforms.length) lines.push(`  ${platforms.join(" · ")}`);
  lines.push(
    `Instances: ${num(store.instanceCount())} with devices, ${num(store.activeInstanceCount(hours))} sent in this period`,
  );
  const top = store.db
    .prepare(
      `SELECT instance, SUM(count) AS n, SUM(CASE WHEN key = 'error' THEN count ELSE 0 END) AS e
       FROM stats_hourly WHERE instance != '' AND kind = 'msg' AND hour > ?
       GROUP BY instance ORDER BY n DESC LIMIT 5`,
    )
    .all(Math.floor(now / HOUR_MS) - hours) as Array<{ instance: string; n: number; e: number }>;
  if (top.length) {
    lines.push("Top instances:");
    for (const t of top)
      lines.push(`  ${t.instance}  ${num(t.n)} messages, ${pct(t.e, t.n)} errors`);
  }
  lines.push("");

  if (notable.length) {
    lines.push(`Notable instances (${notable.length}):`);
    for (const n of notable.slice(0, 10)) lines.push(`  ${n.instance}: ${n.detail}`);
    if (notable.length > 10) lines.push(`  … and ${notable.length - 10} more`);
  } else lines.push("Notable instances: none");
  lines.push(
    active.length
      ? `Active alerts: ${active.map((a) => `${a.key}${a.value ? ` (${a.value})` : ""}`).join(" · ")}`
      : "Active alerts: none",
  );
  if (paused) lines.push(`Sending is PAUSED since ${utc(paused.since * 1000)} by ${paused.by}.`);
  lines.push("");

  const auth = sum(stats.lastHours("auth", "", hours));
  const rl = sum(stats.lastHours("rl", "", hours));
  const refused = sum(stats.lastHours("refused", "", hours));
  lines.push(
    `Abuse: ${num(auth)} auth failures · ${num(rl)} rate-limit hits · ${num(refused)} refused requests · ${num(store.listBlocked().length)} blocked instances · ${num(store.listBlockedIps().length)} blocked IP ranges`,
  );
  const actions = store.db
    .prepare(
      "SELECT action, COUNT(*) AS n FROM admin_audit WHERE at > ? GROUP BY action ORDER BY n DESC",
    )
    .all(Math.floor(now / 1000) - hours * 3600) as Array<{ action: string; n: number }>;
  lines.push(
    actions.length
      ? `Admin actions: ${actions.map((a) => `${a.action} ${a.n}`).join(" · ")}`
      : "Admin actions: none",
  );
  lines.push("", `Dashboard: ${d.publicUrl}/admin`, `Report settings: ${d.publicUrl}/admin/alerts`);
  return {
    period,
    subject: `[Flowplan push relay] ${period === "daily" ? "Daily" : "Weekly"} report: ${status.label}`,
    text: lines.join("\n"),
  };
}
