import type { DeviceDailyRow, Store } from "./db.ts";
import type { NotableSettings } from "./settings.ts";
import {
  CREDENTIAL_REASONS,
  LATENCY_BUCKETS_MS,
  MESSAGE_STATUSES,
  type Provider,
  providerOf,
  type StatsCollector,
} from "./stats.ts";

/**
 * Read-only analytics for the admin dashboard, over the aggregate tables
 * only (stats_minute, stats_hourly, device_daily): time ranges, delivery
 * rate, error reasons, provider latency, device development and notable
 * instances. Every query is bounded by a time range and uses the tables'
 * primary keys or indexes.
 */

export type RangeKey = "1h" | "24h" | "7d" | "30d";
export const RANGE_KEYS: readonly RangeKey[] = ["1h", "24h", "7d", "30d"];

interface RangeSpec {
  table: "stats_minute" | "stats_hourly";
  col: "minute" | "hour";
  /** Seconds of one row unit (60 or 3600). */
  unit: number;
  /** Row units per chart bucket. */
  per: number;
  /** Buckets in the chart. */
  count: number;
  label: string;
}

export const RANGES: Record<RangeKey, RangeSpec> = {
  "1h": {
    table: "stats_minute",
    col: "minute",
    unit: 60,
    per: 1,
    count: 60,
    label: "last hour, per minute",
  },
  "24h": {
    table: "stats_hourly",
    col: "hour",
    unit: 3600,
    per: 1,
    count: 24,
    label: "last 24 hours, per hour",
  },
  "7d": {
    table: "stats_hourly",
    col: "hour",
    unit: 3600,
    per: 1,
    count: 168,
    label: "last 7 days, per hour",
  },
  "30d": {
    table: "stats_hourly",
    col: "hour",
    unit: 3600,
    per: 6,
    count: 120,
    label: "last 30 days, per 6 hours",
  },
};

export function parseRange(
  raw: string | null | undefined,
  allowed: readonly RangeKey[] = RANGE_KEYS,
  fallback: RangeKey = "24h",
): RangeKey {
  return allowed.includes(raw as RangeKey) ? (raw as RangeKey) : fallback;
}

export interface Series {
  key: string;
  label: string;
  values: Array<number | null>;
}

export interface Chart {
  range: RangeKey | "days";
  /** Unix seconds of the start of the first bucket. */
  start: number;
  bucketSeconds: number;
  count: number;
  series: Series[];
}

export const PROVIDERS: readonly Provider[] = ["apns", "fcm"];
export const PROVIDER_LABEL: Record<Provider, string> = { apns: "APNs", fcm: "FCM" };

export const PLATFORM_LABEL: Record<string, string> = {
  ios: "iOS app",
  "ios-liveactivity": "iOS Live Activities",
  "ios-widgets": "iOS widgets",
  android: "Android",
  unifiedpush: "Android (UnifiedPush)",
};

/** Percentile (0–1) of a fixed-bucket latency histogram, linearly interpolated; null if empty. */
export function histogramPercentile(counts: number[], p: number): number | null {
  const total = counts.reduce((a, b) => a + b, 0);
  if (total === 0) return null;
  const target = p * total;
  let seen = 0;
  for (let i = 0; i < counts.length; i++) {
    const n = counts[i] ?? 0;
    if (n > 0 && seen + n >= target) {
      const lo = i === 0 ? 0 : (LATENCY_BUCKETS_MS[i - 1] as number);
      // The overflow bucket has no upper bound: report its lower bound.
      if (i >= LATENCY_BUCKETS_MS.length) return lo;
      const hi = LATENCY_BUCKETS_MS[i] as number;
      return lo + ((target - seen) / n) * (hi - lo);
    }
    seen += n;
  }
  return LATENCY_BUCKETS_MS[LATENCY_BUCKETS_MS.length - 1] as number;
}

/** Median of a list of numbers (0 for an empty list). */
export function median(values: number[]): number {
  if (values.length === 0) return 0;
  const s = [...values].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 ? (s[mid] as number) : ((s[mid - 1] as number) + (s[mid] as number)) / 2;
}

export interface NotableInstance {
  instance: string;
  kind: "errors" | "jump" | "silent";
  /** Short, human-readable reason (aggregates only). */
  detail: string;
  /** Sort weight within its kind (error rate, factor or days). */
  value: number;
}

export interface Overview {
  range: RangeKey;
  label: string;
  messages: Chart;
  totals: Record<string, number>;
  successRate: Chart;
  /** Delivered share per provider over the whole range (null: no traffic). */
  successTotals: Record<Provider, number | null>;
  attempts: Record<Provider, number>;
  errorReasons: Record<Provider, Chart>;
  reasonTotals: Record<Provider, Array<{ reason: string; status: string; count: number }>>;
  latency: Chart;
  latencyTotals: Record<
    Provider,
    { p50: number | null; p95: number | null; mean: number | null; n: number }
  >;
  credentialErrors: Record<Provider, number>;
}

export interface DeviceHistory {
  days: number;
  active: Chart;
  changes: Chart;
  /** Per platform and environment: last snapshot and the changes within the period. */
  table: Array<{
    platform: string;
    environment: string;
    total: number;
    active: number;
    registered: number;
    gone: number;
    expired: number;
    deleted: number;
  }>;
}

type Row = { t: number; key: string; n: number };

export class Analytics {
  readonly store: Store;
  readonly stats: StatsCollector;

  constructor(store: Store, stats: StatsCollector) {
    this.store = store;
    this.stats = stats;
  }

  private nowMs(): number {
    return this.stats.nowMillis();
  }

  /** First row unit (minute or hour index) of the range and the bucket geometry. */
  private frame(range: RangeKey) {
    const r = RANGES[range];
    const nowUnit = Math.floor(this.nowMs() / 1000 / r.unit);
    const from = nowUnit - r.count * r.per + 1;
    return { r, from, start: from * r.unit, bucketSeconds: r.unit * r.per };
  }

  private rows(range: RangeKey, kind: string, instance: string): Row[] {
    const { r, from } = this.frame(range);
    this.stats.sync();
    return this.store.db
      .prepare(
        `SELECT ${r.col} AS t, key, SUM(count) AS n FROM ${r.table}
         WHERE instance = ? AND kind = ? AND ${r.col} >= ? GROUP BY ${r.col}, key`,
      )
      .all(instance, kind, from) as Row[];
  }

  /**
   * Buckets the rows of one kind into series. `group` maps a stored key to
   * the series it adds to (null: skip).
   */
  series(
    range: RangeKey,
    kind: string,
    instance = "",
    group: (key: string) => string | null = (k) => k,
  ): { chart: Chart; totals: Record<string, number> } {
    const { r, from, start, bucketSeconds } = this.frame(range);
    const map = new Map<string, number[]>();
    const totals: Record<string, number> = {};
    for (const row of this.rows(range, kind, instance)) {
      const g = group(row.key);
      if (g === null) continue;
      const i = Math.floor((row.t - from) / r.per);
      if (i < 0 || i >= r.count) continue;
      let arr = map.get(g);
      if (!arr) {
        arr = new Array<number>(r.count).fill(0);
        map.set(g, arr);
      }
      arr[i] = (arr[i] ?? 0) + row.n;
      totals[g] = (totals[g] ?? 0) + row.n;
    }
    return {
      chart: {
        range,
        start,
        bucketSeconds,
        count: r.count,
        series: [...map].map(([key, values]) => ({ key, label: key, values })),
      },
      totals,
    };
  }

  /** Messages by result status (all instances or one). */
  messages(range: RangeKey, instance = ""): { chart: Chart; totals: Record<string, number> } {
    const { chart, totals } = this.series(range, "msg", instance);
    const byKey = new Map(chart.series.map((s) => [s.key, s]));
    chart.series = MESSAGE_STATUSES.map(
      (st) =>
        byKey.get(st) ?? {
          key: st,
          label: st,
          values: new Array<number>(chart.count).fill(0),
        },
    ).map((s) => ({ ...s, label: s.key === "rate_limited" ? "rate limited" : s.key }));
    return { chart, totals };
  }

  overview(range: RangeKey): Overview {
    const { chart: messages, totals } = this.messages(range);

    // Delivered share per provider: ok ÷ (ok + gone + invalid + error). Forbidden
    // and rate-limited messages never reach a provider and are left out.
    const prov = this.series(range, "msgp", "", (k) => {
      const [platform = "", status = ""] = k.split(":");
      const p = providerOf(platform);
      if (p === "none" || status === "forbidden" || status === "rate_limited") return null;
      return `${p}:${status === "ok" ? "ok" : "fail"}`;
    });
    const successSeries: Series[] = [];
    const successTotals = { apns: null, fcm: null } as Record<Provider, number | null>;
    const attempts = { apns: 0, fcm: 0 } as Record<Provider, number>;
    for (const p of PROVIDERS) {
      const ok = prov.chart.series.find((s) => s.key === `${p}:ok`)?.values ?? [];
      const fail = prov.chart.series.find((s) => s.key === `${p}:fail`)?.values ?? [];
      const values: Array<number | null> = [];
      for (let i = 0; i < prov.chart.count; i++) {
        const o = ok[i] ?? 0;
        const all = o + (fail[i] ?? 0);
        values.push(all ? (o / all) * 100 : null);
      }
      successSeries.push({ key: p, label: PROVIDER_LABEL[p], values });
      const o = prov.totals[`${p}:ok`] ?? 0;
      const all = o + (prov.totals[`${p}:fail`] ?? 0);
      attempts[p] = all;
      successTotals[p] = all ? (o / all) * 100 : null;
    }

    // Error reasons per provider (status error and invalid), top 5 + other.
    const reasons = this.series(range, "err", "", (k) => {
      const status = k.split(":")[1];
      return status === "error" || status === "invalid" ? k : null;
    });
    const errorReasons = {} as Overview["errorReasons"];
    const reasonTotals = {} as Overview["reasonTotals"];
    const credentialErrors = { apns: 0, fcm: 0 } as Record<Provider, number>;
    for (const p of PROVIDERS) {
      const mine = reasons.chart.series.filter((s) => s.key.startsWith(`${p}:`));
      const ranked = mine
        .map((s) => ({ s, total: reasons.totals[s.key] ?? 0 }))
        .sort((a, b) => b.total - a.total);
      const top = ranked.slice(0, 5);
      const rest = ranked.slice(5);
      const series: Series[] = top.map(({ s }) => {
        const [, status = "", reason = ""] = s.key.split(":");
        return {
          key: s.key,
          label: status === "invalid" ? `${reason} (invalid)` : reason,
          values: s.values,
        };
      });
      if (rest.length) {
        const values = new Array<number>(reasons.chart.count).fill(0);
        for (const { s } of rest) {
          s.values.forEach((v, i) => {
            values[i] = (values[i] ?? 0) + (v ?? 0);
          });
        }
        series.push({ key: `${p}:other`, label: "other reasons", values });
      }
      errorReasons[p] = { ...reasons.chart, series };
      reasonTotals[p] = ranked.map(({ s, total }) => {
        const [, status = "", reason = ""] = s.key.split(":");
        return { reason, status, count: total };
      });
      credentialErrors[p] = reasonTotals[p]
        .filter((r) => r.status === "error" && CREDENTIAL_REASONS[p].includes(r.reason))
        .reduce((a, r) => a + r.count, 0);
    }

    const lat = this.latency(range);
    return {
      range,
      label: RANGES[range].label,
      messages,
      totals,
      successRate: { ...prov.chart, series: successSeries },
      successTotals,
      attempts,
      errorReasons,
      reasonTotals,
      latency: lat.chart,
      latencyTotals: lat.totals,
      credentialErrors,
    };
  }

  /** p50/p95 per provider and bucket from the latency histogram. */
  latency(range: RangeKey): { chart: Chart; totals: Overview["latencyTotals"] } {
    const { r, from, start, bucketSeconds } = this.frame(range);
    const nb = LATENCY_BUCKETS_MS.length + 1;
    const hist = new Map<Provider, number[][]>();
    const whole = new Map<Provider, number[]>();
    for (const p of PROVIDERS) {
      hist.set(
        p,
        Array.from({ length: r.count }, () => new Array<number>(nb).fill(0)),
      );
      whole.set(p, new Array<number>(nb).fill(0));
    }
    for (const row of this.rows(range, "lat", "")) {
      const [p, b] = row.key.split(":") as [Provider, string];
      const h = hist.get(p);
      const w = whole.get(p);
      const bi = Number(b);
      const i = Math.floor((row.t - from) / r.per);
      if (!h || !w || !Number.isInteger(bi) || bi < 0 || bi >= nb || i < 0 || i >= r.count)
        continue;
      (h[i] as number[])[bi] = ((h[i] as number[])[bi] ?? 0) + row.n;
      w[bi] = (w[bi] ?? 0) + row.n;
    }
    const sums: Record<string, number> = {};
    for (const row of this.rows(range, "latsum", "")) sums[row.key] = (sums[row.key] ?? 0) + row.n;
    const series: Series[] = [];
    const totals = {} as Overview["latencyTotals"];
    for (const p of PROVIDERS) {
      const h = hist.get(p) as number[][];
      series.push({
        key: `${p}:p50`,
        label: `${PROVIDER_LABEL[p]} p50`,
        values: h.map((c) => histogramPercentile(c, 0.5)),
      });
      series.push({
        key: `${p}:p95`,
        label: `${PROVIDER_LABEL[p]} p95`,
        values: h.map((c) => histogramPercentile(c, 0.95)),
      });
      const w = whole.get(p) as number[];
      const n = w.reduce((a, b) => a + b, 0);
      totals[p] = {
        p50: histogramPercentile(w, 0.5),
        p95: histogramPercentile(w, 0.95),
        mean: n ? (sums[p] ?? 0) / n : null,
        n,
      };
    }
    return { chart: { range, start, bucketSeconds, count: r.count, series }, totals };
  }

  /** Device development per day (all instances: '' or one instance). */
  devices(days: number, instance = ""): DeviceHistory {
    const nowS = Math.floor(this.nowMs() / 1000);
    const today = Math.floor(nowS / 86400);
    const first = today - days + 1;
    const rows: DeviceDailyRow[] = this.store.deviceDaily(instance, days);
    const idx = (day: string) => Math.floor(Date.parse(`${day}T00:00:00Z`) / 86_400_000) - first;
    const platforms = Object.keys(PLATFORM_LABEL);
    const active = new Map<string, Array<number | null>>(
      platforms.map((p) => [p, new Array<number | null>(days).fill(null)]),
    );
    const zero = () => new Array<number>(days).fill(0);
    const changes = { registered: zero(), gone: zero(), expired: zero(), deleted: zero() };
    const lastDay = new Map<string, number>();
    const table = new Map<string, DeviceHistory["table"][number]>();
    for (const r of rows) {
      const i = idx(r.day);
      if (i < 0 || i >= days) continue;
      const a = active.get(r.platform);
      // Days without a snapshot (relay not running) stay gaps; a snapshot row counts from 0.
      if (a) a[i] = (a[i] ?? 0) + r.active;
      changes.registered[i] = (changes.registered[i] ?? 0) + r.registered;
      changes.gone[i] = (changes.gone[i] ?? 0) + r.gone;
      changes.expired[i] = (changes.expired[i] ?? 0) + r.expired;
      changes.deleted[i] = (changes.deleted[i] ?? 0) + r.deleted;
      const k = `${r.platform}\t${r.environment}`;
      const t = table.get(k) ?? {
        platform: r.platform,
        environment: r.environment,
        total: 0,
        active: 0,
        registered: 0,
        gone: 0,
        expired: 0,
        deleted: 0,
      };
      if ((lastDay.get(k) ?? -1) <= i) {
        lastDay.set(k, i);
        t.total = r.total;
        t.active = r.active;
      }
      t.registered += r.registered;
      t.gone += r.gone;
      t.expired += r.expired;
      t.deleted += r.deleted;
      table.set(k, t);
    }
    // A day with any snapshot row: platforms without a row there had no devices.
    const snapDays = new Set(rows.map((r) => idx(r.day)));
    for (const a of active.values()) for (const i of snapDays) if (i >= 0 && i < days) a[i] ??= 0;
    const start = first * 86400;
    const activeSeries = platforms
      .filter((p) => (active.get(p) ?? []).some((v) => v))
      .map((p) => ({ key: p, label: PLATFORM_LABEL[p] ?? p, values: active.get(p) ?? [] }));
    return {
      days,
      active: { range: "days", start, bucketSeconds: 86400, count: days, series: activeSeries },
      changes: {
        range: "days",
        start,
        bucketSeconds: 86400,
        count: days,
        series: [
          { key: "registered", label: "new", values: changes.registered },
          { key: "gone", label: "gone (uninstalled)", values: changes.gone },
          { key: "expired", label: "expired", values: changes.expired },
          { key: "deleted", label: "unregistered or deleted", values: changes.deleted },
        ],
      },
      table: [...table.values()]
        .filter((t) => t.total || t.registered || t.gone || t.expired || t.deleted)
        .sort(
          (a, b) =>
            platforms.indexOf(a.platform) - platforms.indexOf(b.platform) ||
            a.environment.localeCompare(b.environment),
        ),
    };
  }

  /** Instances that need a look: high error rate, sudden volume jump, silent after activity. */
  notable(s: NotableSettings, limit = 50): NotableInstance[] {
    this.stats.sync();
    const db = this.store.db;
    const minute = Math.floor(this.nowMs() / 60_000);
    const hour = Math.floor(minute / 60);
    const out: NotableInstance[] = [];

    const errors = db
      .prepare(
        `SELECT instance, SUM(count) AS n, SUM(CASE WHEN key = 'error' THEN count ELSE 0 END) AS e
         FROM stats_hourly WHERE kind = 'msg' AND instance != '' AND hour > ?
         GROUP BY instance HAVING n >= ? AND e * 100 >= ? * n ORDER BY e * 1.0 / n DESC LIMIT ?`,
      )
      .all(hour - 24, s.errorMinMessages, s.errorRatePct, limit) as Array<{
      instance: string;
      n: number;
      e: number;
    }>;
    for (const r of errors) {
      const pct = (r.e / r.n) * 100;
      out.push({
        instance: r.instance,
        kind: "errors",
        detail: `${pct.toFixed(pct < 10 ? 1 : 0)}% errors in 24 h (${r.e} of ${r.n} messages)`,
        value: pct,
      });
    }

    const recent = db
      .prepare(
        `SELECT instance, SUM(count) AS n FROM stats_minute
         WHERE kind = 'msg' AND instance != '' AND minute > ?
         GROUP BY instance HAVING n >= ? ORDER BY n DESC LIMIT ?`,
      )
      .all(minute - 60, s.jumpMinMessages, limit) as Array<{ instance: string; n: number }>;
    const hist = db.prepare(
      `SELECT hour, SUM(count) AS n FROM stats_hourly
       WHERE instance = ? AND kind = 'msg' AND hour BETWEEN ? AND ? GROUP BY hour`,
    );
    for (const r of recent) {
      // Baseline: the 168 full hours before the last two (the last-hour window overlaps them).
      const lo = hour - 169;
      const hi = hour - 2;
      const values = new Array<number>(hi - lo + 1).fill(0);
      for (const h of hist.all(r.instance, lo, hi) as Array<{ hour: number; n: number }>) {
        values[h.hour - lo] = h.n;
      }
      const usual = median(values);
      if (r.n > s.jumpFactor * usual) {
        out.push({
          instance: r.instance,
          kind: "jump",
          detail:
            usual > 0
              ? `${r.n} messages in the last hour, ${(r.n / usual).toFixed(1)}× its usual ${usual}/h`
              : `${r.n} messages in the last hour, usually none (median of 7 days: 0/h)`,
          value: usual > 0 ? r.n / usual : r.n,
        });
      }
    }

    const silent = db
      .prepare(
        `SELECT s.instance AS instance, MAX(s.hour) AS last FROM stats_hourly s
         WHERE s.kind = 'msg' AND s.instance != ''
         GROUP BY s.instance HAVING last < ?
         AND EXISTS (SELECT 1 FROM devices d WHERE d.instance = s.instance)
         ORDER BY last DESC LIMIT ?`,
      )
      .all(hour - s.silentDays * 24, limit) as Array<{ instance: string; last: number }>;
    for (const r of silent) {
      const days = Math.floor((hour - r.last) / 24);
      out.push({
        instance: r.instance,
        kind: "silent",
        detail: `no messages for ${days} days (last in the hour from ${new Date(r.last * 3_600_000).toISOString().slice(0, 13).replace("T", " ")}:00 UTC), devices still registered`,
        value: days,
      });
    }
    const order = { errors: 0, jump: 1, silent: 2 };
    return out.sort((a, b) => order[a.kind] - order[b.kind] || b.value - a.value).slice(0, limit);
  }

  /** Sum of a kind over the last `minutes` (≤ 120) for all instances, by key. */
  lastMinutes(kind: string, minutes: number): Record<string, number> {
    return this.stats.lastMinutes(kind, "", minutes);
  }
}
