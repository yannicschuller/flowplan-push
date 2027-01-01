import type { AlertEngine } from "./alerts.ts";
import type { Store } from "./db.ts";
import {
  HOURLY_RETENTION,
  MESSAGE_STATUSES,
  type Provider,
  reasonKey,
  type StatsCollector,
} from "./stats.ts";

/**
 * `GET /diagnostics` (README "Monitoring"): why deliveries and send requests
 * fail, for the operator's own tools. Read from what the statistics and the
 * alert engine keep anyway. Unlike /metrics it names the instances of the last
 * failures, so it has its own token. Never device or relay tokens, push
 * endpoints, IP addresses, payloads, or who paused sending.
 */

export interface DiagnosticsDeps {
  store: Store;
  stats: StatsCollector;
  alerts: AlertEngine;
  version: string;
  commit: string | null;
  /** Unix ms. */
  startedAt: number;
  unifiedPush: boolean;
}

type Windows = { lastHour: Record<string, number>; last24h: Record<string, number> };

export interface ProviderReason {
  provider: Provider | "unifiedpush" | "none";
  status: string;
  reason: string;
  lastHour: number;
  last24h: number;
}

const iso = (ms: number | null): string | null => (ms === null ? null : new Date(ms).toISOString());

/**
 * The statistics count UnifiedPush under the provider "none", next to messages
 * that never had a platform because they did not parse. Those carry no reason,
 * every UnifiedPush result does.
 */
function providerLabel(provider: string, reason: string): ProviderReason["provider"] {
  if (provider === "apns" || provider === "fcm") return provider;
  return reason === "unknown" ? "none" : "unifiedpush";
}

function providerReasons(w: Windows): ProviderReason[] {
  const out: ProviderReason[] = [];
  for (const key of new Set([...Object.keys(w.last24h), ...Object.keys(w.lastHour)])) {
    const [provider = "", status = "", reason = "unknown"] = key.split(":");
    out.push({
      provider: providerLabel(provider, reason),
      status,
      reason,
      lastHour: w.lastHour[key] ?? 0,
      last24h: w.last24h[key] ?? 0,
    });
  }
  return out.sort(
    (a, b) =>
      b.last24h - a.last24h ||
      `${a.provider}${a.status}${a.reason}`.localeCompare(`${b.provider}${b.status}${b.reason}`),
  );
}

/** UnifiedPush has no health of its own in the statistics, only its results by status. */
function unifiedPushResults(msgp: Record<string, number>): Record<string, number> {
  const out: Record<string, number> = {};
  for (const status of MESSAGE_STATUSES) {
    const n = msgp[`unifiedpush:${status}`];
    if (n) out[status] = n;
  }
  return out;
}

export function buildDiagnostics(d: DiagnosticsDeps) {
  const { stats, store } = d;
  const windows = (kind: string): Windows => ({
    lastHour: stats.lastMinutes(kind),
    last24h: stats.lastHours(kind),
  });
  const now = stats.nowMillis();
  const auth = windows("auth");
  const reasons = providerReasons(windows("err"));
  const msgp = windows("msgp");
  const first = store.db.prepare("SELECT MIN(hour) AS h FROM stats_hourly").get() as {
    h: number | null;
  };
  const health = (p: Provider) => {
    const h = stats.providers[p];
    return {
      configured: h.configured,
      errorStreak: h.errorStreak,
      lastOkAt: iso(h.lastOkAt),
      lastErrorAt: iso(h.lastErrorAt),
      lastErrorReason: h.lastErrorReason === null ? null : reasonKey(h.lastErrorReason),
    };
  };
  return {
    generatedAt: iso(now),
    version: d.version,
    commit: d.commit,
    startedAt: iso(d.startedAt),
    since: {
      // Kept in memory only: gone after a restart.
      failures: iso(d.startedAt),
      providerHealth: iso(d.startedAt),
      // Kept in the database: a younger relay has less than 24 hours to count.
      counters: iso(
        first.h === null ? null : Math.max(first.h * 3_600_000, now - HOURLY_RETENTION * 3_600_000),
      ),
    },
    /** Newest first, at most RECENT_FAILURES. */
    failures: stats.recentFailures().map((f) => {
      const reason = reasonKey(f.reason);
      return {
        at: iso(f.at),
        provider: f.platform === "unifiedpush" ? "unifiedpush" : f.provider,
        platform: f.platform,
        status: f.status,
        reason,
        instance: f.instance,
      };
    }),
    authFailures: auth,
    providerFailures: reasons,
    providers: {
      apns: health("apns"),
      fcm: health("fcm"),
      unifiedpush: {
        configured: d.unifiedPush,
        lastHour: unifiedPushResults(msgp.lastHour),
        last24h: unifiedPushResults(msgp.last24h),
      },
    },
    alerts: d.alerts.states().map((a) => ({
      key: a.key,
      active: a.active,
      since: a.since === null ? null : iso(a.since * 1000),
      value: a.value,
      updatedAt: iso(a.updatedAt * 1000),
    })),
  };
}
