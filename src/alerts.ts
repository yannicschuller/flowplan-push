import type { NotableInstance } from "./analytics.ts";
import type { Store } from "./db.ts";
import type { Logger } from "./log.ts";
import type { AlertMessage, ChannelResult, Notifier } from "./notify.ts";
import type { Report, ReportPeriod } from "./report.ts";
import { reportDue } from "./report.ts";
import { type AlertSettings, getAlertSettings } from "./settings.ts";
import { CREDENTIAL_REASONS, type Provider, type StatsCollector } from "./stats.ts";

/**
 * Operator alerts. Every minute the rules are evaluated over the aggregate
 * statistics; a problem that starts sends one alert (at most one per problem
 * within the cooldown) and, once it is over, one "resolved" message. The
 * state lives in `alert_state`, so a restart neither repeats nor forgets an
 * alert. Messages carry aggregate numbers only.
 */

export const ALERT_INTERVAL_MS = 60_000;

export interface Problem {
  key: string;
  active: boolean;
  severity: "critical" | "warning";
  title: string;
  /** What is wrong (firing) – aggregates only. */
  text: string;
  /** Short current value for the dashboard ("12 in a row", "14% of 230"). */
  value: string;
}

export interface AlertStateRow {
  key: string;
  active: boolean;
  since: number | null;
  notified: boolean;
  lastSentAt: number | null;
  value: string | null;
  updatedAt: number;
}

const PROVIDER_NAME: Record<Provider, string> = { apns: "APNs (iOS)", fcm: "FCM (Android)" };

function sum(r: Record<string, number>): number {
  return Object.values(r).reduce((a, b) => a + b, 0);
}

function pct(part: number, total: number): string {
  const p = total ? (part / total) * 100 : 0;
  return `${p < 10 ? p.toFixed(1) : Math.round(p)}%`;
}

/** State outside the statistics that some rules read (pause, storage keys, notable instances). */
export interface RuleContext {
  /** Unix seconds. */
  now: number;
  paused: { since: number; by: string; reason: string } | null;
  staleKeyDevices: number;
  notable: NotableInstance[];
}

/** Rules whose problems are critical (shown red); the others are warnings. */
export function isCriticalProblem(key: string): boolean {
  return key.startsWith("provider:") || key.startsWith("credentials:") || key === "paused";
}

/** Evaluates every rule; disabled rules report inactive. Pure apart from reading statistics. */
export function evaluateRules(
  stats: StatsCollector,
  s: AlertSettings,
  ctx: RuleContext | null = null,
): Problem[] {
  const out: Problem[] = [];
  for (const p of ["apns", "fcm"] as const) {
    const h = stats.providers[p];
    const streak = h.errorStreak;
    out.push({
      key: `provider:${p}`,
      active: s.providerEnabled && h.configured && streak >= s.providerErrorStreak,
      severity: "critical",
      title: `${PROVIDER_NAME[p]} is failing`,
      text: `${streak} deliveries through ${PROVIDER_NAME[p]} failed in a row without a single success (threshold ${s.providerErrorStreak}). Last error: ${h.lastErrorReason ?? "unknown"}.`,
      value: `${streak} failed in a row`,
    });
  }

  const msgs = stats.lastMinutes("msg", "", s.errorRateMinutes);
  const total = sum(msgs);
  const errors = msgs.error ?? 0;
  out.push({
    key: "error_rate",
    active:
      s.errorRateEnabled &&
      total >= s.errorRateMinMessages &&
      errors * 100 >= s.errorRatePct * total &&
      errors > 0,
    severity: "warning",
    title: "High error rate",
    text: `${pct(errors, total)} of all messages failed in the last ${s.errorRateMinutes} minutes (${errors} of ${total}; threshold ${s.errorRatePct}%).`,
    value: `${pct(errors, total)} of ${total}`,
  });

  const reasons = stats.lastMinutes("err", "", s.credentialsMinutes);
  for (const p of ["apns", "fcm"] as const) {
    const hits = Object.entries(reasons).filter(([k]) => {
      const [prov, status, reason = ""] = k.split(":");
      return prov === p && status === "error" && CREDENTIAL_REASONS[p].includes(reason);
    });
    const n = hits.reduce((a, [, v]) => a + v, 0);
    const which = hits.map(([k]) => k.split(":")[2]).join(", ");
    out.push({
      key: `credentials:${p}`,
      active: s.credentialsEnabled && n >= s.credentialsMinErrors,
      severity: "critical",
      title:
        p === "apns"
          ? "APNs refuses the relay's auth key"
          : "FCM refuses the relay's service account",
      text: `${n} deliveries in the last ${s.credentialsMinutes} minutes were refused because of the relay's ${p === "apns" ? "APNs key (APNS_KEY, APNS_KEY_ID, APNS_TEAM_ID)" : "FCM credentials (FCM_SERVICE_ACCOUNT)"}: ${which || "–"}. Check whether the key was revoked or expired.`,
      value: `${n} in ${s.credentialsMinutes} min`,
    });
  }

  const auth = sum(stats.lastMinutes("auth", "", s.authMinutes));
  out.push({
    key: "auth_failures",
    active: s.authEnabled && auth >= s.authFailures,
    severity: "warning",
    title: "Spike in authentication failures",
    text: `${auth} send requests failed authentication in the last ${s.authMinutes} minutes (threshold ${s.authFailures}). Someone may be probing the relay, or an instance has a broken key.`,
    value: `${auth} in ${s.authMinutes} min`,
  });

  if (ctx) {
    const p = ctx.paused;
    const pausedMin = p ? Math.floor((ctx.now - p.since) / 60) : 0;
    out.push({
      key: "paused",
      active: s.pauseEnabled && p !== null && pausedMin >= s.pauseMinutes,
      severity: "critical",
      title: "Sending is paused",
      text: p
        ? `The relay refuses every send request (kill switch) since ${new Date(p.since * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC, for ${pausedMin} min, by ${p.by}: ${p.reason}. No notification reaches any device until an administrator resumes sending.`
        : "Sending is not paused.",
      value: p ? `paused for ${pausedMin} min` : "not paused",
    });
    out.push({
      key: "stale_key",
      active: s.staleKeyEnabled && ctx.staleKeyDevices > 0,
      severity: "warning",
      title: "Registrations use an old storage key",
      text: `${ctx.staleKeyDevices} registrations are still encrypted with an old RELAY_STORAGE_KEY. Run \`admin rotate-keys\`, then remove the old key from RELAY_OLD_STORAGE_KEYS.`,
      value: `${ctx.staleKeyDevices} registrations`,
    });
    const n = ctx.notable.length;
    out.push({
      key: "notable",
      active: s.notableEnabled && n > 0,
      severity: "warning",
      title: "Notable instances",
      text: `${n === 1 ? "1 instance is" : `${n} instances are`} notable: ${ctx.notable
        .slice(0, 5)
        .map((x) => `${x.instance} (${x.detail})`)
        .join("; ")}${n > 5 ? "; …" : ""}.`,
      value: n === 1 ? "1 instance" : `${n} instances`,
    });
  }
  return out;
}

function resolvedTitle(key: string, title: string): string {
  if (key === "paused") return "Sending resumed";
  if (key === "stale_key") return "Storage key rotation finished";
  if (key === "notable") return "No notable instances";
  return title.replace(/ is failing$/, " recovered");
}

export interface AlertEngineOptions {
  /** State for the pause, storage-key and notable rules (without it those rules are off). */
  context?: () => Omit<RuleContext, "now">;
  /** Builds the e-mail report (without it no report is sent). */
  report?: (period: ReportPeriod) => Report;
}

/** Settings key of the time (unix ms) the last report went out. */
const REPORT_LAST_KEY = "report_last_sent";

export class AlertEngine {
  private readonly store: Store;
  private readonly stats: StatsCollector;
  private readonly notifier: Notifier;
  private readonly logger: Logger;
  private readonly now: () => number;
  private readonly opts: AlertEngineOptions;
  private running: Promise<void> | null = null;
  private timer: NodeJS.Timeout | null = null;

  constructor(
    store: Store,
    stats: StatsCollector,
    notifier: Notifier,
    logger: Logger,
    now: () => number = Date.now,
    opts: AlertEngineOptions = {},
  ) {
    this.store = store;
    this.stats = stats;
    this.notifier = notifier;
    this.logger = logger;
    this.now = now;
    this.opts = opts;
  }

  /** The rule context now (null when the engine was built without one). */
  ruleContext(): RuleContext | null {
    const c = this.opts.context?.();
    return c ? { ...c, now: Math.floor(this.now() / 1000) } : null;
  }

  /** Unix ms of the last report, or null. */
  lastReportAt(): number | null {
    const v = Number(this.store.getSetting(REPORT_LAST_KEY));
    return Number.isFinite(v) && v > 0 ? v : null;
  }

  /** Sends the report now (the "Send report now" button); null without e-mail or report. */
  async sendReport(period: ReportPeriod): Promise<ChannelResult | null> {
    if (!this.opts.report) return null;
    let r: Report;
    try {
      r = this.opts.report(period);
    } catch (e) {
      this.logger.error("report failed", { error: e });
      return { channel: "email", ok: false, error: "build_failed" };
    }
    const res = await this.notifier.sendEmail(r.subject, r.text);
    if (res?.ok) this.store.setSetting(REPORT_LAST_KEY, String(this.now()));
    return res;
  }

  private async maybeReport(s: AlertSettings): Promise<void> {
    if (!this.opts.report || !this.notifier.emailConfigured || s.reportFrequency === "off") return;
    if (!reportDue(s, this.now(), this.lastReportAt())) return;
    // Mark first, so a slow or failing SMTP server does not cause a report every minute.
    this.store.setSetting(REPORT_LAST_KEY, String(this.now()));
    await this.sendReport(s.reportFrequency);
  }

  get channels() {
    return {
      email: this.notifier.emailConfigured,
      webhook: this.notifier.webhookConfigured,
      emailTo: this.notifier.config.email?.to ?? [],
    };
  }

  start(intervalMs = ALERT_INTERVAL_MS): void {
    if (this.timer) return;
    this.timer = setInterval(() => {
      void this.tick();
    }, intervalMs);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  states(): AlertStateRow[] {
    return (
      this.store.db
        .prepare(
          "SELECT key, active, since, notified, last_sent_at, value, updated_at FROM alert_state ORDER BY key",
        )
        .all() as Array<{
        key: string;
        active: number;
        since: number | null;
        notified: number;
        last_sent_at: number | null;
        value: string | null;
        updated_at: number;
      }>
    ).map((r) => ({
      key: r.key,
      active: r.active === 1,
      since: r.since,
      notified: r.notified === 1,
      lastSentAt: r.last_sent_at,
      value: r.value,
      updatedAt: r.updated_at,
    }));
  }

  private save(r: AlertStateRow): void {
    this.store.db
      .prepare(
        `INSERT INTO alert_state (key, active, since, notified, last_sent_at, value, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET active = excluded.active, since = excluded.since,
           notified = excluded.notified, last_sent_at = excluded.last_sent_at,
           value = excluded.value, updated_at = excluded.updated_at`,
      )
      .run(
        r.key,
        r.active ? 1 : 0,
        r.since,
        r.notified ? 1 : 0,
        r.lastSentAt,
        r.value,
        r.updatedAt,
      );
  }

  /** One evaluation; overlapping calls wait for the running one. Never throws. */
  tick(): Promise<void> {
    if (this.running) return this.running;
    this.running = this.evaluate()
      .catch((e: unknown) => {
        this.logger.error("alert evaluation failed", { error: e });
      })
      .finally(() => {
        this.running = null;
      });
    return this.running;
  }

  private async evaluate(): Promise<void> {
    const s = getAlertSettings(this.store);
    const problems = evaluateRules(this.stats, s, this.ruleContext());
    const now = this.now();
    const nowS = Math.floor(now / 1000);
    const known = new Map(this.states().map((r) => [r.key, r]));
    const cooldown = s.cooldownMinutes * 60;
    const channels = { email: s.emailEnabled, webhook: s.webhookEnabled, format: s.webhookFormat };
    for (const p of problems) {
      const st = known.get(p.key) ?? {
        key: p.key,
        active: false,
        since: null,
        notified: false,
        lastSentAt: null,
        value: null,
        updatedAt: nowS,
      };
      if (p.active && !st.active) {
        const quiet = st.lastSentAt !== null && nowS - st.lastSentAt < cooldown;
        const next: AlertStateRow = {
          ...st,
          active: true,
          since: nowS,
          notified: false,
          value: p.value,
          updatedAt: nowS,
        };
        if (!quiet) {
          const r = await this.notify(
            {
              event: "firing",
              key: p.key,
              severity: p.severity,
              title: p.title,
              text: p.text,
              at: now,
            },
            channels,
          );
          if (r.some((x) => x.ok)) {
            next.notified = true;
            next.lastSentAt = nowS;
          }
        } else {
          this.logger.info("alert suppressed (cooldown)", { problem: p.key });
        }
        this.save(next);
      } else if (!p.active && st.active) {
        const next: AlertStateRow = { ...st, active: false, value: p.value, updatedAt: nowS };
        // Only an alert that went out gets its "resolved"; a rule switched off resolves silently.
        if (st.notified && this.ruleEnabled(p.key, s)) {
          const mins = st.since !== null ? Math.max(1, Math.round((nowS - st.since) / 60)) : null;
          await this.notify(
            {
              event: "resolved",
              key: p.key,
              severity: p.severity,
              title: resolvedTitle(p.key, p.title),
              text: `Resolved${mins ? ` after ${mins} min` : ""}: ${p.title}. Now: ${p.value}.`,
              at: now,
            },
            channels,
          );
        }
        next.notified = false;
        this.save(next);
      } else if (p.active && st.value !== p.value) {
        this.save({ ...st, value: p.value, updatedAt: nowS });
      }
    }
    await this.maybeReport(s);
  }

  private ruleEnabled(key: string, s: AlertSettings): boolean {
    if (key.startsWith("provider:")) return s.providerEnabled;
    if (key.startsWith("credentials:")) return s.credentialsEnabled;
    if (key === "error_rate") return s.errorRateEnabled;
    if (key === "auth_failures") return s.authEnabled;
    if (key === "paused") return s.pauseEnabled;
    if (key === "stale_key") return s.staleKeyEnabled;
    if (key === "notable") return s.notableEnabled;
    return true;
  }

  private async notify(
    m: AlertMessage,
    channels: Parameters<Notifier["send"]>[1],
  ): Promise<ChannelResult[]> {
    try {
      return await this.notifier.send(m, channels);
    } catch (e) {
      this.logger.error("alert sending failed", { error: e });
      return [];
    }
  }

  /** "Send test alert": every configured channel, regardless of the on/off switches. */
  async sendTest(by: string): Promise<ChannelResult[]> {
    const s = getAlertSettings(this.store);
    return this.notify(
      {
        event: "test",
        key: "test",
        severity: "info",
        title: "Test alert",
        text: `This is a test alert from the Flowplan push relay, sent by ${by} from the admin dashboard. If you read this, the channel works.`,
        at: this.now(),
      },
      { email: true, webhook: true, format: s.webhookFormat },
    );
  }
}
