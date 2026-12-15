import { z } from "zod";
import type { Store } from "./db.ts";

/**
 * Operator settings of the analytics (notable instances) and the alerts,
 * editable in the admin dashboard and stored as JSON in the `settings` table.
 * Thresholds only: secrets (SMTP password, webhook URL) come from the
 * environment and are never stored here.
 */

const int = (min: number, max: number) => z.number().int().min(min).max(max);

export const notableSchema = z.object({
  /** Error rate (status error, % of all messages) over 24 h that makes an instance notable. */
  errorRatePct: int(1, 100),
  /** Messages in 24 h an instance needs before its error rate counts. */
  errorMinMessages: int(1, 1_000_000),
  /** Last hour > this factor × its median hourly volume of the previous 7 days. */
  jumpFactor: z.number().min(1.5).max(1000),
  /** Messages in the last hour an instance needs before a jump counts. */
  jumpMinMessages: int(1, 1_000_000),
  /** Days without a message after having sent before (within the 30-day statistics). */
  silentDays: int(1, 29),
});
export type NotableSettings = z.infer<typeof notableSchema>;

export const NOTABLE_DEFAULTS: NotableSettings = {
  errorRatePct: 20,
  errorMinMessages: 20,
  jumpFactor: 5,
  jumpMinMessages: 50,
  silentDays: 3,
};

export const WEBHOOK_FORMATS = ["json", "discord", "ntfy"] as const;
export const REPORT_FREQUENCIES = ["off", "daily", "weekly"] as const;
export type ReportFrequency = (typeof REPORT_FREQUENCIES)[number];
export type WebhookFormat = (typeof WEBHOOK_FORMATS)[number];

export const alertSchema = z.object({
  /** Send e-mails (when SMTP and ALERT_EMAIL_TO are configured). */
  emailEnabled: z.boolean(),
  /** Call the webhook (when ALERT_WEBHOOK_URL is configured). */
  webhookEnabled: z.boolean(),
  webhookFormat: z.enum(WEBHOOK_FORMATS),
  /** At most one alert per problem within this many minutes. */
  cooldownMinutes: int(5, 7 * 24 * 60),

  providerEnabled: z.boolean(),
  /** Consecutive failed deliveries (status error) of APNs or FCM without a success. */
  providerErrorStreak: int(1, 10_000),

  errorRateEnabled: z.boolean(),
  /** Overall error rate (status error, % of all messages) … */
  errorRatePct: int(1, 100),
  /** … over this many minutes … */
  errorRateMinutes: int(5, 120),
  /** … with at least this many messages in the window. */
  errorRateMinMessages: int(1, 1_000_000),

  credentialsEnabled: z.boolean(),
  /** Credential errors (APNs key / FCM service account) within the window that alert. */
  credentialsMinErrors: int(1, 10_000),
  credentialsMinutes: int(5, 120),

  authEnabled: z.boolean(),
  /** Authentication failures of send requests within the window that alert. */
  authFailures: int(1, 1_000_000),
  authMinutes: int(5, 120),

  pauseEnabled: z.boolean(),
  /** Alert when sending has been paused (kill switch) for this many minutes (0: at once). */
  pauseMinutes: int(0, 7 * 24 * 60),

  /** Alert while registrations are encrypted with an old storage key (rotate-keys pending). */
  staleKeyEnabled: z.boolean(),

  /** Alert when instances are notable (thresholds of the notable-instances section). */
  notableEnabled: z.boolean(),

  /** Report by e-mail: off, every day or every week, at this full hour (UTC). */
  reportFrequency: z.enum(REPORT_FREQUENCIES),
  reportHour: int(0, 23),
  /** Weekday of the weekly report: 1 = Monday … 7 = Sunday. */
  reportWeekday: int(1, 7),
});
export type AlertSettings = z.infer<typeof alertSchema>;

export const ALERT_DEFAULTS: AlertSettings = {
  emailEnabled: true,
  webhookEnabled: true,
  webhookFormat: "json",
  cooldownMinutes: 60,
  providerEnabled: true,
  providerErrorStreak: 10,
  errorRateEnabled: true,
  errorRatePct: 10,
  errorRateMinutes: 15,
  errorRateMinMessages: 20,
  credentialsEnabled: true,
  credentialsMinErrors: 1,
  credentialsMinutes: 15,
  authEnabled: true,
  authFailures: 200,
  authMinutes: 10,
  pauseEnabled: true,
  pauseMinutes: 60,
  staleKeyEnabled: true,
  notableEnabled: false,
  reportFrequency: "off",
  reportHour: 7,
  reportWeekday: 1,
};

const NOTABLE_KEY = "notable_settings";
const ALERT_KEY = "alert_settings";

/** Stored values merged over the defaults; unreadable or out-of-range values fall back. */
function load<T extends Record<string, unknown>>(
  store: Store,
  key: string,
  schema: z.ZodType<T>,
  defaults: T,
): T {
  const raw = store.getSetting(key);
  if (!raw) return { ...defaults };
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { ...defaults };
  }
  if (!parsed || typeof parsed !== "object") return { ...defaults };
  const out: Record<string, unknown> = { ...defaults };
  const shape = (schema as unknown as z.ZodObject).shape as Record<string, z.ZodType>;
  for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
    const field = shape[k];
    if (field?.safeParse(v).success) out[k] = v;
  }
  return out as T;
}

export function getNotableSettings(store: Store): NotableSettings {
  return load(store, NOTABLE_KEY, notableSchema, NOTABLE_DEFAULTS);
}

export function getAlertSettings(store: Store): AlertSettings {
  return load(store, ALERT_KEY, alertSchema, ALERT_DEFAULTS);
}

export class SettingsError extends Error {}

/**
 * Form fields → typed values: checkboxes are "on" when ticked, numbers are
 * whole or decimal. `prefix` names the fields of one section when two
 * sections share a form (the notable thresholds use "notable_").
 */
function fromForm(
  form: URLSearchParams,
  shape: Record<string, z.ZodType>,
  current: Record<string, unknown>,
  prefix = "",
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, field] of Object.entries(shape)) {
    const cur = current[k];
    const raw = form.get(prefix + k);
    if (typeof cur === "boolean") {
      out[k] = raw === "on" || raw === "true" || raw === "1";
    } else if (typeof cur === "number") {
      const t = (raw ?? "").trim();
      if (!/^\d+(\.\d+)?$/.test(t)) throw new SettingsError(`${k} must be a number`);
      out[k] = Number(t);
    } else {
      out[k] = raw ?? "";
    }
    const r = field.safeParse(out[k]);
    if (!r.success) throw new SettingsError(`${k}: ${r.error.issues[0]?.message ?? "invalid"}`);
  }
  return out;
}

/** Changed fields as { field: [old, new] } (for the audit log). */
function diff(a: Record<string, unknown>, b: Record<string, unknown>) {
  const d: Record<string, [unknown, unknown]> = {};
  for (const k of Object.keys(b)) if (a[k] !== b[k]) d[k] = [a[k], b[k]];
  return d;
}

/** Field prefix of the notable thresholds in the combined alerts form. */
export const NOTABLE_PREFIX = "notable_";

export function parseNotableForm(
  store: Store,
  form: URLSearchParams,
  prefix = "",
): { next: NotableSettings; changes: Record<string, [unknown, unknown]> } {
  const cur = getNotableSettings(store);
  const next = notableSchema.parse(fromForm(form, notableSchema.shape, cur, prefix));
  return { next, changes: diff(cur, next) };
}

export function parseAlertForm(
  store: Store,
  form: URLSearchParams,
): { next: AlertSettings; changes: Record<string, [unknown, unknown]> } {
  const cur = getAlertSettings(store);
  const next = alertSchema.parse(fromForm(form, alertSchema.shape, cur));
  return { next, changes: diff(cur, next) };
}

export function saveNotableSettings(store: Store, s: NotableSettings): void {
  store.setSetting(NOTABLE_KEY, JSON.stringify(notableSchema.parse(s)));
}

export function saveAlertSettings(store: Store, s: AlertSettings): void {
  store.setSetting(ALERT_KEY, JSON.stringify(alertSchema.parse(s)));
}
