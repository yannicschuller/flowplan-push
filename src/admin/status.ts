import { isCriticalProblem } from "../alerts.ts";
import type { NotableInstance } from "../analytics.ts";
import type { ProviderHealth } from "../stats.ts";

/**
 * The relay's overall state in one word and a few reasons, for the page
 * header of every admin page and the e-mail report. Derived from the pause,
 * the database, the providers, the active alerts and the notable instances:
 * "All fine" only when none of them has anything to say.
 */

export type Tone = "ok" | "warn" | "error";

export interface StatusReason {
  tone: Tone;
  text: string;
  /** Admin page that explains it. */
  href: string;
}

export interface RelayStatus {
  tone: Tone;
  /** "All fine", "Needs attention" or the first critical reason. */
  label: string;
  reasons: StatusReason[];
}

export interface StatusInput {
  paused: { since: number; by: string; reason: string } | null;
  dbOk: boolean;
  providers: { apns: ProviderHealth; fcm: ProviderHealth };
  /** Active alert problems (alert_state rows). */
  activeAlerts: Array<{ key: string; value: string | null }>;
  notable: NotableInstance[];
}

const PROVIDER_NAME = { apns: "APNs", fcm: "FCM" } as const;

/** A provider whose last answer was a failure (newer than its last success). */
export function providerFailing(p: ProviderHealth): boolean {
  return p.configured && p.lastErrorAt !== null && (!p.lastOkAt || p.lastErrorAt > p.lastOkAt);
}

const ALERT_TEXT: Record<string, string> = {
  "provider:apns": "APNs is failing",
  "provider:fcm": "FCM is failing",
  "credentials:apns": "APNs refuses the relay's key",
  "credentials:fcm": "FCM refuses the relay's service account",
  error_rate: "High error rate",
  auth_failures: "Spike in authentication failures",
  paused: "Sending is paused",
  stale_key: "Old storage key in use",
  notable: "Notable instances",
};

export function deriveStatus(i: StatusInput): RelayStatus {
  const reasons: StatusReason[] = [];
  const keys = new Set(i.activeAlerts.map((a) => a.key));
  if (i.paused)
    reasons.push({
      tone: "error",
      text: "Sending is paused",
      href: "/admin/act?action=resume_sending",
    });
  if (!i.dbOk) reasons.push({ tone: "error", text: "Database unavailable", href: "/admin" });
  for (const a of i.activeAlerts) {
    // The pause and the notable list speak for themselves below.
    if (a.key === "paused" || a.key === "notable") continue;
    reasons.push({
      tone: isCriticalProblem(a.key) ? "error" : "warn",
      text: `${ALERT_TEXT[a.key] ?? a.key}${a.value ? ` (${a.value})` : ""}`,
      href: "/admin/alerts",
    });
  }
  for (const p of ["apns", "fcm"] as const) {
    const h = i.providers[p];
    if (providerFailing(h) && !keys.has(`provider:${p}`) && !keys.has(`credentials:${p}`))
      reasons.push({
        tone: "warn",
        text: `${PROVIDER_NAME[p]}: last delivery failed${h.lastErrorReason ? ` (${h.lastErrorReason})` : ""}`,
        href: "/admin/delivery",
      });
  }
  if (!i.providers.apns.configured && !i.providers.fcm.configured)
    reasons.push({ tone: "warn", text: "No push provider configured", href: "/admin/delivery" });
  const failing = i.notable.filter((n) => n.kind !== "silent").length;
  const silent = i.notable.length - failing;
  if (failing)
    reasons.push({
      tone: "warn",
      text: failing === 1 ? "1 instance with problems" : `${failing} instances with problems`,
      href: "/admin/instances?status=notable",
    });
  if (silent)
    reasons.push({
      tone: "warn",
      text: silent === 1 ? "1 silent instance" : `${silent} silent instances`,
      href: "/admin/instances?status=silent",
    });
  const firstError = reasons.find((r) => r.tone === "error");
  if (firstError) return { tone: "error", label: firstError.text, reasons };
  if (reasons.length) return { tone: "warn", label: "Needs attention", reasons };
  return { tone: "ok", label: "All fine", reasons };
}
