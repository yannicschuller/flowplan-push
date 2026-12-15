export type DeliveryStatus = "ok" | "gone" | "invalid" | "error";

export interface DeliveryResult {
  status: DeliveryStatus;
  /** Provider reason (e.g. "BadDeviceToken", "UNREGISTERED") – for logs and metrics only. */
  reason?: string;
}

export const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms).unref?.());

/** Backoff before the single retry: honours Retry-After up to 5 s, otherwise 250–750 ms. */
export function retryDelayMs(retryAfterHeader: string | undefined, base: number): number {
  const ra = Number(retryAfterHeader);
  if (Number.isFinite(ra) && ra > 0) return Math.min(5000, ra * 1000);
  return base + Math.floor(Math.random() * base * 2);
}

/**
 * Result of an operator's credential check (admin "Check credentials"): a
 * request that proves Apple or Google accept the relay's credentials without
 * reaching any device.
 */
export interface CredentialCheck {
  provider: "apns" | "fcm";
  /** true: accepted; false: refused; null: no answer (network, provider down). */
  ok: boolean | null;
  /** Short code or reason (never a token, key or message body). */
  detail: string;
}
