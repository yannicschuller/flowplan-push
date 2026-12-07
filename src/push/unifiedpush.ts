import { SafeFetchError, type SafeFetchOptions, safePost } from "../net/safeFetch.ts";
import { type DeliveryResult, retryDelayMs, sleep } from "./types.ts";

/**
 * UnifiedPush delivery (PROTOCOL §6.12): for Android phones without Google
 * services the app registers the endpoint its distributor (ntfy, NextPush,
 * Sunup …) handed it instead of an FCM token. The relay POSTs the message to
 * that endpoint – an arbitrary URL chosen by the phone, so every request
 * goes through safePost: https only, every DNS answer must be a public
 * address and the connection is pinned to it, no redirects, short timeout,
 * small answer. The body carries only the end-to-end encrypted payload and
 * the same plain fields as an FCM data message.
 */

export interface UnifiedPushRequest {
  endpoint: string;
  body: Buffer;
  ttlSeconds: number;
  urgency: "high" | "normal";
  /** RFC 8030 Topic (replaces an undelivered message with the same topic). */
  topic: string | null;
}

/** UnifiedPush: the message (with the HTTP request) must stay under 4096 bytes. */
export const UNIFIEDPUSH_MAX_BODY = 4096;
const TIMEOUT_MS = 8000;

export interface UnifiedPushClientOptions {
  allowPrivate: boolean;
  /** Tests: a resolver and TLS options for local servers. */
  fetchOptions?: Partial<SafeFetchOptions>;
}

/** Status of the distributor's server → what the relay reports for the message. */
export function mapUnifiedPushStatus(status: number): DeliveryResult["status"] | "retry" {
  if (status >= 200 && status < 300) return "ok";
  // RFC 8030: 404/410 – the subscription is gone (app uninstalled, unregistered).
  if (status === 404 || status === 410) return "gone";
  if (status === 400 || status === 413) return "invalid";
  if (status === 429 || status >= 500) return "retry";
  return "error";
}

export class UnifiedPushClient {
  private readonly opts: UnifiedPushClientOptions;

  constructor(opts: UnifiedPushClientOptions) {
    this.opts = opts;
  }

  async send(req: UnifiedPushRequest): Promise<DeliveryResult> {
    if (req.body.length > UNIFIEDPUSH_MAX_BODY)
      return { status: "invalid", reason: "PayloadTooLarge" };
    const headers: Record<string, string> = {
      "content-type": "application/json",
      ttl: String(req.ttlSeconds),
      urgency: req.urgency,
    };
    if (req.topic) headers.topic = req.topic;
    for (let attempt = 0; attempt < 2; attempt++) {
      let status: number;
      try {
        const res = await safePost(req.endpoint, req.body, headers, {
          allowPrivate: this.opts.allowPrivate,
          timeoutMs: TIMEOUT_MS,
          maxBytes: 4096,
          ...(this.opts.fetchOptions ?? {}),
        });
        status = res.status;
      } catch (e) {
        const code = e instanceof SafeFetchError ? e.code : "network";
        // An endpoint that can never be reached from here (a private address,
        // not https): not this device's fault right now – reported as invalid,
        // the registration stays.
        if (code === "address_not_allowed" || code === "scheme_not_allowed" || code === "bad_url")
          return { status: "invalid", reason: code };
        if (attempt === 0) {
          await sleep(retryDelayMs(undefined, 250));
          continue;
        }
        return { status: "error", reason: code };
      }
      const mapped = mapUnifiedPushStatus(status);
      if (mapped === "retry") {
        if (attempt === 0) {
          await sleep(retryDelayMs(undefined, 250));
          continue;
        }
        return { status: "error", reason: `HTTP ${status}` };
      }
      return { status: mapped, reason: mapped === "ok" ? undefined : `HTTP ${status}` };
    }
    return { status: "error", reason: "retry" };
  }
}
