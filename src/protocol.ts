import { z } from "zod";
import { decodeBase64Url } from "./crypto/encoding.ts";
import { RELAY_TOKEN_PATTERN } from "./crypto/tokens.ts";

/** Request schemas for PROTOCOL v1 (§2 and §3). Unknown fields are ignored and never forwarded. */

export const MAX_SEND_BODY_BYTES = 512 * 1024;
export const MAX_REGISTER_BODY_BYTES = 8 * 1024;
export const MAX_MESSAGES = 100;
/** PROTOCOL §6.1 (v1.1): ≤ 2800 bytes decoded keeps APNs/FCM messages under 4096 bytes. */
export const MAX_PAYLOAD_BYTES = 2800;
export const MAX_CONTENT_STATE_BYTES = 2048;
export const MAX_TTL_SECONDS = 2_419_200;
/** Envelope: version (1) + ephemeral public key (32) + nonce (12) + GCM tag (16). */
export const MIN_PAYLOAD_BYTES = 1 + 32 + 12 + 16;
export const PAYLOAD_VERSION = 0x01;

// biome-ignore lint/suspicious/noControlCharactersInRegex: rejecting control characters on purpose
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const APNS_TOKEN = /^[0-9a-fA-F]{64,200}$/;
const FCM_TOKEN = /^[A-Za-z0-9_:.-]{32,4096}$/;
/** PROTOCOL §6.12: a UnifiedPush endpoint is the "device token" – an https URL. */
export const MAX_UNIFIEDPUSH_ENDPOINT = 2048;

/**
 * A UnifiedPush endpoint as the distributor hands it to the app: https (http
 * only for localhost when private addresses are allowed – checked again when
 * sending), no credentials, no fragment, printable ASCII only. Whether the
 * host is a public address is decided at delivery time (safePost), so a
 * DNS answer cannot be pinned at registration and swapped later.
 */
export function isUnifiedPushEndpoint(value: string): boolean {
  if (value.length > MAX_UNIFIEDPUSH_ENDPOINT || !/^[\x21-\x7e]+$/.test(value)) return false;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.username || url.password || url.hash) return false;
  return (
    url.protocol === "https:" ||
    (url.protocol === "http:" && /^(localhost|127\.0\.0\.1|\[::1\])$/.test(url.hostname))
  );
}

export const registerSchema = z
  .object({
    platform: z.enum(["ios", "android", "ios-liveactivity", "ios-widgets", "unifiedpush"]),
    token: z.string().min(1).max(4096),
    // PROTOCOL §6.12: the PushKit (VoIP) token of the same iPhone, for calls.
    voipToken: z.string().min(1).max(200).nullish(),
    environment: z.enum(["production", "sandbox"]).nullish(),
    bundleId: z.string().min(1).max(155),
    instance: z.string().min(1).max(255),
  })
  .superRefine((v, ctx) => {
    const apns = (t: string) => APNS_TOKEN.test(t) && t.length % 2 === 0;
    const ok =
      v.platform === "android"
        ? FCM_TOKEN.test(v.token)
        : v.platform === "unifiedpush"
          ? isUnifiedPushEndpoint(v.token)
          : apns(v.token);
    if (!ok)
      ctx.addIssue({ code: "custom", path: ["token"], message: "invalid device token format" });
    if (v.voipToken != null && (v.platform !== "ios" || !apns(v.voipToken)))
      ctx.addIssue({ code: "custom", path: ["voipToken"], message: "invalid voip token" });
  });

export type RegisterRequest = z.infer<typeof registerSchema>;

function jsonBytes(v: unknown): number {
  return Buffer.byteLength(JSON.stringify(v) ?? "", "utf8");
}

const unixSeconds = z.number().int().min(0).max(4_102_444_800); // ≤ year 2100

export const liveActivitySchema = z.object({
  event: z.enum(["update", "end"]),
  contentState: z
    .record(z.string(), z.unknown())
    .refine((v) => jsonBytes(v) <= MAX_CONTENT_STATE_BYTES, "contentState exceeds 2 KB"),
  staleDate: unixSeconds.nullish(),
  dismissalDate: unixSeconds.nullish(),
});

export const messageSchema = z
  .object({
    to: z.string().regex(RELAY_TOKEN_PATTERN),
    // call_end: PROTOCOL §6.13 (v1.4) – a ring is over, phones stop ringing.
    type: z.enum(["alert", "background", "liveactivity", "widgets", "call_end"]),
    payload: z.string().max(8192).nullish(),
    category: z.enum(["task", "comment", "default"]).nullish(),
    collapseId: z
      .string()
      .min(1)
      .max(64)
      .refine(
        (s) => Buffer.byteLength(s, "utf8") <= 64 && !CONTROL_CHARS.test(s),
        "invalid collapseId",
      )
      .nullish(),
    badge: z.number().int().min(0).max(9999).nullish(),
    priority: z.enum(["high", "normal"]).nullish(),
    ttl: z.number().int().min(0).max(MAX_TTL_SECONDS).nullish(),
    liveActivity: liveActivitySchema.nullish(),
    // PROTOCOL §6.12: an incoming call's ring (type alert only).
    call: z.boolean().nullish(),
  })
  .superRefine((m, ctx) => {
    if (m.call && m.type !== "alert")
      ctx.addIssue({ code: "custom", path: ["call"], message: "only with type alert" });
    if (m.type === "liveactivity") {
      if (!m.liveActivity)
        ctx.addIssue({ code: "custom", path: ["liveActivity"], message: "required" });
      if (m.payload != null)
        ctx.addIssue({ code: "custom", path: ["payload"], message: "not allowed" });
    } else if (m.type === "call_end") {
      // PROTOCOL §6.13: an encrypted payload naming the call, nothing the
      // system would show (no category, badge or Live Activity); never a ring.
      for (const field of ["liveActivity", "category", "badge"] as const) {
        if (m[field] != null)
          ctx.addIssue({ code: "custom", path: [field], message: "not allowed" });
      }
      if (m.call) ctx.addIssue({ code: "custom", path: ["call"], message: "not allowed" });
      const decoded = m.payload == null ? null : decodeBase64Url(m.payload, MAX_PAYLOAD_BYTES);
      if (!decoded || decoded.length < MIN_PAYLOAD_BYTES || decoded[0] !== PAYLOAD_VERSION) {
        ctx.addIssue({ code: "custom", path: ["payload"], message: "invalid payload" });
      }
    } else if (m.type === "widgets") {
      // PROTOCOL §6.11: a content-free reload signal; widgets fetch their data
      // from the instance themselves, so nothing else may be carried.
      for (const field of ["payload", "liveActivity", "category", "collapseId", "badge"] as const) {
        if (m[field] != null)
          ctx.addIssue({ code: "custom", path: [field], message: "not allowed" });
      }
    } else {
      if (m.liveActivity != null)
        ctx.addIssue({ code: "custom", path: ["liveActivity"], message: "not allowed" });
      const decoded = m.payload == null ? null : decodeBase64Url(m.payload, MAX_PAYLOAD_BYTES);
      if (!decoded || decoded.length < MIN_PAYLOAD_BYTES || decoded[0] !== PAYLOAD_VERSION) {
        ctx.addIssue({ code: "custom", path: ["payload"], message: "invalid payload" });
      }
    }
  });

export type Message = z.infer<typeof messageSchema>;

/** Top-level body; messages are validated one by one so a bad message only fails itself. */
/** PROTOCOL §6.5: random requestId, 16 bytes base64url (22 chars, unpadded). */
export const REQUEST_ID_PATTERN = /^[A-Za-z0-9_-]{21}[AQgw](==)?$/;

export const sendBodySchema = z.object({
  requestId: z.string().regex(REQUEST_ID_PATTERN),
  messages: z.array(z.unknown()).min(1).max(MAX_MESSAGES),
});

export type ResultStatus = "ok" | "gone" | "forbidden" | "invalid" | "rate_limited" | "error";

export interface MessageResult {
  status: ResultStatus;
  retryAfter?: number;
}
