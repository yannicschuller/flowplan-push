import { decodeBase64Url } from "../crypto/encoding.ts";
import type { DeviceRecord } from "../db.ts";
import { MAX_PAYLOAD_BYTES, type Message } from "../protocol.ts";
import type { ApnsRequest } from "./apns.ts";
import type { FcmMessage } from "./fcm.ts";
import type { UnifiedPushRequest } from "./unifiedpush.ts";

/**
 * Translates a protocol message into what reaches Apple / Google
 * (PROTOCOL §3 "What reaches Apple / Google"). Only fields defined here are
 * forwarded; nothing else from the request is passed through.
 */

export const DEFAULT_TTL_SECONDS = 86_400;
/** PROTOCOL §6.8: localized by the app (Localizable.strings), replaced by the NSE after decrypting. */
export const PLACEHOLDER_TITLE_LOC_KEY = "FP_PUSH_TITLE";
export const PLACEHOLDER_BODY_LOC_KEY = "FP_PUSH_BODY";

/** Canonical (unpadded) base64url form of the encrypted payload. */
function canonicalPayload(payload: string | null | undefined): string {
  const buf = payload == null ? null : decodeBase64Url(payload, MAX_PAYLOAD_BYTES);
  if (!buf) throw new Error("payload must be validated before building");
  return buf.toString("base64url");
}

export type BuildResult<T> = { ok: true; request: T } | { ok: false; status: "invalid" };

/** Message type must fit the registration's platform. */
export function typeMatchesPlatform(msg: Message, device: DeviceRecord): boolean {
  if (device.platform === "ios-liveactivity") return msg.type === "liveactivity";
  if (device.platform === "ios-widgets") return msg.type === "widgets";
  if (device.platform === "android" || device.platform === "unifiedpush")
    return msg.type === "alert" || msg.type === "background" || msg.type === "call_end";
  return msg.type === "alert" || msg.type === "background" || msg.type === "call_end";
}

/**
 * PROTOCOL §6.12: what a ring is called where the type travels in the clear
 * (§6.13: the end of a ring is `call_end`, its own message type).
 */
const wireType = (msg: Message) => (msg.call ? "call" : msg.type);

/**
 * PROTOCOL §6.12: a ring to an iPhone that registered a PushKit token goes as
 * a VoIP push (topic `<bundleId>.voip`), so the app can show CallKit's
 * incoming call screen; Apple requires the app to report a call for every
 * VoIP push, which the app does after decrypting `fp`. No alert, badge or
 * sound – CallKit rings. The expiration is the message's ttl (a ring is
 * worth nothing a minute later).
 */
export function buildVoipRequest(
  msg: Message,
  device: DeviceRecord,
  voipToken: string,
  nowSeconds: number,
): BuildResult<ApnsRequest> {
  const ended = msg.type === "call_end";
  if (device.platform !== "ios" || !(ended || (msg.type === "alert" && msg.call)))
    return { ok: false, status: "invalid" };
  const ttl = msg.ttl ?? DEFAULT_TTL_SECONDS;
  return {
    ok: true,
    request: {
      deviceToken: voipToken,
      environment: device.environment,
      expiration: ttl === 0 ? 0 : nowSeconds + ttl,
      collapseId: msg.collapseId ?? null,
      topic: `${device.bundleId}.voip`,
      pushType: "voip",
      priority: 10,
      // §6.13: `ended: 1` – the app reports the call to CallKit as ended.
      payload: ended
        ? { fp: canonicalPayload(msg.payload), call: 1, ended: 1 }
        : { fp: canonicalPayload(msg.payload), call: 1 },
    },
  };
}

export function buildApnsRequest(
  msg: Message,
  device: DeviceRecord,
  deviceToken: string,
  nowSeconds: number,
): BuildResult<ApnsRequest> {
  if (!typeMatchesPlatform(msg, device)) return { ok: false, status: "invalid" };
  const ttl = msg.ttl ?? DEFAULT_TTL_SECONDS;
  const expiration = ttl === 0 ? 0 : nowSeconds + ttl;
  const base = {
    deviceToken,
    environment: device.environment,
    expiration,
    collapseId: msg.collapseId ?? null,
  };

  if (msg.type === "alert") {
    const aps: Record<string, unknown> = {
      alert: { "title-loc-key": PLACEHOLDER_TITLE_LOC_KEY, "loc-key": PLACEHOLDER_BODY_LOC_KEY },
      "mutable-content": 1,
      sound: "default",
    };
    // Passed on as is: deliberately not one of the app's registered category
    // identifiers (PROTOCOL §6.10), so only the Notification Service
    // Extension – from the decrypted category – can add buttons.
    if (msg.category) aps.category = msg.category;
    if (msg.collapseId) aps["thread-id"] = msg.collapseId;
    if (msg.badge != null) aps.badge = msg.badge;
    // A ring without a VoIP token (an older app, or APNs dropped it): an
    // alert that breaks through a Focus that allows time-sensitive ones.
    if (msg.call) aps["interruption-level"] = "time-sensitive";
    return {
      ok: true,
      request: {
        ...base,
        topic: device.bundleId,
        pushType: "alert",
        priority: msg.priority === "normal" ? 5 : 10,
        payload: { aps, fp: canonicalPayload(msg.payload) },
      },
    };
  }

  if (msg.type === "background") {
    return {
      ok: true,
      request: {
        ...base,
        topic: device.bundleId,
        pushType: "background",
        priority: 5, // Apple requires priority 5 for background pushes
        payload: { aps: { "content-available": 1 }, fp: canonicalPayload(msg.payload) },
      },
    };
  }

  if (msg.type === "call_end") {
    // §6.13 without a VoIP token: a background push the app (if iOS lets it
    // run) uses to take the ring's notification away. Priority 5, as Apple
    // requires for background pushes.
    return {
      ok: true,
      request: {
        ...base,
        topic: device.bundleId,
        pushType: "background",
        priority: 5,
        payload: {
          aps: { "content-available": 1 },
          fp: canonicalPayload(msg.payload),
          call: 1,
          ended: 1,
        },
      },
    };
  }

  if (msg.type === "widgets") {
    // WidgetKit push update (iOS 26): WidgetKit reloads the app's widget
    // timelines. Apple: push type `widgets`, topic `<bundleId>.push-type.widgets`,
    // `aps.content-changed: true`. Priority 5 (power-friendly; the system
    // budgets widget pushes anyway); no collapse id, no content.
    return {
      ok: true,
      request: {
        ...base,
        collapseId: null,
        topic: `${device.bundleId}.push-type.widgets`,
        pushType: "widgets",
        priority: 5,
        payload: { aps: { "content-changed": true } },
      },
    };
  }

  // liveactivity
  const la = msg.liveActivity;
  if (!la) return { ok: false, status: "invalid" };
  const aps: Record<string, unknown> = {
    timestamp: nowSeconds,
    event: la.event,
    "content-state": la.contentState,
  };
  if (la.staleDate != null) aps["stale-date"] = la.staleDate;
  if (la.dismissalDate != null) aps["dismissal-date"] = la.dismissalDate;
  return {
    ok: true,
    request: {
      ...base,
      topic: `${device.bundleId}.push-type.liveactivity`,
      pushType: "liveactivity",
      priority: msg.priority === "normal" ? 5 : 10,
      payload: { aps },
    },
  };
}

export function buildFcmMessage(
  msg: Message,
  device: DeviceRecord,
  deviceToken: string,
): BuildResult<FcmMessage> {
  if (!typeMatchesPlatform(msg, device) || msg.type === "liveactivity" || msg.type === "widgets")
    return { ok: false, status: "invalid" };
  // FCM data values must be strings.
  // A ring (§6.12) says "call", so the app shows the incoming call screen.
  const data: Record<string, string> = { fp: canonicalPayload(msg.payload), type: wireType(msg) };
  if (msg.category) data.category = msg.category;
  if (msg.collapseId) data.collapseId = msg.collapseId;
  if (msg.badge != null) data.badge = String(msg.badge);
  const defaultPriority = msg.type === "alert" || msg.type === "call_end" ? "high" : "normal";
  return {
    ok: true,
    request: {
      token: deviceToken,
      data,
      priority: msg.priority ?? defaultPriority,
      collapseKey: msg.collapseId ?? null,
      ttlSeconds: msg.ttl ?? DEFAULT_TTL_SECONDS,
    },
  };
}

/** RFC 8030 Topic: at most 32 characters of the URL-safe base64 alphabet. */
const TOPIC = /^[A-Za-z0-9_-]{1,32}$/;

/**
 * PROTOCOL §6.12: a message to a UnifiedPush endpoint. The body is the same
 * JSON the FCM data message carries (`fp` stays end-to-end encrypted to the
 * app); TTL, Urgency and Topic (collapse) as RFC 8030 headers, which
 * distributors such as ntfy honour or ignore.
 */
export function buildUnifiedPushRequest(
  msg: Message,
  device: DeviceRecord,
  endpoint: string,
): BuildResult<UnifiedPushRequest> {
  if (device.platform !== "unifiedpush" || !typeMatchesPlatform(msg, device))
    return { ok: false, status: "invalid" };
  const body: Record<string, string> = { fp: canonicalPayload(msg.payload), type: wireType(msg) };
  if (msg.category) body.category = msg.category;
  if (msg.collapseId) body.collapseId = msg.collapseId;
  if (msg.badge != null) body.badge = String(msg.badge);
  const priority =
    msg.priority ?? (msg.type === "alert" || msg.type === "call_end" ? "high" : "normal");
  return {
    ok: true,
    request: {
      endpoint,
      body: Buffer.from(JSON.stringify(body), "utf8"),
      ttlSeconds: msg.ttl ?? DEFAULT_TTL_SECONDS,
      urgency: priority === "high" ? "high" : "normal",
      topic: msg.collapseId && TOPIC.test(msg.collapseId) ? msg.collapseId : null,
    },
  };
}
