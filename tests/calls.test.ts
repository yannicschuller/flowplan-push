// PROTOCOL §6.12 (v1.3): rings for incoming calls (`call: true` on an alert),
// the PushKit (VoIP) token of an iOS registration, and UnifiedPush endpoints
// for Android phones without Google services.
import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, it } from "node:test";
import { encryptPayload, generateDeviceKey } from "../examples/instance.ts";
import { isUnifiedPushEndpoint, messageSchema, registerSchema } from "../src/protocol.ts";
import { mapUnifiedPushStatus, UnifiedPushClient } from "../src/push/unifiedpush.ts";
import { apnsToken, BUNDLE, INSTANCE, startRelay, type TestRelay } from "./helpers.ts";

const device = generateDeviceKey();
const payload = () =>
  encryptPayload(INSTANCE, device.publicKey, {
    title: "Anna",
    body: "is calling you",
    url: null,
    id: "n1",
    category: null,
    data: { type: "call" },
    sentAt: 1,
  });
const ring = (to: string, extra: Record<string, unknown> = {}) => ({
  to,
  type: "alert",
  payload: payload(),
  category: "default",
  collapseId: "call-1",
  priority: "high",
  ttl: 60,
  call: true,
  ...extra,
});

type UpCall = { path: string; headers: http.IncomingHttpHeaders; body: string };
async function startDistributor(status = 201) {
  const calls: UpCall[] = [];
  let answer = status;
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      calls.push({
        path: req.url ?? "",
        headers: req.headers,
        body: Buffer.concat(chunks).toString("utf8"),
      });
      res.writeHead(answer);
      res.end();
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as AddressInfo).port;
  return {
    calls,
    endpoint: (path = "/up/abc123") => `http://127.0.0.1:${port}${path}`,
    answer(next: number) {
      answer = next;
    },
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

let relay: TestRelay | null = null;
let distributor: Awaited<ReturnType<typeof startDistributor>> | null = null;
afterEach(async () => {
  await relay?.close();
  await distributor?.close();
  relay = null;
  distributor = null;
});

describe("schemas", () => {
  it("accepts a voipToken only for ios, as an APNs token", () => {
    const base = { token: apnsToken(), bundleId: BUNDLE, instance: INSTANCE };
    assert.ok(
      registerSchema.safeParse({ ...base, platform: "ios", voipToken: apnsToken() }).success,
    );
    assert.ok(!registerSchema.safeParse({ ...base, platform: "ios", voipToken: "zz" }).success);
    assert.ok(
      !registerSchema.safeParse({ ...base, platform: "ios-widgets", voipToken: apnsToken() })
        .success,
    );
  });

  it("checks UnifiedPush endpoints", () => {
    assert.ok(isUnifiedPushEndpoint("https://ntfy.sh/upAbCdEf123?up=1"));
    assert.ok(isUnifiedPushEndpoint("http://localhost:8080/up"));
    assert.ok(!isUnifiedPushEndpoint("http://ntfy.example.com/up"), "plain http elsewhere");
    assert.ok(!isUnifiedPushEndpoint("https://user:pw@ntfy.sh/up"), "credentials");
    assert.ok(!isUnifiedPushEndpoint("https://ntfy.sh/up#x"), "fragment");
    assert.ok(!isUnifiedPushEndpoint("https://ntfy.sh/ up"), "spaces");
    assert.ok(!isUnifiedPushEndpoint(`https://ntfy.sh/${"a".repeat(2100)}`), "too long");
    assert.ok(!isUnifiedPushEndpoint("ftp://ntfy.sh/up"));
  });

  it("allows call only on alerts", () => {
    const m = { to: "A".repeat(43), payload: payload() };
    assert.ok(messageSchema.safeParse({ ...m, type: "alert", call: true }).success);
    assert.ok(!messageSchema.safeParse({ ...m, type: "background", call: true }).success);
  });

  it("maps distributor answers", () => {
    assert.equal(mapUnifiedPushStatus(201), "ok");
    assert.equal(mapUnifiedPushStatus(410), "gone");
    assert.equal(mapUnifiedPushStatus(404), "gone");
    assert.equal(mapUnifiedPushStatus(413), "invalid");
    assert.equal(mapUnifiedPushStatus(503), "retry");
    assert.equal(mapUnifiedPushStatus(403), "error");
  });
});

describe("rings to iOS (PushKit)", () => {
  it("sends a ring as a VoIP push to the registered PushKit token", async () => {
    relay = await startRelay();
    const voip = apnsToken();
    const ios = await relay.registerIos({ voipToken: voip });
    const r = await relay.send([ring(ios.relayToken)]);
    assert.deepEqual(r.json, { results: [{ status: "ok" }] });
    const call = relay.apnsMock?.calls.at(-1);
    assert.equal(call?.headers[":path"], `/3/device/${voip}`);
    assert.equal(call?.headers["apns-push-type"], "voip");
    assert.equal(call?.headers["apns-topic"], `${BUNDLE}.voip`);
    assert.equal(call?.headers["apns-priority"], "10");
    const exp = Number(call?.headers["apns-expiration"]);
    assert.ok(Math.abs(exp - (Math.floor(Date.now() / 1000) + 60)) <= 2);
    assert.equal(call?.body.call, 1);
    assert.equal(typeof call?.body.fp, "string");
    assert.equal(call?.body.aps, undefined, "CallKit rings, no alert");
  });

  it("sends ordinary alerts to the device token, never to the VoIP token", async () => {
    relay = await startRelay();
    const ios = await relay.registerIos({ voipToken: apnsToken() });
    await relay.send([ring(ios.relayToken, { call: false })]);
    const call = relay.apnsMock?.calls.at(-1);
    assert.equal(call?.headers[":path"], `/3/device/${ios.deviceToken}`);
    assert.equal(call?.headers["apns-push-type"], "alert");
  });

  it("without a VoIP token rings as a time-sensitive alert", async () => {
    relay = await startRelay();
    const ios = await relay.registerIos();
    await relay.send([ring(ios.relayToken)]);
    const call = relay.apnsMock?.calls.at(-1);
    assert.equal(call?.headers["apns-push-type"], "alert");
    assert.equal(
      (call?.body.aps as Record<string, unknown> | undefined)?.["interruption-level"],
      "time-sensitive",
    );
  });

  it("drops a VoIP token APNs no longer knows and falls back to an alert", async () => {
    relay = await startRelay();
    const voip = apnsToken();
    const ios = await relay.registerIos({ voipToken: voip });
    relay.apnsMock?.setResponder((c) =>
      String(c.headers[":path"]).endsWith(voip)
        ? { status: 410, reason: "Unregistered" }
        : { status: 200 },
    );
    const r = await relay.send([ring(ios.relayToken)]);
    assert.deepEqual(r.json, { results: [{ status: "ok" }] });
    const paths = relay.apnsMock?.calls.map((c) => c.headers[":path"]);
    assert.deepEqual(paths?.slice(-2), [`/3/device/${voip}`, `/3/device/${ios.deviceToken}`]);
    const rec = relay.store.findByRelayToken(ios.relayToken);
    assert.ok(rec, "the registration stays");
    assert.equal(rec?.voipTokenEnc, null);
  });

  it("keeps the VoIP token encrypted at rest", async () => {
    relay = await startRelay();
    const voip = apnsToken();
    const ios = await relay.registerIos({ voipToken: voip });
    const rec = relay.store.findByRelayToken(ios.relayToken);
    assert.ok(rec?.voipTokenEnc && !rec.voipTokenEnc.includes(voip));
    assert.equal(relay.store.decryptVoipToken(rec), voip);
  });
});

describe("rings to Android (FCM)", () => {
  it("marks a ring as type call", async () => {
    relay = await startRelay();
    const android = await relay.registerAndroid();
    await relay.send([ring(android.relayToken)]);
    const sent = JSON.parse(relay.fcmMock?.sendCalls.at(-1)?.body ?? "{}");
    assert.equal(sent.message.data.type, "call");
    assert.equal(sent.message.android.priority, "HIGH");
  });
});

describe("UnifiedPush", () => {
  const upRelay = () => startRelay({ unifiedPush: new UnifiedPushClient({ allowPrivate: true }) });

  it("registers an endpoint and delivers the encrypted payload to it", async () => {
    distributor = await startDistributor();
    relay = await upRelay();
    const reg = await relay.register({
      platform: "unifiedpush",
      token: distributor.endpoint(),
      bundleId: BUNDLE,
      instance: INSTANCE,
    });
    assert.equal(reg.status, 201);
    const to = String(reg.json?.relayToken);
    const r = await relay.send([
      ring(to),
      { to, type: "alert", payload: payload(), category: "task", badge: 3, collapseId: "n-7" },
    ]);
    assert.deepEqual(r.json, { results: [{ status: "ok" }, { status: "ok" }] });
    assert.equal(distributor.calls.length, 2);
    const [first, second] = distributor.calls;
    assert.equal(first?.path, "/up/abc123");
    assert.equal(first?.headers.urgency, "high");
    assert.equal(first?.headers.ttl, "60");
    const body = JSON.parse(first?.body ?? "{}");
    assert.equal(body.type, "call");
    assert.equal(typeof body.fp, "string");
    assert.ok(!first?.body.includes("Anna"), "only ciphertext");
    const second_ = JSON.parse(second?.body ?? "{}");
    assert.deepEqual(
      { type: second_.type, category: second_.category, badge: second_.badge },
      { type: "alert", category: "task", badge: "3" },
    );
    assert.equal(second?.headers.topic, "n-7");
  });

  it("removes the registration when the distributor says it is gone", async () => {
    distributor = await startDistributor(410);
    relay = await upRelay();
    const reg = await relay.register({
      platform: "unifiedpush",
      token: distributor.endpoint(),
      bundleId: BUNDLE,
      instance: INSTANCE,
    });
    const to = String(reg.json?.relayToken);
    const r = await relay.send([ring(to)]);
    assert.deepEqual(r.json, { results: [{ status: "gone" }] });
    assert.equal(relay.store.findByRelayToken(to), null);
  });

  it("refuses endpoints on private addresses when sending", async () => {
    relay = await startRelay({ unifiedPush: new UnifiedPushClient({ allowPrivate: false }) });
    const reg = await relay.register({
      platform: "unifiedpush",
      token: "https://127.0.0.1:9/up",
      bundleId: BUNDLE,
      instance: INSTANCE,
    });
    assert.equal(reg.status, 201);
    const r = await relay.send([ring(String(reg.json?.relayToken))]);
    assert.deepEqual(r.json, { results: [{ status: "invalid" }] });
  });

  it("is refused while UnifiedPush is switched off", async () => {
    relay = await startRelay();
    const reg = await relay.register({
      platform: "unifiedpush",
      token: "https://ntfy.sh/upX",
      bundleId: BUNDLE,
      instance: INSTANCE,
    });
    assert.equal(reg.status, 400);
  });
});

// PROTOCOL §6.13 (v1.4): the end of a ring (answered elsewhere, declined,
// the caller hung up, the call ended) – phones stop ringing at once.
describe("end of a ring (call_end)", () => {
  const ended = (to: string, extra: Record<string, unknown> = {}) => ({
    to,
    type: "call_end",
    payload: payload(),
    collapseId: "call-1",
    priority: "high",
    ttl: 60,
    ...extra,
  });

  it("carries only the encrypted payload", () => {
    const m = { to: "A".repeat(43), type: "call_end", payload: payload() };
    assert.ok(messageSchema.safeParse(m).success);
    assert.ok(messageSchema.safeParse({ ...m, collapseId: "call-1", ttl: 60 }).success);
    assert.ok(!messageSchema.safeParse({ ...m, payload: null }).success);
    assert.ok(!messageSchema.safeParse({ ...m, category: "default" }).success);
    assert.ok(!messageSchema.safeParse({ ...m, badge: 1 }).success);
    assert.ok(!messageSchema.safeParse({ ...m, call: true }).success);
  });

  it("goes to the PushKit token as a VoIP push marked ended", async () => {
    relay = await startRelay();
    const voip = apnsToken();
    const ios = await relay.registerIos({ voipToken: voip });
    const r = await relay.send([ended(ios.relayToken)]);
    assert.deepEqual(r.json, { results: [{ status: "ok" }] });
    const call = relay.apnsMock?.calls.at(-1);
    assert.equal(call?.headers[":path"], `/3/device/${voip}`);
    assert.equal(call?.headers["apns-push-type"], "voip");
    assert.equal(call?.headers["apns-collapse-id"], "call-1");
    assert.equal(call?.body.call, 1);
    assert.equal(call?.body.ended, 1);
    assert.equal(call?.body.aps, undefined);
  });

  it("without a VoIP token is a background push, never an alert", async () => {
    relay = await startRelay();
    const ios = await relay.registerIos();
    await relay.send([ended(ios.relayToken)]);
    const call = relay.apnsMock?.calls.at(-1);
    assert.equal(call?.headers[":path"], `/3/device/${ios.deviceToken}`);
    assert.equal(call?.headers["apns-push-type"], "background");
    assert.equal(call?.headers["apns-priority"], "5");
    assert.deepEqual(call?.body.aps, { "content-available": 1 });
    assert.equal(call?.body.ended, 1);
  });

  it("falls back to the background push when the VoIP token is gone", async () => {
    relay = await startRelay();
    const voip = apnsToken();
    const ios = await relay.registerIos({ voipToken: voip });
    relay.apnsMock?.setResponder((c) =>
      String(c.headers[":path"]).endsWith(voip)
        ? { status: 410, reason: "Unregistered" }
        : { status: 200 },
    );
    const r = await relay.send([ended(ios.relayToken)]);
    assert.deepEqual(r.json, { results: [{ status: "ok" }] });
    assert.equal(relay.apnsMock?.calls.at(-1)?.headers["apns-push-type"], "background");
    assert.equal(relay.store.findByRelayToken(ios.relayToken)?.voipTokenEnc, null);
  });

  it("is a high-priority data message of type call_end on Android", async () => {
    relay = await startRelay();
    const android = await relay.registerAndroid();
    await relay.send([ended(android.relayToken)]);
    const sent = JSON.parse(relay.fcmMock?.sendCalls.at(-1)?.body ?? "{}");
    assert.equal(sent.message.data.type, "call_end");
    assert.equal(sent.message.data.collapseId, "call-1");
    assert.equal(sent.message.android.priority, "HIGH");
  });

  it("reaches a UnifiedPush endpoint as type call_end", async () => {
    distributor = await startDistributor();
    relay = await startRelay({ unifiedPush: new UnifiedPushClient({ allowPrivate: true }) });
    const reg = await relay.register({
      platform: "unifiedpush",
      token: distributor.endpoint(),
      bundleId: BUNDLE,
      instance: INSTANCE,
    });
    const r = await relay.send([ended(String(reg.json?.relayToken))]);
    assert.deepEqual(r.json, { results: [{ status: "ok" }] });
    const body = JSON.parse(distributor.calls.at(-1)?.body ?? "{}");
    assert.equal(body.type, "call_end");
    assert.equal(distributor.calls.at(-1)?.headers.urgency, "high");
  });

  it("is invalid for Live Activity and widget registrations", async () => {
    relay = await startRelay();
    const live = await relay.register({
      platform: "ios-liveactivity",
      token: apnsToken(),
      environment: "production",
      bundleId: BUNDLE,
      instance: INSTANCE,
    });
    const r = await relay.send([ended(String(live.json?.relayToken))]);
    assert.deepEqual(r.json, { results: [{ status: "invalid" }] });
  });
});
