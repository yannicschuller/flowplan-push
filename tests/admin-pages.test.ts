import assert from "node:assert/strict";
import { afterEach, describe, it } from "node:test";
import { ActionError, parseNetworkPrefix } from "../src/admin/actions.ts";
import { ACTIONS, auditCsv, safeBack } from "../src/admin/handler.ts";
import { deriveStatus } from "../src/admin/status.ts";
import { evaluateRules } from "../src/alerts.ts";
import { StorageCipher } from "../src/crypto/storage.ts";
import { Store } from "../src/db.ts";
import { ApnsClient, CHECK_DEVICE_TOKEN, interpretApnsCheck } from "../src/push/apns.ts";
import { CHECK_TOPIC, FcmClient } from "../src/push/fcm.ts";
import { latestReportSlot, reportDue } from "../src/report.ts";
import { ALERT_DEFAULTS, getAlertSettings, saveAlertSettings } from "../src/settings.ts";
import { networkPrefix, PREFIX_WINDOW_MS, StatsCollector } from "../src/stats.ts";
import { type AdminApp, startAdminApp } from "./admin-helpers.ts";
import {
  apnsTestConfig,
  apnsToken,
  BUNDLE,
  fcmTestConfig,
  randomKey,
  startMockApns,
  startMockFcm,
} from "./helpers.ts";

let t: AdminApp | null = null;
afterEach(async () => {
  await t?.close();
  t = null;
});

const mails: Array<{ subject: string; text: string; to: string[] }> = [];

async function start(extra: Parameters<typeof startAdminApp>[0] = {}) {
  mails.length = 0;
  t = await startAdminApp({
    env: {
      SMTP_HOST: "smtp.example.com",
      SMTP_FROM: "relay@example.com",
      ALERT_EMAIL_TO: "ops@example.com",
      ...(extra.env ?? {}),
    },
    ...extra,
    app: {
      mailTransport: {
        async sendMail(m) {
          mails.push(m);
          return {};
        },
      },
      ...(extra.app ?? {}),
    },
  });
  const { cookie } = await t.login();
  return { t, cookie: cookie as string };
}

/** CSP of the admin, and no inline script or style anywhere in the page. */
function assertCspSafe(res: { headers: Headers; text: string }) {
  const csp = res.headers.get("content-security-policy") ?? "";
  assert.match(csp, /style-src 'self'(;|$)/);
  assert.doesNotMatch(res.text, /\sstyle=/i, "no style attributes");
  assert.doesNotMatch(res.text, /<style/i, "no style elements");
  assert.doesNotMatch(res.text, /<script(?![^>]*\ssrc=)/i, "no inline scripts");
  assert.doesNotMatch(res.text, /\son[a-z]+=/i, "no event handler attributes");
}

const PROVIDERS_OK = {
  apns: { configured: true, lastOkAt: 2, lastErrorAt: 1, lastErrorReason: null, errorStreak: 0 },
  fcm: { configured: true, lastOkAt: 2, lastErrorAt: null, lastErrorReason: null, errorStreak: 0 },
};

describe("overall state", () => {
  it("is All fine only when nothing has anything to say", () => {
    const base = {
      paused: null,
      dbOk: true,
      providers: PROVIDERS_OK,
      activeAlerts: [],
      notable: [],
    };
    assert.deepEqual(deriveStatus(base), { tone: "ok", label: "All fine", reasons: [] });

    const failing = deriveStatus({
      ...base,
      notable: [{ instance: "https://a.example", kind: "errors", detail: "40% errors", value: 40 }],
    });
    assert.equal(failing.tone, "warn");
    assert.equal(failing.label, "Needs attention");
    assert.equal(failing.reasons[0]?.text, "1 instance with problems");

    const silent = deriveStatus({
      ...base,
      notable: [{ instance: "https://s.example", kind: "silent", detail: "4 days", value: 4 }],
    });
    assert.equal(silent.tone, "warn");

    const provider = deriveStatus({
      ...base,
      providers: {
        ...PROVIDERS_OK,
        fcm: {
          configured: true,
          lastOkAt: 1,
          lastErrorAt: 2,
          lastErrorReason: "UNAVAILABLE",
          errorStreak: 1,
        },
      },
    });
    assert.equal(provider.tone, "warn");
    assert.match(provider.reasons[0]?.text ?? "", /FCM: last delivery failed \(UNAVAILABLE\)/);

    const critical = deriveStatus({
      ...base,
      activeAlerts: [
        { key: "error_rate", value: "12% of 300" },
        { key: "credentials:apns", value: "3 in 15 min" },
      ],
    });
    assert.equal(critical.tone, "error");
    assert.equal(critical.label, "APNs refuses the relay's key (3 in 15 min)");

    const paused = deriveStatus({
      ...base,
      paused: { since: 1, by: "ops", reason: "x" },
      activeAlerts: [{ key: "paused", value: "paused for 3 min" }],
    });
    assert.equal(paused.label, "Sending is paused");
    assert.equal(paused.reasons.length, 1, "the pause alert is not listed twice");

    const none = deriveStatus({
      ...base,
      providers: {
        apns: { ...PROVIDERS_OK.apns, configured: false },
        fcm: { ...PROVIDERS_OK.fcm, configured: false },
      },
    });
    assert.equal(none.label, "Needs attention");
  });

  it("is shown in the head of every page, and the pause as a red notice on every page", async () => {
    const { t, cookie } = await start();
    await t.act(cookie, "pause_sending", { reason: "incident" });
    for (const p of [
      "/admin",
      "/admin/delivery",
      "/admin/instances",
      "/admin/protection",
      "/admin/alerts",
      "/admin/audit",
      "/admin/act?action=resume_sending",
    ]) {
      const r = await t.req(p, { cookie });
      assert.equal(r.status, 200, p);
      assertCspSafe(r);
      assert.match(r.text, /<strong>Sending is paused\.<\/strong>/, p);
      assert.match(r.text, /class="bottom-bar"/, `${p}: phone navigation`);
    }
    const o = await t.req("/admin", { cookie });
    assert.match(o.text, /data-k="status\.label">Sending is paused</);
    // The main action follows the state: resume while paused.
    assert.match(
      o.text,
      /class="action-bar"><a class="button primary" href="\/admin\/act\?action=resume_sending">/,
    );
  });
});

describe("focused action forms", () => {
  it("prefill an action without doing it; review, confirm and audit as before", async () => {
    const { t, cookie } = await start();
    const before = t.app.actions.listAudit(100).length;
    const form = await t.req(
      "/admin/act?action=block_instance&origin=https%3A%2F%2Fx.example.com&back=%2Fadmin%2Finstances%3Fstatus%3Dabuse",
      { cookie },
    );
    assert.equal(form.status, 200);
    assertCspSafe(form);
    assert.match(form.text, /name="origin" value="https:\/\/x\.example\.com"[^>]*readonly/);
    assert.match(form.text, /name="back" value="\/admin\/instances\?status=abuse"/);
    assert.equal(t.app.actions.listAudit(100).length, before, "a GET changes nothing");
    assert.equal(t.app.store.isBlocked("https://x.example.com"), false);

    const r = await t.act(cookie, "block_instance", {
      origin: "https://x.example.com",
      duration: "1h",
      reason: "spam",
      back: "/admin/instances?status=abuse",
    });
    assert.equal(r.final.status, 303);
    assert.match(
      r.final.headers.get("location") ?? "",
      /^\/admin\/instances\?status=abuse&done=\d+$/,
    );
    assert.equal(t.app.store.isBlocked("https://x.example.com"), true);
    const back = await t.req(r.final.headers.get("location") ?? "", { cookie });
    assert.match(back.text, /Done \(audit #\d+\): block_instance https:\/\/x\.example\.com/);

    assert.equal((await t.req("/admin/act?action=nope", { cookie })).status, 400);
    assert.equal((await t.req("/admin/act?action=pause_sending")).status, 303, "needs a session");
    assert.equal((await t.req("/admin/act?action=pause_sending", { method: "POST" })).status, 405);
  });

  it("return only to admin pages", () => {
    assert.equal(
      safeBack("/admin/instances?status=abuse&q=x"),
      "/admin/instances?status=abuse&q=x",
    );
    assert.equal(safeBack("/admin/delivery?done=5&tab=types"), "/admin/delivery?tab=types");
    for (const bad of [
      "https://evil.example/admin",
      "//evil.example/admin",
      "/admin/../evil",
      "/adminx",
      "/admin/act?action=pause_sending",
      "javascript:alert(1)",
      "/admin\\evil",
      "",
      null,
    ])
      assert.equal(safeBack(bad), "/admin", String(bad));
  });

  it("have a field list for every action", () => {
    for (const [name, spec] of Object.entries(ACTIONS)) {
      assert.ok(spec.fields.includes("reason"), name);
    }
  });
});

describe("networks: registrations by /24 and /48, and blocking one", () => {
  it("groups registrations by network, in memory, for one hour", () => {
    assert.equal(networkPrefix("198.51.100.23"), "198.51.100.0/24");
    assert.equal(networkPrefix("::ffff:198.51.100.23"), "198.51.100.0/24");
    assert.equal(networkPrefix("2001:db8:1:2:3::4"), "2001:db8:1::/48");
    assert.equal(networkPrefix("not-an-ip"), null);

    let now = Date.UTC(2026, 10, 1, 10, 0, 0);
    const store = new Store(":memory:", new StorageCipher(randomKey()), () =>
      Math.floor(now / 1000),
    );
    const stats = new StatsCollector(store, {
      apns: false,
      fcm: false,
      now: () => now,
      autoFlush: false,
    });
    const reg = (ip: string, instance = "https://a.example") =>
      stats.registration({ instance, platform: "ios", deviceId: "d", ip });
    for (let i = 0; i < 5; i++) reg(`203.0.113.${i}`);
    reg("203.0.113.9", "https://b.example");
    reg("2001:db8:1::1");
    reg("198.51.100.1");
    const top = stats.registrationPrefixes();
    assert.equal(top[0]?.prefix, "203.0.113.0/24");
    assert.equal(top[0]?.registrations, 6);
    assert.deepEqual(top[0]?.instances, ["https://a.example", "https://b.example"]);
    assert.equal(top[0]?.instanceCount, 2);
    assert.equal(top.length, 3);
    now += PREFIX_WINDOW_MS + 60_000;
    reg("198.51.100.2");
    assert.deepEqual(
      stats.registrationPrefixes().map((p) => [p.prefix, p.registrations]),
      [["198.51.100.0/24", 1]],
      "older than an hour: gone",
    );
    stats.close();
    store.close();
  });

  it("blocks exactly a /24 or /48, listed and removable", async () => {
    assert.equal(parseNetworkPrefix("198.51.100.0/24"), "198.51.100.0/24");
    assert.equal(parseNetworkPrefix("198.51.100.77/24"), "198.51.100.0/24");
    assert.equal(parseNetworkPrefix("2001:db8:1::/48"), "2001:db8:1::/48");
    for (const bad of ["198.51.0.0/16", "198.51.100.7", "198.51.100.0/25", "2001:db8::/32", "x"])
      assert.throws(() => parseNetworkPrefix(bad), ActionError, bad);

    const { t, cookie } = await start();
    t.app.stats.registration({
      instance: "https://a.example",
      platform: "ios",
      deviceId: "d",
      ip: "198.51.100.23",
    });
    const page = await t.req("/admin/protection", { cookie });
    assertCspSafe(page);
    assert.match(page.text, /198\.51\.100\.0\/24/);
    assert.match(
      page.text,
      /href="\/admin\/act\?action=block_prefix&amp;cidr=198\.51\.100\.0%2F24/,
    );

    const wide = await t.act(cookie, "block_prefix", {
      cidr: "198.51.0.0/16",
      duration: "24h",
      reason: "too wide",
    });
    assert.equal(wide.review.status, 400);
    assert.match(wide.review.text, /only an IPv4 \/24 or an IPv6 \/48/);
    const perm = await t.act(cookie, "block_prefix", {
      cidr: "198.51.100.0/24",
      duration: "permanent",
      reason: "flood",
    });
    assert.equal(perm.review.status, 400, "always temporary");

    const ok = await t.act(cookie, "block_prefix", {
      cidr: "198.51.100.0/24",
      duration: "24h",
      reason: "flood",
      back: "/admin/protection?tab=networks",
    });
    assert.equal(ok.final.status, 303);
    assert.match(
      ok.final.headers.get("location") ?? "",
      /^\/admin\/protection\?tab=networks&done=/,
    );
    assert.deepEqual(
      t.app.store.listBlockedIps().map((b) => b.cidr),
      ["198.51.100.0/24"],
    );
    const e = t.app.actions.listAudit(1)[0];
    assert.equal(e?.action, "block_ip");
    assert.equal(e?.target, "198.51.100.0/24");
    assert.equal(e?.reason, "flood");
    assert.equal(e?.details?.via, "network");
    const ranges = await t.req("/admin/protection?tab=ranges", { cookie });
    assert.match(
      ranges.text,
      /href="\/admin\/act\?action=unblock_ip&amp;cidr=198\.51\.100\.0%2F24/,
    );
    const un = await t.act(cookie, "unblock_ip", { cidr: "198.51.100.0/24", reason: "over" });
    assert.equal(un.final.status, 303);
    assert.deepEqual(t.app.store.listBlockedIps(), []);
  });
});

describe("instances list", () => {
  it("lists every instance with abuse signals, filters and row actions", async () => {
    const { t, cookie } = await start();
    const reg = (instance: string) =>
      t.app.store.register({
        platform: "ios",
        environment: "production",
        bundleId: BUNDLE,
        instance,
        deviceToken: apnsToken(),
      });
    reg("https://good.example.com");
    reg("https://bad.example.com");
    for (let i = 0; i < 12; i++)
      t.app.stats.authFailure({
        reason: "bad_signature",
        instance: "https://bad.example.com",
        ip: "203.0.113.5",
      });
    t.app.stats.rateLimited({ scope: "instance_messages", instance: "https://bad.example.com" });
    t.app.store.block("https://blocked.example.com", "spam", { by: "ops" });

    const all = await t.req("/admin/instances", { cookie });
    assert.equal(all.status, 200);
    assertCspSafe(all);
    for (const o of ["good", "bad", "blocked"])
      assert.match(all.text, new RegExp(`https://${o}\\.example\\.com`));
    assert.match(all.text, /12 auth failures/);
    assert.match(all.text, /1 rate limited/);
    assert.match(all.text, /class="dl-cards/, "cards on phones");
    assert.match(
      all.text,
      /href="\/admin\/act\?action=block_instance&amp;origin=https%3A%2F%2Fbad\.example\.com/,
    );
    assert.match(
      all.text,
      /href="\/admin\/act\?action=unblock_instance&amp;origin=https%3A%2F%2Fblocked\.example\.com/,
    );

    const abuse = await t.req("/admin/instances?status=abuse&sort=abuse", { cookie });
    assert.match(abuse.text, /bad\.example\.com/);
    assert.doesNotMatch(abuse.text, /good\.example\.com/);
    assert.match(abuse.text, /Remove filter: Abuse signals/);

    const blocked = await t.req("/admin/instances?status=blocked", { cookie });
    assert.match(blocked.text, /blocked\.example\.com/);
    assert.doesNotMatch(blocked.text, /good\.example\.com/);

    const search = await t.req("/admin/instances?q=GOOD", { cookie });
    assert.match(search.text, /good\.example\.com/);
    assert.doesNotMatch(search.text, /bad\.example\.com/);

    // Unknown filter values are ignored.
    assert.equal((await t.req("/admin/instances?status=<x>&sort=1", { cookie })).status, 200);
  });
});

describe("delivery health", () => {
  it("counts messages by type and keeps the recent failures, without device data", async () => {
    const { t, cookie } = await start();
    const m = (status: string, type: string, platform = "ios", reason?: string) =>
      t.app.stats.message({ instance: "https://a.example", platform, status, reason, type });
    m("ok", "alert");
    m("ok", "alert");
    m("error", "alert", "android", "UNAVAILABLE");
    m("ok", "widgets", "ios-widgets");
    m("invalid", "call", "ios", "BadTopic");
    m("rate_limited", "background");
    assert.deepEqual(t.app.stats.lastMinutes("mtype"), {
      "alert:ok": 2,
      "alert:error": 1,
      "widgets:ok": 1,
      "call:invalid": 1,
      "background:rate_limited": 1,
    });
    const f = t.app.stats.recentFailures();
    assert.deepEqual(
      f.map((x) => [x.provider, x.status, x.reason]),
      [
        ["apns", "invalid", "BadTopic"],
        ["fcm", "error", "UNAVAILABLE"],
      ],
    );
    assert.equal(t.app.stats.recentFailures("fcm").length, 1);

    const page = await t.req("/admin/delivery", { cookie });
    assertCspSafe(page);
    assert.match(page.text, /UNAVAILABLE/);
    assert.match(page.text, /BadTopic/);
    const types = await t.req("/admin/delivery?tab=types&range=1h", { cookie });
    assert.match(types.text, /Call \(ring\)/);
    assert.match(types.text, /Widgets/);
  });

  it("checks the credentials without a notification, audited and CSRF-protected", async () => {
    const calls: string[] = [];
    const { t, cookie } = await start({
      app: {
        credentialCheck: async () => {
          calls.push("check");
          return [
            { provider: "apns", ok: true, detail: "BadDeviceToken" },
            { provider: "fcm", ok: false, detail: "PERMISSION_DENIED" },
          ];
        },
      },
    });
    const page = await t.req("/admin/delivery", { cookie });
    assert.equal(
      (await t.req("/admin/credentials/check", { cookie, form: { csrf: "nope" } })).status,
      403,
    );
    assert.deepEqual(calls, []);
    assert.equal((await t.req("/admin/credentials/check", { cookie })).status, 405);
    const r = await t.req("/admin/credentials/check", {
      cookie,
      form: { csrf: t.csrfOf(page.text) },
    });
    assert.equal(r.status, 303);
    assert.match(r.headers.get("location") ?? "", /^\/admin\/delivery\?checked=\d+$/);
    const e = t.app.actions.listAudit(1)[0];
    assert.equal(e?.action, "credentials_check");
    assert.deepEqual(
      ((e?.details?.results ?? []) as Array<{ ok: boolean }>).map((x) => x.ok),
      [true, false],
    );
    const shown = await t.req(r.headers.get("location") ?? "", { cookie });
    assert.match(shown.text, /<strong>APNs<\/strong> accepted/);
    assert.match(
      shown.text,
      /<strong>FCM<\/strong> refused \(<span class="mono">PERMISSION_DENIED/,
    );
    assert.match(shown.text, /No notification was sent\./);
  });

  it("APNs: a background push to a token no device has; the answer tells about the key", async () => {
    const mock = await startMockApns((call) =>
      String(call.headers[":path"]).endsWith(CHECK_DEVICE_TOKEN)
        ? { status: 400, reason: "BadDeviceToken" }
        : { status: 200 },
    );
    const c = new ApnsClient(apnsTestConfig().cfg, {
      origins: { production: mock.origin, sandbox: mock.origin },
      retryBaseMs: 1,
    });
    try {
      const r = await c.checkCredentials(BUNDLE);
      assert.deepEqual(r, { provider: "apns", ok: true, detail: "BadDeviceToken" });
      const h = mock.calls[0]?.headers ?? {};
      assert.equal(h[":path"], `/3/device/${"0".repeat(64)}`);
      assert.equal(h["apns-push-type"], "background");
      assert.equal(h["apns-topic"], BUNDLE);
      assert.equal(h["apns-expiration"], "0");
      assert.deepEqual(mock.calls[0]?.body, { aps: { "content-available": 1 } });
      mock.setResponder(() => ({ status: 403, reason: "InvalidProviderToken" }));
      assert.deepEqual(await c.checkCredentials(BUNDLE), {
        provider: "apns",
        ok: false,
        detail: "InvalidProviderToken",
      });
    } finally {
      c.close();
      await mock.close();
    }
    assert.equal(interpretApnsCheck({ status: "error", reason: "network" }).ok, null);
    assert.equal(interpretApnsCheck({ status: "error", reason: "Forbidden" }).ok, false);
  });

  it("FCM: a fresh OAuth token and a validate_only request to an unused topic", async () => {
    const mock = await startMockFcm(() => ({
      status: 200,
      body: { name: "projects/p/messages/0" },
    }));
    const c = new FcmClient(fcmTestConfig().cfg, {
      tokenUrl: mock.tokenUrl,
      fcmOrigin: mock.origin,
      retryBaseMs: 1,
    });
    try {
      assert.deepEqual(await c.checkCredentials(), {
        provider: "fcm",
        ok: true,
        detail: "validated",
      });
      assert.equal(mock.tokenCalls.length, 1);
      const body = JSON.parse(mock.sendCalls[0]?.body ?? "{}");
      assert.equal(body.validate_only, true);
      assert.equal(body.message.topic, CHECK_TOPIC);
      assert.equal(body.message.token, undefined, "never a device token");
      await c.checkCredentials();
      assert.equal(mock.tokenCalls.length, 2, "always a fresh token request");
      mock.setResponder(() => ({
        status: 403,
        body: { error: { status: "PERMISSION_DENIED" } },
      }));
      assert.deepEqual(await c.checkCredentials(), {
        provider: "fcm",
        ok: false,
        detail: "PERMISSION_DENIED",
      });
    } finally {
      await mock.close();
    }
  });
});

describe("alerts for the pause, the storage key and notable instances", () => {
  const stats = () => {
    const store = new Store(":memory:", new StorageCipher(randomKey()));
    return new StatsCollector(store, { apns: true, fcm: true, autoFlush: false });
  };
  it("fire by their settings", () => {
    const s = stats();
    const ctx = {
      now: 10_000,
      paused: { since: 10_000 - 30 * 60, by: "ops", reason: "incident" },
      staleKeyDevices: 3,
      notable: [
        { instance: "https://a.example", kind: "errors" as const, detail: "40% errors", value: 40 },
      ],
    };
    const by = (settings = ALERT_DEFAULTS) =>
      Object.fromEntries(evaluateRules(s, settings, ctx).map((p) => [p.key, p]));
    let p = by();
    assert.equal(p.paused?.active, false, "30 min < 60 min");
    assert.equal(p.stale_key?.active, true);
    assert.equal(p.stale_key?.value, "3 registrations");
    assert.equal(p.notable?.active, false, "off by default");
    p = by({ ...ALERT_DEFAULTS, pauseMinutes: 30, notableEnabled: true });
    assert.equal(p.paused?.active, true);
    assert.equal(p.paused?.severity, "critical");
    assert.match(p.paused?.text ?? "", /incident/);
    assert.equal(p.notable?.active, true);
    assert.match(p.notable?.text ?? "", /https:\/\/a\.example \(40% errors\)/);
    p = by({ ...ALERT_DEFAULTS, pauseMinutes: 0, pauseEnabled: false, staleKeyEnabled: false });
    assert.equal(p.paused?.active, false);
    assert.equal(p.stale_key?.active, false);
    // Without a context (older callers), the rules are absent.
    assert.equal(
      evaluateRules(s, ALERT_DEFAULTS).find((x) => x.key === "paused"),
      undefined,
    );
    s.close();
  });

  it("send a pause alert through the app's engine", async () => {
    const { t, cookie } = await start();
    saveAlertSettings(t.app.store, { ...getAlertSettings(t.app.store), pauseMinutes: 0 });
    await t.act(cookie, "pause_sending", { reason: "incident" });
    await t.app.alerts.tick();
    assert.ok(mails.some((m) => /ALERT: Sending is paused/.test(m.subject)));
    await t.act(cookie, "resume_sending", { reason: "over" });
    await t.app.alerts.tick();
    assert.ok(mails.some((m) => /RESOLVED: Sending resumed/.test(m.subject)));
  });
});

describe("report by e-mail", () => {
  const at = (iso: string) => Date.parse(iso);
  it("is due once per slot, daily or weekly, never stale", () => {
    const daily = { ...ALERT_DEFAULTS, reportFrequency: "daily" as const, reportHour: 7 };
    assert.equal(latestReportSlot(ALERT_DEFAULTS, at("2026-12-15T10:00:00Z")), null);
    assert.equal(latestReportSlot(daily, at("2026-12-15T10:00:00Z")), at("2026-12-15T07:00:00Z"));
    assert.equal(latestReportSlot(daily, at("2026-12-15T06:59:00Z")), at("2026-12-14T07:00:00Z"));
    assert.equal(reportDue(daily, at("2026-12-15T07:01:00Z"), null), true);
    assert.equal(reportDue(daily, at("2026-12-15T07:01:00Z"), at("2026-12-15T07:00:30Z")), false);
    assert.equal(reportDue(daily, at("2026-12-15T14:00:00Z"), null), false, "too late: skipped");
    const weekly = { ...daily, reportFrequency: "weekly" as const, reportWeekday: 1 };
    // 2026-12-15 is a Tuesday; the Monday before is the 14th.
    assert.equal(latestReportSlot(weekly, at("2026-12-15T10:00:00Z")), at("2026-12-14T07:00:00Z"));
    assert.equal(latestReportSlot(weekly, at("2026-12-14T07:30:00Z")), at("2026-12-14T07:00:00Z"));
    assert.equal(latestReportSlot(weekly, at("2026-12-14T06:30:00Z")), at("2026-12-07T07:00:00Z"));
    const sunday = { ...weekly, reportWeekday: 7 };
    assert.equal(latestReportSlot(sunday, at("2026-12-15T10:00:00Z")), at("2026-12-13T07:00:00Z"));
  });

  it("carries the period's numbers, notable instances and alerts, never device data", async () => {
    const { t, cookie } = await start();
    const dt = apnsToken();
    const reg = t.app.store.register({
      platform: "ios",
      environment: "production",
      bundleId: BUNDLE,
      instance: "https://busy.example.com",
      deviceToken: dt,
    });
    for (let i = 0; i < 30; i++)
      t.app.stats.message({
        instance: "https://busy.example.com",
        platform: "ios",
        status: i < 9 ? "error" : "ok",
        reason: i < 9 ? "InternalServerError" : undefined,
        type: "alert",
      });
    t.app.stats.registration({
      instance: "https://busy.example.com",
      platform: "ios",
      deviceId: "abcdef0123",
      ip: "198.51.100.23",
    });
    const page = await t.req("/admin/alerts", { cookie });
    const r = await t.req("/admin/alerts/report", { cookie, form: { csrf: t.csrfOf(page.text) } });
    assert.equal(r.status, 303);
    assert.equal(mails.length, 1);
    const m = mails[0] as { subject: string; text: string; to: string[] };
    assert.deepEqual(m.to, ["ops@example.com"]);
    assert.match(m.subject, /^\[Flowplan push relay\] Daily report: Needs attention$/);
    assert.match(
      m.text,
      /Messages: 30 \(ok 21 · gone 0 · forbidden 0 · invalid 0 · rate_limited 0 · error 9\)/,
    );
    assert.match(m.text, /By type: alert 30/);
    assert.match(m.text, /https:\/\/busy\.example\.com {2}30 messages, 30 % errors/);
    assert.match(m.text, /Notable instances \(1\):\n {2}https:\/\/busy\.example\.com: 30% errors/);
    assert.match(m.text, /Admin actions: login 1/);
    assert.match(m.text, /Dashboard: https:\/\/push\.example\.com\/admin/);
    for (const secret of [dt, reg.relayToken, "198.51.100", "abcdef0123"])
      assert.ok(!m.text.includes(secret), `no ${secret.slice(0, 12)}`);
    const e = t.app.actions.listAudit(1)[0];
    assert.equal(e?.action, "report_send");
    assert.deepEqual(e?.details, { period: "daily", result: { channel: "email", ok: true } });
    const shown = await t.req(r.headers.get("location") ?? "", { cookie });
    assert.match(shown.text, /Report sent by e-mail \(audit #\d+\)/);
  });

  it("goes out once when due, from the alert engine", async () => {
    let now = Date.parse("2026-12-15T07:00:30Z");
    const { t } = await start({ app: { now: () => now } });
    saveAlertSettings(t.app.store, {
      ...getAlertSettings(t.app.store),
      reportFrequency: "daily",
      reportHour: 7,
    });
    await t.app.alerts.tick();
    await t.app.alerts.tick();
    assert.equal(mails.filter((m) => /Daily report/.test(m.subject)).length, 1);
    now += 24 * 3_600_000;
    await t.app.alerts.tick();
    assert.equal(mails.filter((m) => /Daily report/.test(m.subject)).length, 2);
  });
});

describe("audit log search and export", () => {
  it("filters by text, action, who and period; escapes LIKE wildcards", async () => {
    const { t, cookie } = await start();
    const a = { id: "alice@example.com", sub: "a", ip: "10.0.0.1" };
    const b = { id: "bob@example.com", sub: "b", ip: "10.0.0.2" };
    t.app.actions.audit(a, "block_instance", "https://spam.example", "100% spam");
    t.app.actions.audit(b, "block_ip", "203.0.113.0/24", "flood");
    t.app.actions.audit(b, "pause_sending", null, "incident_42");
    const find = (f: Parameters<typeof t.app.actions.searchAudit>[0]) =>
      t.app.actions.searchAudit(f).map((e) => e.action);
    assert.deepEqual(find({ q: "spam" }), ["block_instance"]);
    assert.deepEqual(find({ q: "%" }), ["block_instance"], "% is literal");
    assert.deepEqual(find({ q: "_42" }), ["pause_sending"], "_ is literal");
    assert.deepEqual(find({ actor: "bob@example.com" }), ["pause_sending", "block_ip"]);
    assert.deepEqual(find({ action: "block_ip" }), ["block_ip"]);
    assert.equal(find({ since: t.app.store.nowSeconds() + 10 }).length, 0);
    assert.equal(t.app.actions.countAudit({ actor: "bob@example.com" }), 2);
    assert.ok(t.app.actions.auditFacets().actions.includes("pause_sending"));

    const page = await t.req("/admin/audit?q=flood&period=24h", { cookie });
    assertCspSafe(page);
    assert.match(page.text, /203\.0\.113\.0\/24/);
    assert.doesNotMatch(page.text, /https:\/\/spam\.example/);
    assert.match(page.text, /href="\/admin\/audit\/export\?format=csv&amp;q=flood&amp;period=24h"/);
    const none = await t.req("/admin/audit?q=nothing-like-this", { cookie });
    assert.match(none.text, /No entry matches the filters/);
  });

  it("exports CSV and JSON of the filtered entries, audited, safe for spreadsheets", async () => {
    const { t, cookie } = await start();
    const a = { id: "alice@example.com", sub: "a", ip: "10.0.0.1" };
    t.app.actions.audit(a, "block_instance", "https://spam.example", '=HYPERLINK("x"),"quoted"');
    assert.equal((await t.req("/admin/audit/export?format=csv")).status, 401);

    const csv = await t.req("/admin/audit/export?format=csv&action=block_instance", { cookie });
    assert.equal(csv.status, 200);
    assert.match(csv.headers.get("content-type") ?? "", /^text\/csv/);
    assert.match(
      csv.headers.get("content-disposition") ?? "",
      /^attachment; filename="flowplan-push-audit-\d{4}-\d{2}-\d{2}\.csv"$/,
    );
    assert.equal(csv.headers.get("cache-control"), "no-store");
    const lines = csv.text.trim().split("\r\n");
    assert.equal(lines[0], "id,time_utc,actor,action,target,reason,ip,details");
    assert.equal(lines.length, 2, "only the filtered action");
    assert.match(lines[1] ?? "", /,"'=HYPERLINK\(""x""\),""quoted"""/, "formula neutralised");

    const json = await t.req("/admin/audit/export?format=json", { cookie });
    assert.match(json.headers.get("content-type") ?? "", /^application\/json/);
    const rows = JSON.parse(json.text) as Array<{ action: string; ip: string }>;
    assert.ok(rows.some((r) => r.action === "block_instance" && r.ip === "10.0.0.1"));
    const e = t.app.actions.listAudit(1)[0];
    assert.equal(e?.action, "audit_export");
    assert.equal(e?.details?.format, "json");
    assert.equal(auditCsv([]).trim(), "id,time_utc,actor,action,target,reason,ip,details");
  });
});
