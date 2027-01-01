import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { ConfigError, loadConfig } from "../src/config.ts";
import { type AdminApp, startAdminApp } from "./admin-helpers.ts";
import { INSTANCE, randomKey } from "./helpers.ts";

const TOKEN = "d".repeat(40);
const METRICS = "m".repeat(40);

let a: AdminApp | null = null;
afterEach(async () => {
  await a?.close();
  a = null;
});

const bearer = (t: string) => ({ headers: { authorization: `Bearer ${t}` } });

describe("GET /diagnostics", () => {
  it("looks like an unknown path without DIAGNOSTICS_TOKEN", async () => {
    a = await startAdminApp({ env: { METRICS_TOKEN: METRICS } });
    for (const method of ["GET", "POST", "DELETE"]) {
      const r = await a.req("/diagnostics", { method, ...bearer(METRICS) });
      const unknown = await a.req("/nothing-here", { method });
      assert.equal(r.status, 404);
      assert.equal(r.text, unknown.text);
      assert.deepEqual(
        [...r.headers.keys()].filter((k) => k !== "date"),
        [...unknown.headers.keys()].filter((k) => k !== "date"),
      );
    }
  });

  it("wants exactly its own token, also outside ADMIN_ALLOWED_IPS", async () => {
    a = await startAdminApp({
      env: { DIAGNOSTICS_TOKEN: TOKEN, METRICS_TOKEN: METRICS, ADMIN_ALLOWED_IPS: "192.0.2.1" },
    });
    for (const init of [
      {},
      bearer(""),
      bearer(METRICS),
      bearer(`${TOKEN}x`),
      bearer(TOKEN.slice(1)),
      { headers: { authorization: TOKEN } },
      { headers: { authorization: `Basic ${TOKEN}` } },
    ]) {
      const r = await a.req("/diagnostics", init);
      assert.equal(r.status, 401);
      assert.equal(r.headers.get("www-authenticate"), "Bearer");
      assert.equal(r.text, '{"error":"unauthorized"}');
    }
    assert.equal((await a.req(`/diagnostics?token=${TOKEN}`)).status, 401);
    assert.equal((await a.req("/metrics", bearer(TOKEN))).status, 401);
    assert.equal((await a.req("/admin", bearer(TOKEN))).status, 404);
    assert.equal((await a.req("/diagnostics", { method: "POST", ...bearer(TOKEN) })).status, 405);
    const ok = await a.req("/diagnostics", bearer(TOKEN));
    assert.equal(ok.status, 200);
    assert.equal(ok.headers.get("cache-control"), "no-store");
    assert.match(ok.headers.get("content-type") ?? "", /^application\/json/);
  });

  it("names the reasons, UnifiedPush included, and nothing about devices", async () => {
    a = await startAdminApp({ env: { DIAGNOSTICS_TOKEN: TOKEN } });
    const { stats, store, alerts } = a.app;
    const secret = "deadbeef".repeat(8);
    const send = (platform: string, status: string, reason?: string) =>
      stats.message({ instance: INSTANCE, platform, status, reason, type: "alert" });
    for (let i = 0; i < 25; i++) send("ios", "error", "InvalidProviderToken");
    send("unifiedpush", "error", "HTTP 403");
    send("unifiedpush", "invalid", "address_not_allowed");
    send("unifiedpush", "ok");
    send("unknown", "invalid");
    send("android", "error", `token ${secret} is not registered`);
    stats.authFailure({ reason: "stale_timestamp", instance: INSTANCE, ip: "203.0.113.77" });
    stats.authFailure({ reason: "unknown_key", instance: null, ip: "203.0.113.77" });
    stats.registration({
      instance: INSTANCE,
      platform: "ios",
      deviceId: "device-short-id",
      ip: "203.0.113.77",
    });
    store.setPause({ by: "operator@example.com", reason: "private reason" });
    await alerts.tick();

    const { text } = await a.req("/diagnostics", bearer(TOKEN));
    const d = JSON.parse(text);
    assert.ok(!Number.isNaN(Date.parse(d.startedAt)));
    assert.equal(d.since.failures, d.startedAt);
    assert.ok(Date.parse(d.since.counters) <= Date.now());
    assert.equal(d.failures.length, 29);
    assert.deepEqual(
      { ...d.failures[0], at: null },
      {
        at: null,
        provider: "fcm",
        platform: "android",
        status: "error",
        reason: "other",
        instance: INSTANCE,
      },
    );
    assert.deepEqual(d.authFailures, {
      lastHour: { stale_timestamp: 1, unknown_key: 1 },
      last24h: { stale_timestamp: 1, unknown_key: 1 },
    });
    const find = (provider: string, reason: string) =>
      d.providerFailures.find(
        (r: { provider: string; reason: string }) => r.provider === provider && r.reason === reason,
      );
    assert.equal(find("apns", "InvalidProviderToken").last24h, 25);
    assert.equal(find("unifiedpush", "HTTP_403").lastHour, 1);
    assert.equal(find("unifiedpush", "address_not_allowed").status, "invalid");
    assert.equal(find("none", "unknown").status, "invalid");
    assert.equal(d.providers.apns.errorStreak, 25);
    assert.equal(d.providers.apns.lastErrorReason, "InvalidProviderToken");
    assert.deepEqual(d.providers.unifiedpush.lastHour, { ok: 1, invalid: 1, error: 1 });
    const alert = d.alerts.find((x: { key: string }) => x.key === "error_rate");
    assert.equal(alert.active, true);
    for (const leak of [
      secret,
      "203.0.113",
      "device-short-id",
      "operator@example.com",
      "private reason",
      TOKEN,
    ])
      assert.ok(!text.includes(leak), leak);
  });
});

describe("DIAGNOSTICS_TOKEN", () => {
  const base = { RELAY_STORAGE_KEY: randomKey().toString("base64") };

  it("is optional, long enough, its own value, and readable from a file", () => {
    assert.equal(loadConfig(base).diagnosticsToken, null);
    assert.throws(() => loadConfig({ ...base, DIAGNOSTICS_TOKEN: "short" }), ConfigError);
    assert.throws(
      () => loadConfig({ ...base, DIAGNOSTICS_TOKEN: TOKEN, METRICS_TOKEN: TOKEN }),
      /METRICS_TOKEN/,
    );
    const dir = mkdtempSync(path.join(tmpdir(), "fp-diag-"));
    try {
      const file = path.join(dir, "token");
      writeFileSync(file, `${TOKEN}\n`);
      assert.equal(loadConfig({ ...base, DIAGNOSTICS_TOKEN_FILE: file }).diagnosticsToken, TOKEN);
      assert.throws(
        () => loadConfig({ ...base, DIAGNOSTICS_TOKEN: TOKEN, DIAGNOSTICS_TOKEN_FILE: file }),
        ConfigError,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
