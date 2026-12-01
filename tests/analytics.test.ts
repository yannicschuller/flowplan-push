import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { Analytics, histogramPercentile, median, parseRange } from "../src/analytics.ts";
import { StorageCipher } from "../src/crypto/storage.ts";
import { Store, utcDay } from "../src/db.ts";
import { NOTABLE_DEFAULTS } from "../src/settings.ts";
import {
  LATENCY_BUCKETS_MS,
  latencyBucket,
  providerOf,
  reasonKey,
  StatsCollector,
} from "../src/stats.ts";
import { apnsToken, BUNDLE, INSTANCE, randomKey, startRelay } from "./helpers.ts";

const A = "https://a.example.com";
const B = "https://b.example.com";
const C = "https://c.example.com";

/** Store, collector and analytics on one injectable clock (ms). */
function setup(startMs = Date.UTC(2026, 9, 25, 12, 0, 30)) {
  let now = startMs;
  const store = new Store(":memory:", new StorageCipher(randomKey()), () => Math.floor(now / 1000));
  const stats = new StatsCollector(store, {
    apns: true,
    fcm: true,
    now: () => now,
    autoFlush: false,
  });
  return {
    store,
    stats,
    analytics: new Analytics(store, stats),
    advance(ms: number) {
      now += ms;
    },
    get now() {
      return now;
    },
  };
}

function device(
  store: Store,
  instance: string,
  platform: "ios" | "android" = "ios",
  env: "production" | "sandbox" = "production",
) {
  return store.register({
    platform,
    environment: env,
    bundleId: BUNDLE,
    instance,
    deviceToken: platform === "android" ? `fcm-${apnsToken()}` : apnsToken(),
  });
}

describe("analytics: time ranges", () => {
  it("parses the range switch and falls back to the default", () => {
    assert.equal(parseRange("7d"), "7d");
    assert.equal(parseRange("2y"), "24h");
    assert.equal(parseRange(null), "24h");
    assert.equal(parseRange("1h", ["24h", "7d", "30d"], "7d"), "7d");
  });

  it("buckets messages per minute (1 h), hour (24 h, 7 d) and 6 hours (30 d)", () => {
    const s = setup();
    s.stats.message({ instance: A, platform: "ios", status: "ok" });
    s.stats.message({ instance: A, platform: "ios", status: "error", reason: "network" });
    s.advance(3 * 3_600_000); // three hours later
    s.stats.message({ instance: B, platform: "android", status: "ok" });
    s.stats.message({ instance: B, platform: "android", status: "ok" });

    const h1 = s.analytics.messages("1h");
    assert.equal(h1.chart.count, 60);
    assert.equal(h1.chart.bucketSeconds, 60);
    assert.deepEqual(h1.totals, { ok: 2 }, "only the last hour");
    assert.equal(h1.chart.series.find((x) => x.key === "ok")?.values[59], 2);

    const d1 = s.analytics.messages("24h");
    assert.equal(d1.chart.count, 24);
    assert.deepEqual(d1.totals, { ok: 3, error: 1 });
    const ok24 = d1.chart.series.find((x) => x.key === "ok")?.values ?? [];
    assert.equal(ok24[23], 2);
    assert.equal(ok24[20], 1, "three hours earlier");
    assert.equal(d1.chart.series.length, 6, "every status has a series");

    const w = s.analytics.messages("7d");
    assert.equal(w.chart.count, 168);
    const m = s.analytics.messages("30d");
    assert.equal(m.chart.count, 120);
    assert.equal(m.chart.bucketSeconds, 6 * 3600);
    const okM = m.chart.series.find((x) => x.key === "ok")?.values ?? [];
    assert.equal(
      okM.reduce((a, b) => (a ?? 0) + (b ?? 0), 0),
      3,
    );
    // Start of the first bucket + count × size = end of the current hour.
    const hourEnd = (Math.floor(s.now / 3_600_000) + 1) * 3600;
    assert.equal(m.chart.start + m.chart.count * m.chart.bucketSeconds, hourEnd);

    assert.deepEqual(s.analytics.messages("7d", A).totals, { ok: 1, error: 1 }, "per instance");
  });

  it("leaves data older than the range out", () => {
    const s = setup();
    s.stats.message({ instance: A, platform: "ios", status: "ok" });
    s.stats.flush();
    s.advance(8 * 86_400_000);
    assert.deepEqual(s.analytics.messages("7d").totals, {});
    assert.deepEqual(s.analytics.messages("30d").totals, { ok: 1 });
  });
});

describe("analytics: providers", () => {
  it("maps platforms to providers and keeps reasons short", () => {
    assert.equal(providerOf("ios-widgets"), "apns");
    assert.equal(providerOf("android"), "fcm");
    assert.equal(providerOf("unknown"), "none");
    assert.equal(reasonKey("BadDeviceToken"), "BadDeviceToken");
    assert.equal(reasonKey("HTTP 503"), "HTTP_503");
    assert.equal(reasonKey(undefined), "unknown");
    assert.equal(reasonKey("<script>x</script>"), "other");
    assert.equal(reasonKey("x".repeat(80)), "other");
  });

  it("computes the delivery rate per provider, without forbidden and rate-limited", () => {
    const s = setup();
    for (let i = 0; i < 9; i++) s.stats.message({ instance: A, platform: "ios", status: "ok" });
    s.stats.message({
      instance: A,
      platform: "ios-liveactivity",
      status: "error",
      reason: "network",
    });
    s.stats.message({ instance: A, platform: "android", status: "ok" });
    s.stats.message({ instance: A, platform: "android", status: "gone", reason: "UNREGISTERED" });
    s.stats.message({ instance: A, platform: "unknown", status: "forbidden" });
    s.stats.message({ instance: A, platform: "ios", status: "rate_limited" });
    const o = s.analytics.overview("24h");
    assert.equal(o.successTotals.apns, 90);
    assert.equal(o.successTotals.fcm, 50);
    assert.equal(o.attempts.apns, 10);
    assert.equal(o.successRate.series.find((x) => x.key === "apns")?.values[23], 90);
    assert.equal(
      o.successRate.series.find((x) => x.key === "fcm")?.values[0],
      null,
      "gap without traffic",
    );
  });

  it("splits error reasons by provider and counts credential errors", () => {
    const s = setup();
    const err = (platform: string, reason: string, status = "error") =>
      s.stats.message({ instance: A, platform, status, reason });
    err("ios", "InvalidProviderToken");
    err("ios", "InvalidProviderToken");
    err("ios", "network");
    err("android", "THIRD_PARTY_AUTH_ERROR");
    err("android", "QUOTA_EXCEEDED");
    err("android", "type_mismatch", "invalid");
    err("android", "UNREGISTERED", "gone"); // gone is not a failure reason
    const o = s.analytics.overview("1h");
    assert.equal(o.credentialErrors.apns, 2);
    assert.equal(o.credentialErrors.fcm, 1);
    assert.deepEqual(
      o.reasonTotals.apns.map((r) => [r.reason, r.count]),
      [
        ["InvalidProviderToken", 2],
        ["network", 1],
      ],
    );
    assert.deepEqual(o.errorReasons.fcm.series.map((x) => x.label).sort(), [
      "QUOTA_EXCEEDED",
      "THIRD_PARTY_AUTH_ERROR",
      "type_mismatch (invalid)",
    ]);
  });

  it("groups more than five reasons into 'other'", () => {
    const s = setup();
    for (let i = 0; i < 8; i++)
      for (let k = 0; k <= i; k++)
        s.stats.message({ instance: A, platform: "ios", status: "error", reason: `R${i}` });
    const series = s.analytics.overview("1h").errorReasons.apns.series;
    assert.equal(series.length, 6);
    assert.equal(series[0]?.label, "R7");
    assert.equal(series[5]?.key, "apns:other");
    assert.equal(series[5]?.values[59], 1 + 2 + 3);
  });
});

describe("analytics: provider latency", () => {
  it("uses fixed buckets and interpolates percentiles", () => {
    assert.equal(latencyBucket(0), 0);
    assert.equal(latencyBucket(10), 0);
    assert.equal(latencyBucket(11), 1);
    assert.equal(latencyBucket(999_999), LATENCY_BUCKETS_MS.length);
    const counts = new Array<number>(LATENCY_BUCKETS_MS.length + 1).fill(0);
    assert.equal(histogramPercentile(counts, 0.5), null);
    counts[latencyBucket(60)] = 100; // all in (50, 75]
    assert.equal(histogramPercentile(counts, 0.5), 62.5);
    assert.equal(histogramPercentile(counts, 1), 75);
    counts[LATENCY_BUCKETS_MS.length] = 100; // half slower than 10 s
    assert.equal(histogramPercentile(counts, 0.95), 10_000);
    assert.equal(median([3, 1, 2]), 2);
    assert.equal(median([4, 1, 2, 3]), 2.5);
    assert.equal(median([]), 0);
  });

  it("records only aggregates and reports p50/p95 per provider", () => {
    const s = setup();
    for (let i = 0; i < 90; i++) s.stats.providerLatency({ provider: "apns", ms: 40 });
    for (let i = 0; i < 10; i++) s.stats.providerLatency({ provider: "apns", ms: 900 });
    s.stats.providerLatency({ provider: "fcm", ms: 120 });
    s.stats.providerLatency({ provider: "fcm", ms: Number.NaN }); // ignored
    const lat = s.analytics.latency("1h");
    assert.ok((lat.totals.apns.p50 ?? 0) > 25 && (lat.totals.apns.p50 ?? 0) <= 50);
    assert.ok((lat.totals.apns.p95 ?? 0) > 800 && (lat.totals.apns.p95 ?? 0) <= 1000);
    assert.equal(lat.totals.apns.n, 100);
    assert.equal(Math.round(lat.totals.apns.mean ?? 0), 126);
    assert.equal(lat.totals.fcm.n, 1);
    assert.equal(lat.chart.series.find((x) => x.key === "fcm:p50")?.values[58], null);
    // One row per (minute, provider, bucket): never one per request.
    const rows = s.store.db
      .prepare("SELECT COUNT(*) AS n FROM stats_minute WHERE kind IN ('lat','latsum')")
      .get() as { n: number };
    assert.equal(rows.n, 2 + 1 + 2);
  });

  it("measures real provider calls through the relay, and records reasons", async () => {
    const s = setup(Date.now());
    const relay = await startRelay({ events: s.stats });
    try {
      const a = await relay.registerIos();
      const b = await relay.registerIos();
      relay.apnsMock?.setResponder((_c, n) =>
        n === 1 ? { status: 200 } : { status: 410, reason: "Unregistered" },
      );
      const payload = Buffer.concat([Buffer.from([1]), Buffer.alloc(80, 1)]).toString("base64url");
      const r = await relay.send([
        { to: a.relayToken, type: "background", payload },
        { to: b.relayToken, type: "background", payload },
      ]);
      assert.equal(r.status, 200);
      const lat = s.analytics.latency("1h");
      assert.equal(lat.totals.apns.n, 2);
      assert.equal(lat.totals.fcm.n, 0);
      const o = s.analytics.overview("1h");
      assert.equal(o.successTotals.apns, 50);
      assert.deepEqual(s.stats.lastMinutes("err"), { "apns:gone:Unregistered": 1 });
      // The gone device was removed and counted as such in the daily aggregate.
      const today = relay.store.deviceDaily("", 1);
      assert.equal(
        today.reduce((n, d) => n + d.gone, 0),
        1,
      );
      assert.equal(
        today.reduce((n, d) => n + d.registered, 0),
        2,
      );
    } finally {
      await relay.close();
    }
  });
});

describe("device aggregates", () => {
  it("counts new, gone, unregistered, deleted and expired devices per day, instance, platform and environment", () => {
    const s = setup();
    const d1 = device(s.store, A, "ios");
    device(s.store, A, "android");
    device(s.store, A, "ios", "sandbox");
    const d4 = device(s.store, B, "ios");
    // A re-registration of the same device is not a new device.
    const again = s.store.register({
      platform: "ios",
      environment: "production",
      bundleId: BUNDLE,
      instance: C,
      deviceToken: "ab".repeat(32),
    });
    s.store.register({
      platform: "ios",
      environment: "production",
      bundleId: BUNDLE,
      instance: C,
      deviceToken: "ab".repeat(32),
    });
    assert.ok(again);
    s.store.deleteByRelayToken(d1.relayToken); // the app unregistered
    const rec = s.store.findByRelayToken(d4.relayToken);
    assert.ok(rec);
    s.store.deleteByHash(rec.tokenHash, "gone");
    assert.equal(s.store.deleteByHash(rec.tokenHash, "gone"), false, "counted once");
    s.store.deleteInstanceDevices(A); // two left at A
    s.advance(181 * 86_400_000);
    s.store.purgeExpired(); // the device of C
    const all = (days: number) =>
      s.store.deviceDaily("", days).reduce(
        (a, r) => ({
          registered: a.registered + r.registered,
          gone: a.gone + r.gone,
          deleted: a.deleted + r.deleted,
          expired: a.expired + r.expired,
        }),
        { registered: 0, gone: 0, deleted: 0, expired: 0 },
      );
    assert.deepEqual(all(1), { registered: 0, gone: 0, deleted: 0, expired: 1 });
    assert.deepEqual(all(200), { registered: 5, gone: 1, deleted: 3, expired: 1 });
    const a = s.store.deviceDaily(A, 200);
    assert.deepEqual(a.map((r) => [r.platform, r.environment, r.registered, r.deleted]).sort(), [
      ["android", "production", 1, 1],
      ["ios", "production", 1, 1],
      ["ios", "sandbox", 1, 1],
    ]);
  });

  it("snapshots totals and active devices per day; the history is pruned", () => {
    const s = setup();
    device(s.store, A, "ios");
    device(s.store, A, "android");
    const old = device(s.store, B, "ios");
    s.advance(40 * 86_400_000);
    device(s.store, B, "ios"); // fresh
    s.store.snapshotDevices();
    const today = s.store.deviceDaily("", 1);
    const ios = today.find((r) => r.platform === "ios");
    assert.equal(ios?.total, 3);
    assert.equal(ios?.active, 1, "used within 30 days");
    // Snapshots overwrite today's values, and instances without devices fall to 0.
    s.store.deleteByRelayToken(old.relayToken);
    s.store.deleteInstanceDevices(A);
    s.store.snapshotDevices();
    const again = s.store.deviceDaily("", 1);
    assert.equal(again.find((r) => r.platform === "ios")?.total, 1);
    assert.equal(again.find((r) => r.platform === "android")?.total, 0);
    assert.equal(
      s.store.deviceDaily(A, 1).reduce((n, r) => n + r.total, 0),
      0,
    );

    const hist = s.analytics.devices(7);
    assert.equal(hist.active.count, 7);
    assert.equal(hist.active.series.find((x) => x.key === "ios")?.values[6], 1);
    assert.equal(
      hist.active.series.find((x) => x.key === "ios")?.values[0],
      null,
      "no snapshot that day",
    );
    assert.ok(hist.table.some((r) => r.platform === "ios" && r.total === 1));

    s.advance(100 * 86_400_000);
    s.store.snapshotDevices();
    s.store.pruneDeviceDaily();
    assert.equal(s.store.deviceDaily(B, 400).length, 1, "per instance: older than 90 days removed");
    assert.ok(s.store.deviceDaily("", 400).length > 1, "all instances: kept for 400 days");
    s.advance(401 * 86_400_000);
    s.store.pruneDeviceDaily();
    assert.equal(s.store.deviceDaily("", 1000).length, 0);
    assert.equal(utcDay(0), "1970-01-01");
  });
});

describe("notable instances", () => {
  it("flags a high error rate only above the minimum volume", () => {
    const s = setup();
    for (let i = 0; i < 30; i++)
      s.stats.message({ instance: A, platform: "ios", status: i < 9 ? "error" : "ok" });
    for (let i = 0; i < 5; i++) s.stats.message({ instance: B, platform: "ios", status: "error" });
    const n = s.analytics.notable(NOTABLE_DEFAULTS);
    assert.deepEqual(
      n.map((x) => [x.instance, x.kind]),
      [[A, "errors"]],
    );
    assert.match(n[0]?.detail ?? "", /30% errors in 24 h \(9 of 30/);
    assert.equal(s.analytics.notable({ ...NOTABLE_DEFAULTS, errorRatePct: 31 }).length, 0);
    assert.equal(s.analytics.notable({ ...NOTABLE_DEFAULTS, errorMinMessages: 5 }).length, 2);
  });

  it("flags a jump against the 7-day hourly median", () => {
    const s = setup();
    // A sends 10 per hour for 7 days, B 10 per hour too.
    for (let h = 0; h < 168; h++) {
      for (const inst of [A, B]) s.stats.count("msg", "ok", inst, 10);
      s.advance(3_600_000);
    }
    s.advance(2 * 3_600_000);
    s.stats.count("msg", "ok", A, 120); // 12× usual
    s.stats.count("msg", "ok", B, 40); // 4×
    const n = s.analytics.notable(NOTABLE_DEFAULTS);
    assert.deepEqual(
      n.map((x) => [x.instance, x.kind]),
      [[A, "jump"]],
    );
    assert.match(n[0]?.detail ?? "", /120 messages in the last hour, 12\.0× its usual 10\/h/);
    assert.equal(
      s.analytics.notable({ ...NOTABLE_DEFAULTS, jumpFactor: 3, jumpMinMessages: 30 }).length,
      2,
    );
  });

  it("flags instances silent for N days that still have devices", () => {
    const s = setup();
    device(s.store, A);
    device(s.store, C);
    s.stats.count("msg", "ok", A, 5);
    s.stats.count("msg", "ok", B, 5); // B has no devices any more
    s.stats.count("msg", "ok", C, 5);
    s.advance(2 * 86_400_000);
    s.stats.count("msg", "ok", C, 1); // C is still active
    s.advance(2 * 86_400_000);
    const n = s.analytics.notable(NOTABLE_DEFAULTS);
    assert.deepEqual(
      n.map((x) => [x.instance, x.kind]),
      [[A, "silent"]],
    );
    assert.match(n[0]?.detail ?? "", /no messages for 4 days/);
    assert.equal(s.analytics.notable({ ...NOTABLE_DEFAULTS, silentDays: 5 }).length, 0);
  });

  it("uses only aggregate tables (no per-device data in the results)", () => {
    const s = setup();
    device(s.store, INSTANCE);
    s.stats.count("msg", "error", INSTANCE, 50);
    const json = JSON.stringify(s.analytics.notable(NOTABLE_DEFAULTS));
    assert.doesNotMatch(json, /token|device_lookup/i);
  });
});
