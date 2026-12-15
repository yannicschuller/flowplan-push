import assert from "node:assert/strict";
import { afterEach, describe, it } from "node:test";
import { getAlertSettings, getNotableSettings } from "../src/settings.ts";
import { type AdminApp, startAdminApp } from "./admin-helpers.ts";

const SMTP_PASS = "smtp-password-must-never-show-0123";
const HOOK = "https://ntfy.example.com/secret-topic-token-9876";

let t: AdminApp | null = null;
afterEach(async () => {
  await t?.close();
  t = null;
});

const sent: Array<{ subject: string }> = [];
const hooks: string[] = [];

async function start() {
  sent.length = 0;
  hooks.length = 0;
  t = await startAdminApp({
    env: {
      SMTP_HOST: "smtp.example.com",
      SMTP_USER: "relay",
      SMTP_PASS,
      SMTP_FROM: "relay@example.com",
      ALERT_EMAIL_TO: "ops@example.com",
      ALERT_WEBHOOK_URL: HOOK,
    },
    app: {
      mailTransport: {
        async sendMail(m) {
          sent.push(m);
          return {};
        },
      },
      alertFetch: (async (url: string | URL | Request) => {
        hooks.push(String(url));
        return new Response(null, { status: 204 });
      }) as typeof fetch,
    },
  });
  const { cookie } = await t.login();
  return { t, cookie: cookie as string };
}

/** CSP of the admin, and no inline script or style anywhere in the page. */
function assertCspSafe(res: { headers: Headers; text: string }) {
  const csp = res.headers.get("content-security-policy") ?? "";
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /script-src 'self'(;|$)/);
  assert.match(csp, /style-src 'self'(;|$)/);
  assert.doesNotMatch(res.text, /\sstyle=/i, "no style attributes");
  assert.doesNotMatch(res.text, /<style/i, "no style elements");
  assert.doesNotMatch(res.text, /<script(?![^>]*\ssrc=)/i, "no inline scripts");
  assert.doesNotMatch(res.text, /\son[a-z]+=/i, "no event handler attributes");
  assert.doesNotMatch(
    res.text,
    /https?:\/\/(?!push\.example\.com|127\.0\.0\.1)[a-z0-9.-]+\/[^"]*\.(js|css)/i,
  );
}

function seed(app: AdminApp["app"]) {
  const inst = "https://busy.example.com";
  for (let i = 0; i < 30; i++)
    app.stats.message({
      instance: inst,
      platform: i >= 9 && i % 2 ? "android" : "ios",
      status: i < 9 ? "error" : "ok",
      reason: i < 9 ? "InvalidProviderToken" : undefined,
    });
  app.stats.providerLatency({ provider: "apns", ms: 80 });
  app.store.register({
    platform: "ios",
    environment: "production",
    bundleId: "app.flowplan.mobile",
    instance: inst,
    deviceToken: "cd".repeat(32),
  });
  app.store.snapshotDevices();
  return inst;
}

describe("admin analytics pages", () => {
  it("renders the delivery charts for every range and view, server-side and CSP-safe", async () => {
    const { t, cookie } = await start();
    const inst = seed(t.app);
    const expect: Record<string, RegExp[]> = {
      results: [/Messages by result/],
      providers: [/Delivery rate/, /Response time/, /APNs: failures by reason/],
      types: [/By message type/],
      devices: [/Active devices by platform/],
    };
    for (const range of ["1h", "24h", "7d", "30d"]) {
      for (const [tab, patterns] of Object.entries(expect)) {
        const r = await t.req(`/admin/delivery?range=${range}&tab=${tab}`, { cookie });
        assert.equal(r.status, 200);
        assertCspSafe(r);
        assert.match(
          r.text,
          new RegExp(
            `<a href="/admin/delivery\\?range=${range}&amp;tab=${tab}" aria-current="true">`,
          ),
        );
        for (const p of patterns) assert.match(r.text, p, `${range} ${tab}`);
        if (tab !== "types")
          assert.match(r.text, /<svg viewBox="0 0 600 160" preserveAspectRatio="none" role="img"/);
      }
    }
    // Notable instance (30% errors) on the overview, linked to its detail page.
    const d = await t.req("/admin", { cookie });
    assert.match(
      d.text,
      new RegExp(
        `href="/admin/instance\\?origin=${encodeURIComponent(inst).replace(/\./g, "\\.")}">${inst.replace(/\./g, "\\.")}</a>`,
      ),
    );
    assert.match(d.text, /high error rate/);
    assert.match(
      d.text,
      /data-k="status\.label">Needs attention</,
      "never All fine with a failing instance",
    );
    const prov = await t.req("/admin/delivery?range=24h&tab=providers", { cookie });
    assert.match(prov.text, /9 credential errors/);
    const res = await t.req("/admin/delivery?range=24h", { cookie });
    assert.match(
      res.text,
      /<title>[^<]*ok 21 · gone 0 · forbidden 0 · invalid 0 · rate limited 0 · error 9<\/title>/,
    );
    // Unknown range and view: the defaults.
    const x = await t.req("/admin/delivery?range=99y&tab=nope", { cookie });
    assert.match(
      x.text,
      /<a href="\/admin\/delivery\?range=24h&amp;tab=results" aria-current="true">/,
    );
  });

  it("shows the history of one instance over 7 and 30 days", async () => {
    const { t, cookie } = await start();
    const inst = seed(t.app);
    const enc = encodeURIComponent(inst);
    for (const range of ["7d", "30d"]) {
      const r = await t.req(`/admin/instance?origin=${enc}&range=${range}`, { cookie });
      assert.equal(r.status, 200);
      assertCspSafe(r);
      assert.match(r.text, /Messages by result/);
      assert.match(r.text, /Notable:<\/strong> 30% errors in 24 h/);
      assert.match(r.text, /iOS app/);
      assert.match(
        r.text,
        /href="\/admin\/act\?action=block_instance&amp;origin=/,
        "block in the head",
      );
      assert.match(r.text, /href="\/admin\/act\?action=delete_instance&amp;origin=/);
    }
    const def = await t.req(`/admin/instance?origin=${enc}`, { cookie });
    assert.match(def.text, /href="[^"]*&amp;range=7d" aria-current="true"/);
  });

  it("alerts page: channels without secrets, settings saved with audit, validation", async () => {
    const { t, cookie } = await start();
    assert.equal((await t.req("/admin/alerts")).status, 303, "needs a session");
    const page = await t.req("/admin/alerts", { cookie });
    assert.equal(page.status, 200);
    assertCspSafe(page);
    assert.match(page.text, /<strong>E-mail<\/strong> to ops@example\.com/);
    assert.match(page.text, /<strong>Webhook<\/strong> json/);
    assert.ok(!page.text.includes(SMTP_PASS), "SMTP password never shown");
    assert.ok(!page.text.includes("secret-topic-token"), "webhook URL never shown");
    assert.ok(!page.text.includes("ntfy.example.com"));

    const csrf = t.csrfOf(page.text);
    const fields: Record<string, string> = {
      csrf,
      form: "all",
      reportFrequency: "off",
      reportHour: "7",
      reportWeekday: "1",
    };
    for (const m of page.text.matchAll(/<input type="number" name="([^"]+)" value="([^"]+)"/g)) {
      fields[m[1] as string] = m[2] as string;
    }
    for (const k of [
      "emailEnabled",
      "webhookEnabled",
      "providerEnabled",
      "errorRateEnabled",
      "credentialsEnabled",
    ])
      fields[k] = "on";
    // One form: the notable thresholds carry the prefix notable_.
    assert.equal(fields.notable_errorRatePct, "20");
    Object.assign(fields, {
      notable_errorRatePct: "35",
      webhookFormat: "discord",
      errorRatePct: "15",
      errorRateMinutes: "30",
      errorRateMinMessages: "50",
      cooldownMinutes: "120",
    });
    const saved = await t.req("/admin/alerts", { cookie, form: fields });
    assert.equal(saved.status, 303);
    const loc = saved.headers.get("location") ?? "";
    assert.match(loc, /^\/admin\/alerts\?saved=\d+$/);
    const s = getAlertSettings(t.app.store);
    assert.equal(s.webhookFormat, "discord");
    assert.equal(s.errorRatePct, 15);
    assert.equal(s.authEnabled, false, "unticked checkbox");
    const audit = t.app.actions.listAudit(1)[0];
    assert.equal(audit?.action, "alert_settings");
    assert.equal(audit?.actor, "admin@example.com");
    assert.deepEqual(
      (audit?.details?.changes as Record<string, unknown> | undefined)?.errorRatePct,
      [10, 15],
    );
    assert.deepEqual(
      (audit?.details?.changes as Record<string, unknown> | undefined)?.["notable.errorRatePct"],
      [20, 35],
    );
    assert.equal(getNotableSettings(t.app.store).errorRatePct, 35);
    const after = await t.req(loc, { cookie });
    assert.match(after.text, /Saved \(audit #\d+\)/);
    assert.match(after.text, /<option value="discord" selected>/);

    const bad = await t.req("/admin/alerts", { cookie, form: { ...fields, errorRatePct: "250" } });
    assert.equal(bad.status, 400);
    assert.match(bad.text, /Not saved: errorRatePct/);
    assert.equal(getAlertSettings(t.app.store).errorRatePct, 15);
    // Neither part is saved when the other is invalid.
    const half = await t.req("/admin/alerts", {
      cookie,
      form: { ...fields, errorRatePct: "20", notable_silentDays: "99" },
    });
    assert.equal(half.status, 400);
    assert.equal(getAlertSettings(t.app.store).errorRatePct, 15);

    const notable = await t.req("/admin/alerts", {
      cookie,
      form: {
        csrf,
        form: "notable",
        errorRatePct: "35",
        errorMinMessages: "10",
        jumpFactor: "3",
        jumpMinMessages: "20",
        silentDays: "5",
      },
    });
    assert.equal(notable.status, 303);
    assert.equal(t.app.actions.listAudit(1)[0]?.action, "notable_settings");
    assert.equal(getNotableSettings(t.app.store).silentDays, 5);

    // CSRF and Origin are enforced like every other POST.
    assert.equal(
      (await t.req("/admin/alerts", { cookie, form: { ...fields, csrf: "x" } })).status,
      403,
    );
    assert.equal(
      (
        await t.req("/admin/alerts", {
          cookie,
          form: fields,
          headers: { origin: "https://evil.example" },
        })
      ).status,
      403,
    );
  });

  it("sends a test alert to the configured channels and audits it", async () => {
    const { t, cookie } = await start();
    const page = await t.req("/admin/alerts", { cookie });
    const r = await t.req("/admin/alerts/test", { cookie, form: { csrf: t.csrfOf(page.text) } });
    assert.equal(r.status, 303);
    assert.equal(sent.length, 1);
    assert.match(sent[0]?.subject ?? "", /TEST: Test alert/);
    assert.deepEqual(hooks, [HOOK]);
    const e = t.app.actions.listAudit(1)[0];
    assert.equal(e?.action, "alert_test");
    assert.deepEqual(e?.details, {
      results: [
        { channel: "email", ok: true },
        { channel: "webhook", ok: true },
      ],
    });
    const shown = await t.req(r.headers.get("location") ?? "", { cookie });
    assert.match(shown.text, /Test alert \(audit #\d+\): email sent, webhook sent\./);
    assert.equal((await t.req("/admin/alerts/test", { cookie })).status, 405);
  });

  it("serves the chart styles from the stylesheet (no inline styles needed)", async () => {
    const { t } = await start();
    const page = await t.req("/admin");
    const css = /href="(\/admin\/assets\/admin\.css\?v=[^"]+)"/.exec(page.text)?.[1] ?? "";
    const r = await t.req(css);
    assert.equal(r.status, 200);
    for (const sel of [
      ".tchart .ln",
      ".tchart .bar",
      '.segmented a[aria-current="true"]',
      ".dl-cards",
      ".save-bar",
      ".filter-sheet",
      ".legend .key",
      ".ccred",
    ])
      assert.ok(r.text.includes(sel), sel);
  });
});
