import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import net from "node:net";
import { describe, it } from "node:test";
import { AlertEngine, evaluateRules } from "../src/alerts.ts";
import { ConfigError, parseAlertChannels } from "../src/config.ts";
import { StorageCipher } from "../src/crypto/storage.ts";
import { Store } from "../src/db.ts";
import { silentLogger } from "../src/log.ts";
import { type AlertMessage, Notifier, webhookRequest } from "../src/notify.ts";
import {
  ALERT_DEFAULTS,
  getAlertSettings,
  getNotableSettings,
  NOTABLE_DEFAULTS,
  parseAlertForm,
  parseNotableForm,
  SettingsError,
  saveAlertSettings,
} from "../src/settings.ts";
import { StatsCollector } from "../src/stats.ts";
import { randomKey } from "./helpers.ts";

const A = "https://a.example.com";

function setup(channels: Partial<ConstructorParameters<typeof Notifier>[0]> = {}) {
  let now = Date.UTC(2026, 10, 1, 10, 0, 0);
  const store = new Store(":memory:", new StorageCipher(randomKey()), () => Math.floor(now / 1000));
  const stats = new StatsCollector(store, {
    apns: true,
    fcm: true,
    now: () => now,
    autoFlush: false,
  });
  const mails: Array<{ subject: string; text: string; to: string[] }> = [];
  const hooks: Array<{ url: string; body: string; headers: Record<string, string> }> = [];
  let failMail = false;
  const notifier = new Notifier(
    {
      email: {
        host: "smtp.example.com",
        port: 587,
        security: "starttls",
        user: null,
        pass: null,
        from: "relay@example.com",
        to: ["ops@example.com"],
      },
      webhookUrl: "https://hooks.example.com/secret-token",
      ...channels,
    },
    {
      logger: silentLogger,
      publicUrl: "https://push.example.com",
      transport: {
        async sendMail(m) {
          if (failMail) throw Object.assign(new Error("boom with password=xyz"), { code: "EAUTH" });
          mails.push(m);
          return {};
        },
      },
      fetch: (async (url: string | URL | Request, init?: RequestInit) => {
        hooks.push({
          url: String(url),
          body: String(init?.body),
          headers: init?.headers as Record<string, string>,
        });
        return new Response("ok");
      }) as typeof fetch,
    },
  );
  const engine = new AlertEngine(store, stats, notifier, silentLogger, () => now);
  return {
    store,
    stats,
    engine,
    notifier,
    mails,
    hooks,
    advance(ms: number) {
      now += ms;
    },
    failMail(v: boolean) {
      failMail = v;
    },
  };
}

describe("alert rules", () => {
  it("fire on a provider error streak, the error rate, credential errors and auth failures", () => {
    const s = setup();
    const active = () =>
      evaluateRules(s.stats, ALERT_DEFAULTS)
        .filter((p) => p.active)
        .map((p) => p.key);
    assert.deepEqual(active(), []);

    for (let i = 0; i < 10; i++)
      s.stats.message({ instance: A, platform: "ios", status: "error", reason: "network" });
    assert.deepEqual(active(), ["provider:apns"], "10 messages are below the error-rate minimum");
    for (let i = 0; i < 10; i++)
      s.stats.message({ instance: A, platform: "android", status: "error" });
    assert.deepEqual(active(), ["provider:apns", "provider:fcm", "error_rate"]);
    s.stats.message({ instance: A, platform: "android", status: "ok" });
    s.stats.message({ instance: A, platform: "ios", status: "ok" });
    assert.ok(!active().includes("provider:apns"), "a success ends the streak");
    for (let i = 0; i < 200; i++) s.stats.message({ instance: A, platform: "ios", status: "ok" });
    assert.deepEqual(active(), [], "20 of 222 is below 10%");

    s.stats.message({
      instance: A,
      platform: "android",
      status: "error",
      reason: "UNAUTHENTICATED",
    });
    assert.deepEqual(active(), ["credentials:fcm"]);
    s.stats.message({ instance: A, platform: "ios", status: "error", reason: "network" });
    assert.ok(!active().includes("credentials:apns"), "network errors are not credential errors");

    for (let i = 0; i < 200; i++)
      s.stats.authFailure({ reason: "invalid_signature", instance: null, ip: "203.0.113.9" });
    assert.ok(active().includes("auth_failures"));
    // Disabled rules never fire.
    const off = evaluateRules(s.stats, {
      ...ALERT_DEFAULTS,
      authEnabled: false,
      credentialsEnabled: false,
    }).filter((p) => p.active);
    assert.deepEqual(off, []);
    // Windows: after 16 minutes the credential error has left the 15-minute window.
    s.advance(16 * 60_000);
    assert.ok(!active().includes("credentials:fcm"));
  });

  it("needs the minimum volume for the error rate", () => {
    const s = setup();
    for (let i = 0; i < 5; i++) s.stats.message({ instance: A, platform: "ios", status: "error" });
    s.stats.message({ instance: A, platform: "ios", status: "ok" }); // streak reset
    const p = evaluateRules(s.stats, ALERT_DEFAULTS).find((x) => x.key === "error_rate");
    assert.equal(p?.active, false);
    const q = evaluateRules(s.stats, { ...ALERT_DEFAULTS, errorRateMinMessages: 5 }).find(
      (x) => x.key === "error_rate",
    );
    assert.equal(q?.active, true);
    assert.equal(q?.value, "83% of 6");
  });

  it("only counts a provider streak when the provider is configured", () => {
    const s = setup();
    s.stats.providers.fcm.configured = false;
    for (let i = 0; i < 20; i++)
      s.stats.message({ instance: A, platform: "android", status: "error" });
    const p = evaluateRules(s.stats, ALERT_DEFAULTS).find((x) => x.key === "provider:fcm");
    assert.equal(p?.active, false);
  });
});

describe("alert engine", () => {
  const breakApns = (s: ReturnType<typeof setup>) => {
    for (let i = 0; i < 10; i++)
      s.stats.message({ instance: A, platform: "ios", status: "error", reason: "network" });
  };
  const healApns = (s: ReturnType<typeof setup>) =>
    s.stats.message({ instance: A, platform: "ios", status: "ok" });

  it("alerts once per problem, sends 'resolved', and respects the cooldown", async () => {
    const s = setup();
    saveAlertSettings(s.store, { ...ALERT_DEFAULTS, errorRateEnabled: false });
    breakApns(s);
    await s.engine.tick();
    assert.equal(s.mails.length, 1);
    assert.equal(s.hooks.length, 1);
    assert.match(
      s.mails[0]?.subject ?? "",
      /^\[Flowplan push relay\] ALERT: APNs \(iOS\) is failing$/,
    );
    assert.match(s.mails[0]?.text ?? "", /10 deliveries through APNs \(iOS\) failed in a row/);
    assert.deepEqual(s.mails[0]?.to, ["ops@example.com"]);
    const st = s.engine.states().find((x) => x.key === "provider:apns");
    assert.equal(st?.active, true);
    assert.equal(st?.notified, true);

    // Still broken: no repeat.
    breakApns(s);
    s.advance(60_000);
    await s.engine.tick();
    assert.equal(s.mails.length, 1);

    // Recovers: one resolved message.
    healApns(s);
    s.advance(60_000);
    await s.engine.tick();
    assert.equal(s.mails.length, 2);
    assert.match(s.mails[1]?.subject ?? "", /RESOLVED: APNs \(iOS\) recovered/);
    assert.match(s.mails[1]?.text ?? "", /Resolved after 2 min/);
    const json = JSON.parse(s.hooks[1]?.body ?? "{}");
    assert.equal(json.event, "resolved");
    assert.equal(json.key, "provider:apns");

    // Breaks again within the cooldown: recorded, but no message, and no resolved later.
    breakApns(s);
    s.advance(60_000);
    await s.engine.tick();
    assert.equal(s.mails.length, 2);
    assert.equal(s.engine.states().find((x) => x.key === "provider:apns")?.active, true);
    healApns(s);
    s.advance(60_000);
    await s.engine.tick();
    assert.equal(s.mails.length, 2);

    // After the cooldown it alerts again.
    s.advance(61 * 60_000);
    breakApns(s);
    await s.engine.tick();
    assert.equal(s.mails.length, 3);
  });

  it("keeps its state across restarts (no repeated alert)", async () => {
    const s = setup();
    breakApns(s);
    await s.engine.tick();
    const n = s.mails.length;
    const again = new AlertEngine(s.store, s.stats, s.notifier, silentLogger, () => Date.now());
    await again.tick();
    assert.equal(s.mails.length, n);
  });

  it("uses only the switched-on channels and the configured webhook format", async () => {
    const s = setup();
    saveAlertSettings(s.store, {
      ...ALERT_DEFAULTS,
      emailEnabled: false,
      webhookFormat: "ntfy",
      errorRateEnabled: false,
    });
    breakApns(s);
    await s.engine.tick();
    assert.equal(s.mails.length, 0);
    assert.equal(s.hooks.length, 1);
    assert.equal(s.hooks[0]?.headers.priority, "5");
    assert.equal(s.hooks[0]?.headers.title, "ALERT: APNs (iOS) is failing");
    assert.match(s.hooks[0]?.body ?? "", /failed in a row/);
  });

  it("does not mark a problem notified when every channel failed", async () => {
    const s = setup({ webhookUrl: null });
    s.failMail(true);
    breakApns(s);
    await s.engine.tick();
    const st = s.engine.states().find((x) => x.key === "provider:apns");
    assert.equal(st?.active, true);
    assert.equal(st?.notified, false);
    assert.equal(st?.lastSentAt, null);
  });

  it("sends a test alert to every configured channel and reports failures by code only", async () => {
    const s = setup();
    s.failMail(true);
    const r = await s.engine.sendTest("admin@example.com");
    assert.deepEqual(r, [
      { channel: "email", ok: false, error: "EAUTH" },
      { channel: "webhook", ok: true },
    ]);
    assert.doesNotMatch(JSON.stringify(r), /password/);
    assert.equal(JSON.parse(s.hooks[0]?.body ?? "{}").event, "test");
  });
});

describe("alert channels", () => {
  const msg: AlertMessage = {
    event: "firing",
    key: "error_rate",
    severity: "warning",
    title: "High error rate",
    text: "12% of all messages failed.",
    at: Date.UTC(2026, 10, 1),
  };

  it("formats JSON, Discord and ntfy webhooks", () => {
    const j = webhookRequest(msg, "json", "https://push.example.com");
    assert.deepEqual(JSON.parse(j.body), {
      source: "flowplan-push",
      relay: "https://push.example.com",
      event: "firing",
      key: "error_rate",
      severity: "warning",
      title: "High error rate",
      text: "12% of all messages failed.",
      at: "2026-11-01T00:00:00.000Z",
    });
    const d = JSON.parse(webhookRequest(msg, "discord", "https://push.example.com").body);
    assert.equal(d.embeds[0].title, "ALERT: High error rate");
    assert.deepEqual(d.allowed_mentions, { parse: [] }, "no pings from alert text");
    const n = webhookRequest(
      { ...msg, event: "resolved", title: "Ärger – gelöst" },
      "ntfy",
      "https://push.example.com",
    );
    assert.equal(n.headers.title, "RESOLVED: Arger  gelost", "ASCII-only header");
    assert.equal(n.headers.priority, "3");
    assert.equal(n.body, msg.text);
  });

  it("posts to a real (local) webhook and reports HTTP errors", async () => {
    const got: Array<{ ct: string | undefined; body: string }> = [];
    let status = 204;
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        got.push({ ct: req.headers["content-type"], body: Buffer.concat(chunks).toString() });
        res.writeHead(status);
        res.end();
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/hook`;
    try {
      const n = new Notifier(
        { email: null, webhookUrl: url },
        { logger: silentLogger, publicUrl: "https://push.example.com" },
      );
      const ch = { email: true, webhook: true, format: "discord" as const };
      assert.deepEqual(await n.send(msg, ch), [{ channel: "webhook", ok: true }]);
      assert.equal(got[0]?.ct, "application/json");
      status = 500;
      assert.deepEqual(await n.send(msg, ch), [
        { channel: "webhook", ok: false, error: "HTTP 500" },
      ]);
    } finally {
      server.close();
    }
    const down = new Notifier(
      { email: null, webhookUrl: url },
      { logger: silentLogger, publicUrl: "https://push.example.com" },
    );
    const r = await down.send(msg, { email: false, webhook: true, format: "json" });
    assert.equal(r[0]?.ok, false);
    assert.ok(r[0]?.error && !r[0].error.includes("127.0.0.1"), "no URL in the error");
  });

  it("sends e-mail through nodemailer to a (local) SMTP server", async () => {
    const lines: string[] = [];
    const server = net.createServer((sock) => {
      let data = false;
      let buf = "";
      sock.write("220 mock ESMTP\r\n");
      sock.on("data", (c: Buffer) => {
        buf += c.toString();
        let i = buf.indexOf("\r\n");
        while (i >= 0) {
          const line = buf.slice(0, i);
          buf = buf.slice(i + 2);
          lines.push(line);
          if (data) {
            if (line === ".") {
              data = false;
              sock.write("250 queued\r\n");
            }
          } else if (/^(EHLO|HELO)/i.test(line)) sock.write("250 mock\r\n");
          else if (/^DATA/i.test(line)) {
            data = true;
            sock.write("354 go\r\n");
          } else if (/^QUIT/i.test(line)) sock.end("221 bye\r\n");
          else sock.write("250 ok\r\n");
          i = buf.indexOf("\r\n");
        }
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    try {
      const port = (server.address() as AddressInfo).port;
      const n = new Notifier(
        {
          email: {
            host: "127.0.0.1",
            port,
            security: "none",
            user: null,
            pass: null,
            from: "Relay <relay@example.com>",
            to: ["ops@example.com", "oncall@example.com"],
          },
          webhookUrl: null,
        },
        { logger: silentLogger, publicUrl: "https://push.example.com" },
      );
      const r = await n.send(msg, { email: true, webhook: true, format: "json" });
      assert.deepEqual(r, [{ channel: "email", ok: true }]);
      assert.ok(lines.includes("MAIL FROM:<relay@example.com>"));
      assert.ok(lines.includes("RCPT TO:<ops@example.com>"));
      assert.ok(lines.includes("RCPT TO:<oncall@example.com>"));
      assert.ok(lines.some((l) => l === "Subject: [Flowplan push relay] ALERT: High error rate"));
      assert.ok(lines.some((l) => l.includes("12% of all messages failed.")));
    } finally {
      server.close();
    }
  });
});

describe("alert configuration", () => {
  const smtp = {
    SMTP_HOST: "smtp.example.com",
    SMTP_FROM: "Relay <relay@example.com>",
    ALERT_EMAIL_TO: "ops@example.com, oncall@example.com",
  };

  it("is off without variables, and reads SMTP and the webhook", () => {
    assert.deepEqual(parseAlertChannels({}), { email: null, webhookUrl: null });
    const c = parseAlertChannels({
      ...smtp,
      SMTP_USER: "relay",
      SMTP_PASS: "pw",
      ALERT_WEBHOOK_URL: "https://ntfy.example.com/topic",
    });
    assert.deepEqual(c.email, {
      host: "smtp.example.com",
      port: 587,
      security: "starttls",
      user: "relay",
      pass: "pw",
      from: "Relay <relay@example.com>",
      to: ["ops@example.com", "oncall@example.com"],
    });
    assert.equal(c.webhookUrl, "https://ntfy.example.com/topic");
    assert.equal(parseAlertChannels({ ...smtp, SMTP_SECURE: "true" }).email?.port, 465);
    assert.equal(parseAlertChannels({ ...smtp, SMTP_SECURE: "none" }).email?.security, "none");
    assert.equal(parseAlertChannels({ ...smtp, SMTP_PORT: "2525" }).email?.port, 2525);
  });

  it("refuses incomplete or unsafe settings", () => {
    const bad: Array<Record<string, string>> = [
      { ALERT_EMAIL_TO: "ops@example.com" },
      { SMTP_FROM: "relay@example.com" },
      { ...smtp, ALERT_EMAIL_TO: "" },
      { ...smtp, ALERT_EMAIL_TO: "not-an-address" },
      { ...smtp, SMTP_FROM: "nobody" },
      { ...smtp, SMTP_FROM: "a@b.c\r\nBcc: x@y.z" },
      { ...smtp, SMTP_USER: "relay" },
      { ...smtp, SMTP_SECURE: "maybe" },
      { ...smtp, SMTP_SECURE: "none", SMTP_USER: "u", SMTP_PASS: "p" },
      { ...smtp, SMTP_PORT: "99999" },
      { ...smtp, SMTP_HOST: "smtp.example.com/x" },
      { ALERT_WEBHOOK_URL: "ftp://example.com" },
      { ALERT_WEBHOOK_URL: "not a url" },
    ];
    for (const env of bad)
      assert.throws(() => parseAlertChannels(env), ConfigError, JSON.stringify(env));
  });
});

describe("alert and notable settings", () => {
  const form = (o: Record<string, string>) => new URLSearchParams(o);
  const alertForm = (over: Record<string, string> = {}) => {
    const f: Record<string, string> = {};
    for (const [k, v] of Object.entries(ALERT_DEFAULTS)) {
      if (typeof v === "boolean") {
        if (v) f[k] = "on";
      } else f[k] = String(v);
    }
    return form({ ...f, ...over });
  };

  it("validates the form: numbers within bounds, known formats, checkboxes", () => {
    const store = new Store(":memory:", new StorageCipher(randomKey()));
    const ok = parseAlertForm(store, alertForm({ errorRatePct: "25", webhookFormat: "discord" }));
    assert.equal(ok.next.errorRatePct, 25);
    assert.deepEqual(ok.changes, { errorRatePct: [10, 25], webhookFormat: ["json", "discord"] });
    const unchecked = alertForm();
    unchecked.delete("authEnabled");
    assert.equal(parseAlertForm(store, unchecked).next.authEnabled, false);
    const invalid: Array<Record<string, string>> = [
      { errorRatePct: "0" },
      { errorRatePct: "101" },
      { errorRatePct: "-5" },
      { errorRatePct: "1e3" },
      { errorRateMinutes: "121" },
      { cooldownMinutes: "2" },
      { providerErrorStreak: "2.5" },
      { webhookFormat: "slack" },
      { authFailures: "" },
    ];
    for (const over of invalid) {
      assert.throws(
        () => parseAlertForm(store, alertForm(over)),
        SettingsError,
        JSON.stringify(over),
      );
    }
    const n = parseNotableForm(
      store,
      form({
        errorRatePct: "30",
        errorMinMessages: "10",
        jumpFactor: "2.5",
        jumpMinMessages: "5",
        silentDays: "7",
      }),
    );
    assert.equal(n.next.jumpFactor, 2.5);
    assert.throws(
      () => parseNotableForm(store, form({ ...NOTABLE_DEFAULTS, silentDays: "30" } as never)),
      SettingsError,
    );
  });

  it("falls back to the defaults for unreadable or out-of-range stored values", () => {
    const store = new Store(":memory:", new StorageCipher(randomKey()));
    assert.deepEqual(getAlertSettings(store), ALERT_DEFAULTS);
    store.setSetting("alert_settings", "{not json");
    assert.deepEqual(getAlertSettings(store), ALERT_DEFAULTS);
    store.setSetting(
      "alert_settings",
      JSON.stringify({ errorRatePct: 500, authFailures: 5, x: 1 }),
    );
    assert.deepEqual(getAlertSettings(store), { ...ALERT_DEFAULTS, authFailures: 5 });
    store.setSetting("notable_settings", JSON.stringify({ silentDays: 10 }));
    assert.deepEqual(getNotableSettings(store), { ...NOTABLE_DEFAULTS, silentDays: 10 });
  });
});
