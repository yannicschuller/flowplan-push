import nodemailer from "nodemailer";
import type { AlertChannelsConfig } from "./config.ts";
import type { Logger } from "./log.ts";
import type { WebhookFormat } from "./settings.ts";

/**
 * Alert delivery: e-mail over SMTP (nodemailer) and a webhook (plain JSON,
 * Discord or ntfy). Destinations and credentials come from the environment
 * only (README "Alerts"); messages carry aggregate numbers and instance
 * origins at most, never device data, tokens or IP addresses.
 */

export interface AlertMessage {
  event: "firing" | "resolved" | "test";
  /** Problem key, e.g. "provider:apns", "error_rate". */
  key: string;
  severity: "critical" | "warning" | "info";
  title: string;
  text: string;
  /** Unix ms. */
  at: number;
}

export interface ChannelResult {
  channel: "email" | "webhook";
  ok: boolean;
  /** Short error code on failure (never a message that could contain a secret). */
  error?: string;
}

/** The part of a nodemailer transport the notifier uses (tests inject a fake). */
export interface MailTransport {
  sendMail(mail: { from: string; to: string[]; subject: string; text: string }): Promise<unknown>;
}

export interface NotifierOptions {
  /** Replaces the SMTP transport (tests). */
  transport?: MailTransport;
  fetch?: typeof fetch;
  logger: Logger;
  /** Public URL of the relay, for links in the messages. */
  publicUrl: string;
}

const WEBHOOK_TIMEOUT_MS = 10_000;

function errorCode(e: unknown): string {
  if (e && typeof e === "object") {
    const o = e as { code?: unknown; name?: unknown; cause?: { code?: unknown } };
    if (typeof o.code === "string") return o.code.slice(0, 40);
    if (o.cause && typeof o.cause.code === "string") return o.cause.code.slice(0, 40);
    if (typeof o.name === "string") return o.name.slice(0, 40);
  }
  return "error";
}

/** ASCII-only header value (ntfy reads Title from a header). */
function headerSafe(s: string): string {
  return s
    .normalize("NFKD")
    .replace(/[^\x20-\x7e]/g, "")
    .slice(0, 200);
}

const EVENT_WORD: Record<AlertMessage["event"], string> = {
  firing: "ALERT",
  resolved: "RESOLVED",
  test: "TEST",
};

export function subjectOf(m: AlertMessage): string {
  return `[Flowplan push relay] ${EVENT_WORD[m.event]}: ${m.title}`;
}

export function bodyOf(m: AlertMessage, publicUrl: string): string {
  return [
    m.text,
    "",
    `Problem: ${m.key} · severity: ${m.severity} · ${new Date(m.at).toISOString()}`,
    `Dashboard: ${publicUrl}/admin`,
    `Alert settings: ${publicUrl}/admin/alerts`,
  ].join("\n");
}

/** Webhook request for the configured format. */
export function webhookRequest(
  m: AlertMessage,
  format: WebhookFormat,
  publicUrl: string,
): { headers: Record<string, string>; body: string } {
  if (format === "discord") {
    const color =
      m.event === "resolved"
        ? 0x3f9d5b
        : m.event === "test"
          ? 0x3b3fd8
          : m.severity === "critical"
            ? 0xc43a3a
            : 0xe0a000;
    return {
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        username: "Flowplan push relay",
        allowed_mentions: { parse: [] },
        embeds: [
          {
            title: `${EVENT_WORD[m.event]}: ${m.title}`.slice(0, 256),
            description: `${m.text}\n\n${publicUrl}/admin`.slice(0, 4000),
            color,
            timestamp: new Date(m.at).toISOString(),
            footer: { text: m.key },
          },
        ],
      }),
    };
  }
  if (format === "ntfy") {
    const priority = m.event === "firing" ? (m.severity === "critical" ? "5" : "4") : "3";
    const tags =
      m.event === "resolved"
        ? "white_check_mark"
        : m.event === "test"
          ? "test_tube"
          : "rotating_light";
    return {
      headers: {
        "content-type": "text/plain; charset=utf-8",
        title: headerSafe(`${EVENT_WORD[m.event]}: ${m.title}`),
        priority,
        tags,
        click: `${publicUrl}/admin`,
      },
      body: m.text,
    };
  }
  return {
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      source: "flowplan-push",
      relay: publicUrl,
      event: m.event,
      key: m.key,
      severity: m.severity,
      title: m.title,
      text: m.text,
      at: new Date(m.at).toISOString(),
    }),
  };
}

export class Notifier {
  readonly config: AlertChannelsConfig;
  private readonly opts: NotifierOptions;
  private transport: MailTransport | null = null;

  constructor(config: AlertChannelsConfig, opts: NotifierOptions) {
    this.config = config;
    this.opts = opts;
  }

  get emailConfigured(): boolean {
    return this.config.email !== null;
  }

  get webhookConfigured(): boolean {
    return this.config.webhookUrl !== null;
  }

  private mailer(): MailTransport {
    if (this.opts.transport) return this.opts.transport;
    if (!this.transport) {
      const e = this.config.email;
      if (!e) throw new Error("e-mail not configured");
      this.transport = nodemailer.createTransport({
        host: e.host,
        port: e.port,
        secure: e.security === "tls",
        requireTLS: e.security === "starttls",
        ignoreTLS: e.security === "none",
        auth: e.user ? { user: e.user, pass: e.pass ?? "" } : undefined,
        tls: { minVersion: "TLSv1.2" },
        connectionTimeout: 10_000,
        greetingTimeout: 10_000,
        socketTimeout: 20_000,
        disableFileAccess: true,
        disableUrlAccess: true,
      });
    }
    return this.transport;
  }

  /** One plain e-mail (the report) to ALERT_EMAIL_TO; null when e-mail is not configured. Never throws. */
  async sendEmail(subject: string, text: string): Promise<ChannelResult | null> {
    const e = this.config.email;
    if (!e) return null;
    try {
      await this.mailer().sendMail({ from: e.from, to: e.to, subject, text });
      this.opts.logger.info("report sent", { channel: "email" });
      return { channel: "email", ok: true };
    } catch (err) {
      const code = errorCode(err);
      this.opts.logger.warn("report not delivered", { channel: "email", code });
      return { channel: "email", ok: false, error: code };
    }
  }

  /** Sends to every enabled and configured channel; never throws. */
  async send(
    m: AlertMessage,
    channels: { email: boolean; webhook: boolean; format: WebhookFormat },
  ): Promise<ChannelResult[]> {
    const jobs: Array<Promise<ChannelResult>> = [];
    const e = this.config.email;
    if (channels.email && e) {
      jobs.push(
        this.mailer()
          .sendMail({
            from: e.from,
            to: e.to,
            subject: subjectOf(m),
            text: bodyOf(m, this.opts.publicUrl),
          })
          .then(
            (): ChannelResult => ({ channel: "email", ok: true }),
            (err: unknown): ChannelResult => ({
              channel: "email",
              ok: false,
              error: errorCode(err),
            }),
          ),
      );
    }
    const url = this.config.webhookUrl;
    if (channels.webhook && url) {
      const req = webhookRequest(m, channels.format, this.opts.publicUrl);
      const f = this.opts.fetch ?? fetch;
      jobs.push(
        f(url, {
          method: "POST",
          headers: req.headers,
          body: req.body,
          redirect: "error",
          signal: AbortSignal.timeout(WEBHOOK_TIMEOUT_MS),
        }).then(
          async (res): Promise<ChannelResult> => {
            await res.body?.cancel().catch(() => {});
            return res.ok
              ? { channel: "webhook", ok: true }
              : { channel: "webhook", ok: false, error: `HTTP ${res.status}` };
          },
          (err: unknown): ChannelResult => ({
            channel: "webhook",
            ok: false,
            error: errorCode(err),
          }),
        ),
      );
    }
    const results = await Promise.all(jobs);
    for (const r of results) {
      if (r.ok)
        this.opts.logger.info("alert sent", { channel: r.channel, problem: m.key, event: m.event });
      else
        this.opts.logger.warn("alert not delivered", {
          channel: r.channel,
          problem: m.key,
          event: m.event,
          code: r.error,
        });
    }
    return results;
  }
}
