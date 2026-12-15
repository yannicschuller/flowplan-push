import { createHmac, randomBytes } from "node:crypto";
import type { IncomingMessage } from "node:http";
import { parseRange } from "../analytics.ts";
import type { AdminConfig } from "../config.ts";
import { safeEqual } from "../crypto/encoding.ts";
import type { Logger } from "../log.ts";
import { cidrMatcher, rateLimitKeyForIp } from "../net/ip.ts";
import { canonicalOrigin } from "../net/origin.ts";
import type { CredentialCheck } from "../push/types.ts";
import { TokenBucketLimiter } from "../ratelimit.ts";
import type { HttpResult } from "../relay.ts";
import {
  getAlertSettings,
  NOTABLE_PREFIX,
  parseAlertForm,
  parseNotableForm,
  SettingsError,
  saveAlertSettings,
  saveNotableSettings,
} from "../settings.ts";
import {
  ActionError,
  type Actor,
  type AdminActions,
  type AuditEntry,
  type AuditFilter,
  cleanReason,
  parseDuration,
  parseIpRange,
  parseNetworkPrefix,
  parseOrigin,
} from "./actions.ts";
import { ASSET_PREFIX, serveAsset } from "./assets.ts";
import { authorize } from "./authz.ts";
import { newAuthRequestSecrets, type OidcClient, OidcError } from "./oidc.ts";
import {
  type AdminSession,
  type AdminSessions,
  clearCookie,
  LOGIN_COOKIE,
  loginCookie,
  readCookie,
  SESSION_COOKIE,
  sessionCookie,
} from "./sessions.ts";
import {
  buildAlertsView,
  buildDelivery,
  buildInstanceDetail,
  buildInstanceHistory,
  buildInstanceList,
  buildProtection,
  buildSummary,
  type DashboardDeps,
  INSTANCE_SORTS,
  INSTANCE_STATUS_FILTERS,
  type InstanceFilter,
  stateOf,
} from "./summary.ts";
import {
  type ActionField,
  AUDIT_PERIODS,
  actionFormPage,
  alertsPage,
  auditPage,
  type ConfirmView,
  confirmPage,
  continuePage,
  DELIVERY_TABS,
  type DeliveryTab,
  deliveryPage,
  deniedPage,
  instancePage,
  instancesPage,
  loginPage,
  messagePage,
  overviewPage,
  PROTECTION_TABS,
  type ProtectionTab,
  protectionPage,
  type Shell,
} from "./views.ts";

/**
 * /admin: OIDC-protected operator dashboard. Disabled (404) unless
 * ADMIN_OIDC_ISSUER and at least one admin rule are configured.
 *
 * Protection layers, in order:
 *   1. optional IP allow list (ADMIN_ALLOWED_IPS) → 404 for everyone else
 *   2. login/callback rate limit per IP
 *   3. server-side session (cookie __Host-fp_admin: Secure, HttpOnly, SameSite=Strict)
 *   4. every POST: exact Origin match, Sec-Fetch-Site same-origin (if sent),
 *      form content type, per-session CSRF token
 *   5. actions: two steps (review → confirm) with an HMAC-bound confirmation
 *      token (5 min), reason required, append-only audit log
 * Responses: strict CSP (self only, no inline code), DENY framing, no-store.
 */

export interface AdminHandlerDeps {
  config: AdminConfig;
  oidc: OidcClient;
  sessions: AdminSessions;
  actions: AdminActions;
  dashboard: DashboardDeps;
  logger: Logger;
  /** Login attempts per IP (default: burst 10, refill 10 per 10 minutes). */
  loginLimiter?: TokenBucketLimiter;
}

const MAX_FORM_BYTES = 8 * 1024;

/**
 * "same-origin" instead of the relay's usual "no-referrer": with no-referrer,
 * browsers send `Origin: null` on same-origin form POSTs, which would defeat
 * the exact Origin check. same-origin still sends no referrer to any other
 * origin (identity provider, links), so nothing leaks.
 */
const ADMIN_REFERRER_POLICY = "same-origin";
const CONFIRM_TTL_SECONDS = 300;

class Reject extends Error {
  readonly result: HttpResult;
  constructor(result: HttpResult) {
    super("reject");
    this.result = result;
  }
}

function readForm(req: IncomingMessage): Promise<URLSearchParams> {
  return new Promise((resolve, reject) => {
    const ctype = String(req.headers["content-type"] ?? "").toLowerCase();
    if (!/^application\/x-www-form-urlencoded\s*(;\s*charset=utf-8\s*)?$/.test(ctype)) {
      reject(new Reject({ status: 415, body: { error: "unsupported_media_type" } }));
      return;
    }
    const declared = req.headers["content-length"];
    if (declared !== undefined && (!/^\d+$/.test(declared) || Number(declared) > MAX_FORM_BYTES)) {
      reject(new Reject({ status: 413, body: { error: "payload_too_large" } }));
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let done = false;
    req.on("data", (c: Buffer) => {
      if (done) return;
      size += c.length;
      if (size > MAX_FORM_BYTES) {
        done = true;
        reject(new Reject({ status: 413, body: { error: "payload_too_large" } }));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      if (done) return;
      done = true;
      resolve(new URLSearchParams(Buffer.concat(chunks).toString("utf8")));
    });
    req.on("error", () => {
      if (done) return;
      done = true;
      reject(new Reject({ status: 400, body: { error: "bad_request" } }));
    });
  });
}

interface ActionSpec {
  title: string;
  danger: boolean;
  /** Inputs of the focused form (GET /admin/act). */
  fields: ActionField[];
  /** Validates the posted form; returns the normalised fields shown and signed. */
  validate(f: URLSearchParams): Record<string, string>;
  describe(v: Record<string, string>): { description: string; consequences: string[] };
  run(a: AdminActions, actor: Actor, v: Record<string, string>): { id: number; text: string };
}

const req = (r: string | null): string => {
  if (!r) throw new ActionError("a reason is required");
  return r;
};

export const ACTIONS: Record<string, ActionSpec> = {
  block_instance: {
    title: "Block instance",
    danger: true,
    fields: ["origin", "duration", "reason"],
    validate: (f) => {
      const origin = parseOrigin(f.get("origin") ?? undefined);
      const duration = f.get("duration") ?? "permanent";
      parseDuration(duration, true);
      return { origin, duration, reason: req(cleanReason(f.get("reason"), true)) };
    },
    describe: (v) => ({
      description: `Block ${v.origin} ${v.duration === "permanent" ? "until it is unblocked" : `for ${v.duration}`}.`,
      consequences: [
        "Its send requests get 403 instance_blocked immediately.",
        "Apps can no longer register for it.",
        "Existing registrations are kept, so unblocking restores delivery.",
      ],
    }),
    run: (a, actor, v) => ({
      id: a.blockInstance(
        actor,
        v.origin as string,
        v.reason ?? null,
        parseDuration(v.duration, true),
      ),
      text: `blocked ${v.origin}`,
    }),
  },
  unblock_instance: {
    title: "Unblock instance",
    danger: false,
    fields: ["origin", "reason"],
    validate: (f) => ({
      origin: parseOrigin(f.get("origin") ?? undefined),
      reason: req(cleanReason(f.get("reason"), true)),
    }),
    describe: (v) => ({
      description: `Remove the block of ${v.origin}.`,
      consequences: ["Sends and registrations are accepted again."],
    }),
    run: (a, actor, v) => {
      const r = a.unblockInstance(actor, v.origin as string, v.reason ?? null);
      return {
        id: r.auditId,
        text: r.was ? `unblocked ${v.origin}` : `${v.origin} was not blocked`,
      };
    },
  },
  delete_instance: {
    title: "Delete all registrations",
    danger: true,
    fields: ["origin", "reason"],
    validate: (f) => ({
      origin: parseOrigin(f.get("origin") ?? undefined),
      reason: req(cleanReason(f.get("reason"), true)),
    }),
    describe: (v) => ({
      description: `Delete every device registration of ${v.origin}.`,
      consequences: [
        "Its relay tokens stop working at once (sends answer forbidden).",
        "This cannot be undone; apps re-register by themselves later unless the instance is blocked.",
      ],
    }),
    run: (a, actor, v) => {
      const r = a.deleteInstance(actor, v.origin as string, v.reason ?? null);
      return { id: r.auditId, text: `deleted ${r.deleted} registrations of ${v.origin}` };
    },
  },
  block_ip: {
    title: "Block IP range for registrations",
    danger: true,
    fields: ["cidr", "durationTemp", "reason"],
    validate: (f) => {
      const cidr = parseIpRange(f.get("cidr") ?? undefined);
      const duration = f.get("duration") ?? "24h";
      parseDuration(duration, false);
      return { cidr, duration, reason: req(cleanReason(f.get("reason"), true)) };
    },
    describe: (v) => ({
      description: `Refuse new registrations from ${v.cidr} for ${v.duration}.`,
      consequences: [
        "Registrations from this range get 403 ip_blocked.",
        "Sends are not affected (instances authenticate with signatures).",
        "The block expires automatically.",
      ],
    }),
    run: (a, actor, v) => ({
      id: a.blockIp(
        actor,
        v.cidr as string,
        v.reason ?? null,
        parseDuration(v.duration, false) as number,
      ),
      text: `blocked ${v.cidr} for registrations`,
    }),
  },
  unblock_ip: {
    title: "Unblock IP range",
    danger: false,
    fields: ["cidr", "reason"],
    validate: (f) => ({
      cidr: parseIpRange(f.get("cidr") ?? undefined),
      reason: req(cleanReason(f.get("reason"), true)),
    }),
    describe: (v) => ({
      description: `Remove the registration block of ${v.cidr}.`,
      consequences: ["Registrations from this range are accepted again."],
    }),
    run: (a, actor, v) => {
      const r = a.unblockIp(actor, v.cidr as string, v.reason ?? null);
      return { id: r.auditId, text: r.was ? `unblocked ${v.cidr}` : `${v.cidr} was not blocked` };
    },
  },
  block_prefix: {
    title: "Block network for registrations",
    danger: true,
    fields: ["cidr", "durationTemp", "reason"],
    validate: (f) => {
      const cidr = parseNetworkPrefix(f.get("cidr") ?? undefined);
      const duration = f.get("duration") ?? "24h";
      parseDuration(duration, false);
      return { cidr, duration, reason: req(cleanReason(f.get("reason"), true)) };
    },
    describe: (v) => ({
      description: `Refuse new registrations from the network ${v.cidr ?? "(an IPv4 /24 or IPv6 /48)"} for ${v.duration ?? "a while"}.`,
      consequences: [
        "Registrations from this network get 403 ip_blocked; it is listed under Blocked IP ranges.",
        "Only this /24 (IPv4) or /48 (IPv6): never a wider range.",
        "Sends are not affected (instances authenticate with signatures). The block expires automatically.",
      ],
    }),
    run: (a, actor, v) => ({
      id: a.blockIp(
        actor,
        v.cidr as string,
        v.reason ?? null,
        parseDuration(v.duration, false) as number,
        { via: "network" },
      ),
      text: `blocked network ${v.cidr} for registrations`,
    }),
  },
  pause_sending: {
    title: "Pause all sending",
    danger: true,
    fields: ["reason"],
    validate: (f) => ({ reason: req(cleanReason(f.get("reason"), true)) }),
    describe: () => ({
      description: "Emergency stop: the relay refuses every send request.",
      consequences: [
        "POST /v1/send answers 503 relay_paused with Retry-After: 300 for every instance.",
        "Notifications sent while paused are not delivered (instances may retry later).",
        "Registrations keep working. The pause survives restarts until you resume.",
      ],
    }),
    run: (a, actor, v) => ({
      id: a.pauseSending(actor, v.reason as string),
      text: "sending paused",
    }),
  },
  resume_sending: {
    title: "Resume sending",
    danger: false,
    fields: ["reason"],
    validate: (f) => ({ reason: req(cleanReason(f.get("reason"), true)) }),
    describe: () => ({
      description: "End the emergency pause.",
      consequences: ["Send requests are processed normally again."],
    }),
    run: (a, actor, v) => {
      const r = a.resumeSending(actor, v.reason ?? null);
      return { id: r.auditId, text: r.was ? "sending resumed" : "sending was not paused" };
    },
  },
  purge_expired: {
    title: "Purge expired registrations",
    danger: false,
    fields: ["reason"],
    validate: (f) => ({ reason: req(cleanReason(f.get("reason"), true)) }),
    describe: () => ({
      description: "Delete registrations whose 180-day lifetime has ended, and expired blocks.",
      consequences: ["Only expired data is removed. This also runs every hour automatically."],
    }),
    run: (a, actor, v) => {
      const r = a.purgeExpired(actor, v.reason ?? null);
      return { id: r.auditId, text: `purged ${r.purged} expired registrations` };
    },
  },
};

type PageHandler = (this: AdminHandler, s: AdminSession, url: URL) => HttpResult;

/** GET pages of a signed-in administrator, by path. */
const PAGES: Record<string, PageHandler> = {
  "/admin": function (s, url) {
    return this.overview(s, url);
  },
  "/admin/delivery": function (s, url) {
    return this.delivery(s, url);
  },
  "/admin/instances": function (s, url) {
    return this.instances(s, url);
  },
  "/admin/instance": function (s, url) {
    return this.instance(s, url);
  },
  "/admin/protection": function (s, url) {
    return this.protection(s, url);
  },
  "/admin/alerts": function (s, url) {
    return this.alerts(s, url);
  },
  "/admin/audit": function (s, url) {
    return this.audit(s, url);
  },
  "/admin/act": function (s, url) {
    return this.actionForm(s, url);
  },
};

/** Where an action returns to: one of the admin pages (with its query), never elsewhere. */
export function safeBack(raw: string | null | undefined): string {
  const v = (raw ?? "").trim();
  if (v.length > 600) return "/admin";
  let u: URL;
  try {
    u = new URL(v, "https://relay.invalid");
  } catch {
    return "/admin";
  }
  if (u.origin !== "https://relay.invalid" || !v.startsWith("/admin")) return "/admin";
  if (!Object.hasOwn(PAGES, u.pathname) || u.pathname === "/admin/act") return "/admin";
  for (const k of ["done", "checked", "saved", "tested", "reported"]) u.searchParams.delete(k);
  const q = u.searchParams.toString();
  return `${u.pathname}${q ? `?${q}` : ""}`;
}

/** Audit filter from the query (page and export). */
function auditFilterOf(url: URL, now: number): AuditFilter & { period?: string } {
  const q = url.searchParams;
  const period = q.get("period") ?? "";
  const f: AuditFilter & { period?: string } = {};
  const text = (q.get("q") ?? "").trim().slice(0, 100);
  if (text) f.q = text;
  const action = (q.get("action") ?? "").trim();
  if (/^[a-z_]{1,40}$/.test(action)) f.action = action;
  const actor = (q.get("actor") ?? "").trim().slice(0, 254);
  if (actor) f.actor = actor;
  const p = AUDIT_PERIODS[period];
  if (p) {
    f.period = period;
    f.since = now - p[1];
  }
  return f;
}

function csvCell(v: unknown): string {
  let t = v === null || v === undefined ? "" : typeof v === "string" ? v : JSON.stringify(v);
  // Spreadsheet formula injection: a leading =, +, -, @, tab or CR is neutralised.
  if (/^[=+\-@\t\r]/.test(t)) t = `'${t}`;
  return /[",\r\n]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t;
}

export function auditCsv(entries: AuditEntry[]): string {
  const head = ["id", "time_utc", "actor", "action", "target", "reason", "ip", "details"];
  const rows = entries.map((e) =>
    [
      e.id,
      new Date(e.at * 1000).toISOString(),
      e.actor,
      e.action,
      e.target,
      e.reason,
      e.ip,
      e.details,
    ]
      .map(csvCell)
      .join(","),
  );
  return `${[head.join(","), ...rows].join("\r\n")}\r\n`;
}

const EXPORT_LIMIT = 10_000;

export class AdminHandler {
  private readonly d: AdminHandlerDeps;
  private readonly ipAllowed: ((ip: string) => boolean) | null;
  private readonly loginLimiter: TokenBucketLimiter;

  constructor(d: AdminHandlerDeps) {
    this.d = d;
    this.ipAllowed = d.config.allowedIps ? cidrMatcher(d.config.allowedIps) : null;
    this.loginLimiter = d.loginLimiter ?? new TokenBucketLimiter(10, 10, 600_000, 10_000);
  }

  private csp(): string {
    const formAction = ["'self'"];
    const ep = this.d.oidc.cachedMetadata()?.end_session_endpoint;
    if (ep && this.d.config.rpLogout) formAction.push(new URL(ep).origin);
    return [
      "default-src 'none'",
      "script-src 'self'",
      "style-src 'self'",
      "font-src 'self'",
      "img-src 'self'",
      "connect-src 'self'",
      `form-action ${formAction.join(" ")}`,
      "frame-ancestors 'none'",
      "base-uri 'none'",
    ].join("; ");
  }

  private htmlResult(
    status: number,
    body: string,
    extra: Record<string, string | string[]> = {},
  ): HttpResult {
    return {
      status,
      body,
      headers: {
        "content-type": "text/html; charset=utf-8",
        "content-security-policy": this.csp(),
        "cache-control": "no-store",
        "referrer-policy": ADMIN_REFERRER_POLICY,
        pragma: "no-cache",
        ...extra,
      },
    };
  }

  private redirect(location: string, extra: Record<string, string | string[]> = {}): HttpResult {
    return {
      status: 303,
      headers: {
        location,
        "content-security-policy": this.csp(),
        "cache-control": "no-store",
        "referrer-policy": ADMIN_REFERRER_POLICY,
        ...extra,
      },
    };
  }

  private actor(s: AdminSession, ip: string): Actor {
    return { id: s.email ?? s.sub, sub: s.sub, ip };
  }

  private session(
    req: IncomingMessage,
    touch: boolean,
  ): { id: string | null; s: AdminSession | null } {
    const id = readCookie(req.headers.cookie, SESSION_COOKIE);
    return { id, s: this.d.sessions.get(id, touch) };
  }

  async handle(req: IncomingMessage, method: string, url: URL, ip: string): Promise<HttpResult> {
    if (this.ipAllowed && !this.ipAllowed(ip)) {
      req.resume();
      return { status: 404, body: { error: "not_found" } };
    }
    try {
      return await this.route(req, method, url, ip);
    } catch (e) {
      if (e instanceof Reject) {
        req.resume();
        return e.result;
      }
      throw e;
    }
  }

  private async route(
    req: IncomingMessage,
    method: string,
    url: URL,
    ip: string,
  ): Promise<HttpResult> {
    const path = url.pathname;
    const get = method === "GET" || method === "HEAD";
    if (get) req.resume();

    if (path.startsWith(ASSET_PREFIX) && get) {
      const asset = serveAsset(path, url.searchParams.get("v"));
      if (asset) return asset;
    }
    if (path === "/admin/login" && get) return this.login(req, ip);
    if (path === "/admin/callback" && get) return this.callback(req, url, ip);
    if (path === "/admin/logout" && method === "POST") return this.logout(req, ip);
    if (path === "/admin/action" && method === "POST") return this.action(req, ip);

    if (path === "/admin/api/summary" && get) {
      const { s } = this.session(req, false);
      if (!s) return { status: 401, body: { error: "unauthorized" } };
      return { status: 200, body: buildSummary(this.d.dashboard) };
    }
    if (path === "/admin/api/instance" && get) {
      const { s } = this.session(req, false);
      if (!s) return { status: 401, body: { error: "unauthorized" } };
      const origin = canonicalOrigin(url.searchParams.get("origin") ?? "", true);
      if (!origin) return { status: 400, body: { error: "invalid_instance" } };
      return { status: 200, body: buildInstanceDetail(this.d.dashboard, origin) };
    }

    if (path === "/admin/api/protection" && get) {
      const { s } = this.session(req, false);
      if (!s) return { status: 401, body: { error: "unauthorized" } };
      return { status: 200, body: buildProtection(this.d.dashboard) };
    }

    const page = PAGES[path === "/admin/" ? "/admin" : path];
    if (page && get) {
      const { s } = this.session(req, true);
      if (!s) {
        if (path === "/admin" || path === "/admin/")
          return this.htmlResult(200, loginPage(this.issuerHost()));
        return this.redirect("/admin");
      }
      return page.call(this, s, url);
    }
    if (path === "/admin/alerts" && method === "POST") return this.saveSettings(req, ip);
    if (path === "/admin/alerts/test" && method === "POST") return this.testAlert(req, ip);
    if (path === "/admin/alerts/report" && method === "POST") return this.reportNow(req, ip);
    if (path === "/admin/credentials/check" && method === "POST")
      return this.checkCredentials(req, ip);
    if (path === "/admin/audit/export" && get) {
      const { s } = this.session(req, true);
      if (!s) return { status: 401, body: { error: "unauthorized" } };
      return this.auditExport(s, url, ip);
    }

    req.resume();
    if (
      [
        "/admin",
        "/admin/",
        "/admin/login",
        "/admin/callback",
        "/admin/logout",
        "/admin/action",
      ].includes(path) ||
      path.startsWith("/admin/api/") ||
      Object.hasOwn(PAGES, path) ||
      [
        "/admin/alerts/test",
        "/admin/alerts/report",
        "/admin/credentials/check",
        "/admin/audit/export",
      ].includes(path)
    ) {
      return { status: 405, body: { error: "method_not_allowed" } };
    }
    return { status: 404, body: { error: "not_found" } };
  }

  private issuerHost(): string {
    try {
      return new URL(this.d.config.issuer).host;
    } catch {
      return "identity provider";
    }
  }

  private limited(ip: string): HttpResult | null {
    const r = this.loginLimiter.tryTake(rateLimitKeyForIp(ip));
    if (r.ok) return null;
    return this.htmlResult(
      429,
      messagePage(
        "Too many attempts",
        "Too many sign-in attempts from your address. Try again later.",
      ),
      { "retry-after": String(r.retryAfter) },
    );
  }

  private async login(req: IncomingMessage, ip: string): Promise<HttpResult> {
    req.resume();
    const lim = this.limited(ip);
    if (lim) return lim;
    if (this.session(req, false).s) return this.redirect("/admin");
    const sec = newAuthRequestSecrets();
    const binding = randomBytes(32).toString("base64url");
    let location: string;
    try {
      location = await this.d.oidc.authorizationUrl(sec);
    } catch (e) {
      this.d.logger.error("admin login: identity provider unavailable", {
        code: e instanceof OidcError ? e.code : "error",
      });
      return this.htmlResult(
        502,
        messagePage(
          "Identity provider unavailable",
          "The sign-in service could not be reached. Try again shortly.",
        ),
      );
    }
    this.d.sessions.saveLoginState({
      state: sec.state,
      binding,
      nonce: sec.nonce,
      verifier: sec.verifier,
    });
    return {
      status: 302,
      headers: {
        location,
        "set-cookie": loginCookie(binding),
        "cache-control": "no-store",
        "referrer-policy": ADMIN_REFERRER_POLICY,
        "content-security-policy": this.csp(),
      },
    };
  }

  private async callback(req: IncomingMessage, url: URL, ip: string): Promise<HttpResult> {
    req.resume();
    const clear = { "set-cookie": clearCookie(LOGIN_COOKIE) };
    const lim = this.limited(ip);
    if (lim) return lim;
    const q = url.searchParams;
    const fail = (status: number, title: string, msg: string) =>
      this.htmlResult(status, messagePage(title, msg, "Start again"), clear);

    const state = q.get("state");
    if (!state || state.length > 200)
      return fail(400, "Sign-in failed", "The sign-in response is incomplete.");
    const binding = readCookie(req.headers.cookie, LOGIN_COOKIE);
    const saved = this.d.sessions.consumeLoginState(state, binding);
    if (!saved) {
      this.d.logger.warn("admin login: unknown, expired or foreign state");
      return fail(
        400,
        "Sign-in expired",
        "This sign-in attempt is unknown or has expired. Please start again.",
      );
    }
    const error = q.get("error");
    if (error) {
      const code = /^[A-Za-z0-9_.-]{1,64}$/.test(error) ? error : "error";
      this.d.logger.warn("admin login: identity provider returned an error", { code });
      return fail(403, "Sign-in refused", `The identity provider refused the sign-in (${code}).`);
    }
    const code = q.get("code");
    if (!code || code.length > 2048)
      return fail(400, "Sign-in failed", "The sign-in response is incomplete.");

    let claims: Awaited<ReturnType<OidcClient["completeLogin"]>>;
    try {
      claims = await this.d.oidc.completeLogin({
        code,
        verifier: saved.verifier,
        nonce: saved.nonce,
        iss: q.get("iss"),
      });
    } catch (e) {
      const c = e instanceof OidcError ? e.code : "error";
      this.d.logger.warn("admin login failed", {
        code: c,
        detail: e instanceof OidcError ? e.message : undefined,
      });
      return fail(403, "Sign-in failed", "The identity provider's response could not be verified.");
    }
    const authz = authorize(claims, this.d.config);
    if (!authz.ok) {
      const who = typeof claims.email === "string" ? claims.email : claims.sub;
      this.d.actions.audit({ id: who, sub: claims.sub, ip }, "login_denied", null, authz.reason);
      return this.htmlResult(
        403,
        deniedPage(authz.diagnostics, this.d.config.groups.length > 0),
        clear,
      );
    }
    // Rotate: any previous session of this browser ends; the new id is fresh.
    this.d.sessions.destroy(readCookie(req.headers.cookie, SESSION_COOKIE));
    const { id, session } = this.d.sessions.create(
      { sub: claims.sub, email: authz.email, name: authz.name },
      ip,
    );
    this.d.actions.audit(this.actor(session, ip), "login", null, null, { via: authz.via });
    return this.htmlResult(200, continuePage(), {
      "set-cookie": [
        sessionCookie(id, this.d.config.sessionAbsoluteSeconds),
        clearCookie(LOGIN_COOKIE),
      ],
    });
  }

  /** Origin, fetch-metadata, content type, session and CSRF checks for every POST. */
  private async verifyPost(
    req: IncomingMessage,
  ): Promise<{ form: URLSearchParams; s: AdminSession; id: string }> {
    const origin = req.headers.origin;
    if (origin !== this.d.config.publicOrigin) {
      throw new Reject(
        this.htmlResult(403, messagePage("Request refused", "Cross-origin request refused.")),
      );
    }
    const site = req.headers["sec-fetch-site"];
    if (site !== undefined && site !== "same-origin") {
      throw new Reject(
        this.htmlResult(403, messagePage("Request refused", "Cross-site request refused.")),
      );
    }
    const form = await readForm(req);
    const { id, s } = this.session(req, true);
    if (!s || !id) {
      throw new Reject(
        this.htmlResult(
          401,
          messagePage(
            "Session expired",
            "Your session has expired. Please sign in again.",
            "Sign in",
          ),
        ),
      );
    }
    const csrf = form.get("csrf") ?? "";
    if (!safeEqual(csrf, s.csrf)) {
      throw new Reject(
        this.htmlResult(
          403,
          messagePage(
            "Request refused",
            "Invalid or missing CSRF token. Reload the page and try again.",
          ),
        ),
      );
    }
    return { form, s, id };
  }

  // ---- pages -------------------------------------------------------------------------

  /** The result of this administrator's own action `?done=<audit id>`, if any. */
  private doneOf(url: URL, s: AdminSession): { id: number; text: string } | undefined {
    const doneId = Number(url.searchParams.get("done"));
    if (!Number.isInteger(doneId) || doneId <= 0) return undefined;
    const e = this.d.actions.listAudit(1, doneId + 1)[0];
    if (!e || e.id !== doneId || e.actorSub !== s.sub) return undefined;
    return { id: e.id, text: `${e.action}${e.target ? ` ${e.target}` : ""}` };
  }

  shell(s: AdminSession, url: URL): Shell {
    const { status } = stateOf(this.d.dashboard);
    return { status, paused: this.d.dashboard.store.getPause(), done: this.doneOf(url, s) };
  }

  overview(s: AdminSession, url: URL): HttpResult {
    return this.htmlResult(
      200,
      overviewPage(s, buildSummary(this.d.dashboard), this.doneOf(url, s)),
    );
  }

  delivery(s: AdminSession, url: URL): HttpResult {
    const range = parseRange(url.searchParams.get("range"));
    const t = url.searchParams.get("tab") ?? "";
    const tab: DeliveryTab = (DELIVERY_TABS as readonly string[]).includes(t)
      ? (t as DeliveryTab)
      : "results";
    let checked: Parameters<typeof deliveryPage>[4];
    const id = Number(url.searchParams.get("checked"));
    if (Number.isInteger(id) && id > 0) {
      const e = this.d.actions.listAudit(1, id + 1)[0];
      if (e && e.id === id && e.actorSub === s.sub && e.action === "credentials_check")
        checked = {
          id,
          results: (e.details?.results as CredentialCheck[] | undefined) ?? [],
        };
    }
    return this.htmlResult(
      200,
      deliveryPage(
        s,
        this.shell(s, url),
        buildDelivery(this.d.dashboard, range),
        tab,
        checked,
        url.searchParams.get("failures") === "all",
      ),
    );
  }

  instances(s: AdminSession, url: URL): HttpResult {
    const q = url.searchParams;
    const f: InstanceFilter = {};
    const text = (q.get("q") ?? "").trim().slice(0, 100);
    if (text) f.q = text;
    const st = q.get("status") ?? "";
    if ((INSTANCE_STATUS_FILTERS as readonly string[]).includes(st))
      f.status = st as InstanceFilter["status"];
    const so = q.get("sort") ?? "";
    if ((INSTANCE_SORTS as readonly string[]).includes(so) && so !== "volume")
      f.sort = so as InstanceFilter["sort"];
    return this.htmlResult(
      200,
      instancesPage(
        s,
        this.shell(s, url),
        buildInstanceList(this.d.dashboard, f),
        f,
        (this.d.dashboard.now ?? Date.now)(),
      ),
    );
  }

  instance(s: AdminSession, url: URL): HttpResult {
    const origin = canonicalOrigin(url.searchParams.get("origin") ?? "", true);
    if (!origin)
      return this.htmlResult(
        400,
        messagePage("Invalid instance", "That is not a valid instance origin."),
      );
    const range = parseRange(url.searchParams.get("range"), ["24h", "7d", "30d"], "7d");
    return this.htmlResult(
      200,
      instancePage(
        s,
        this.shell(s, url),
        buildInstanceDetail(this.d.dashboard, origin),
        buildInstanceHistory(this.d.dashboard, origin, range),
      ),
    );
  }

  protection(s: AdminSession, url: URL): HttpResult {
    const t = url.searchParams.get("tab") ?? "";
    const tab: ProtectionTab = (PROTECTION_TABS as readonly string[]).includes(t)
      ? (t as ProtectionTab)
      : "networks";
    return this.htmlResult(
      200,
      protectionPage(s, this.shell(s, url), buildProtection(this.d.dashboard), tab),
    );
  }

  alerts(s: AdminSession, url: URL): HttpResult {
    return this.htmlResult(
      200,
      alertsPage(
        s,
        this.shell(s, url),
        buildAlertsView(this.d.dashboard),
        this.alertsNotice(url, s),
      ),
    );
  }

  audit(s: AdminSession, url: URL): HttpResult {
    const f = auditFilterOf(url, this.d.dashboard.store.nowSeconds());
    const before = Number(url.searchParams.get("before"));
    const entries = this.d.actions.searchAudit(
      f,
      100,
      Number.isInteger(before) && before > 0 ? before : undefined,
    );
    const last = entries[entries.length - 1];
    return this.htmlResult(
      200,
      auditPage(
        s,
        this.shell(s, url),
        entries,
        f,
        this.d.actions.auditFacets(),
        this.d.actions.countAudit(f),
        entries.length === 100 && last ? last.id : null,
      ),
    );
  }

  /** The focused form of an action (GET, changes nothing): fields, then review and confirm. */
  actionForm(s: AdminSession, url: URL): HttpResult {
    const q = url.searchParams;
    const name = q.get("action") ?? "";
    const spec = Object.hasOwn(ACTIONS, name) ? ACTIONS[name] : undefined;
    if (!spec)
      return this.htmlResult(400, messagePage("Unknown action", "That action does not exist."));
    const prefill: Record<string, string> = {};
    for (const k of ["origin", "cidr", "duration"] as const) {
      const v = (q.get(k) ?? "").trim().slice(0, 255);
      if (v) prefill[k] = v;
    }
    const shown = spec.describe({
      origin: prefill.origin ?? "an instance",
      cidr: prefill.cidr ?? "an IP range",
      duration: prefill.duration ?? "the chosen time",
    });
    return this.htmlResult(
      200,
      actionFormPage(s, this.shell(s, url), {
        action: name,
        title: spec.title,
        description: shown.description,
        consequences: shown.consequences,
        fields: spec.fields,
        danger: spec.danger,
        prefill,
        back: safeBack(q.get("back")),
      }),
    );
  }

  private async logout(req: IncomingMessage, ip: string): Promise<HttpResult> {
    let verified: Awaited<ReturnType<AdminHandler["verifyPost"]>>;
    try {
      verified = await this.verifyPost(req);
    } catch (e) {
      if (e instanceof Reject && e.result.status === 401) {
        return this.redirect("/admin", { "set-cookie": clearCookie(SESSION_COOKIE) });
      }
      throw e;
    }
    const { s, id } = verified;
    this.d.actions.audit(this.actor(s, ip), "logout", null, null);
    this.d.sessions.destroy(id);
    const target = this.d.oidc.endSessionUrl() ?? "/admin";
    return this.redirect(target, { "set-cookie": clearCookie(SESSION_COOKIE) });
  }

  /** Result of the last settings change or test of this administrator (from the audit log). */
  private alertsNotice(
    url: URL,
    s: AdminSession,
  ): { tone: "ok" | "error"; text: string } | undefined {
    for (const param of ["saved", "tested", "reported"] as const) {
      const id = Number(url.searchParams.get(param));
      if (!Number.isInteger(id) || id <= 0) continue;
      const e = this.d.actions.listAudit(1, id + 1)[0];
      if (!e || e.id !== id || e.actorSub !== s.sub) continue;
      if (param === "saved") {
        const n = Object.keys((e.details?.changes as Record<string, unknown>) ?? {}).length;
        return {
          tone: "ok",
          text: `Saved (audit #${e.id}): ${n === 1 ? "1 change" : `${n} changes`}.`,
        };
      }
      if (param === "reported") {
        const r = e.details?.result as { ok: boolean; error?: string } | null | undefined;
        if (!r) return { tone: "error", text: "E-mail is not configured: no report was sent." };
        return r.ok
          ? { tone: "ok", text: `Report sent by e-mail (audit #${e.id}).` }
          : {
              tone: "error",
              text: `Report not delivered (audit #${e.id}): ${r.error ?? "error"}.`,
            };
      }
      const results =
        (e.details?.results as Array<{ channel: string; ok: boolean; error?: string }>) ?? [];
      if (results.length === 0)
        return { tone: "error", text: "No channel is configured: nothing was sent." };
      const bad = results.filter((r) => !r.ok);
      return {
        tone: bad.length ? "error" : "ok",
        text: `Test alert (audit #${e.id}): ${results
          .map((r) => `${r.channel} ${r.ok ? "sent" : `failed (${r.error ?? "error"})`}`)
          .join(", ")}.`,
      };
    }
    return undefined;
  }

  private async saveSettings(req: IncomingMessage, ip: string): Promise<HttpResult> {
    const { form, s } = await this.verifyPost(req);
    const store = this.d.dashboard.store;
    const which = form.get("form");
    try {
      if (which === "all") {
        // One form, two stored settings; both are validated before either is saved.
        const alerts = parseAlertForm(store, form);
        const notable = parseNotableForm(store, form, NOTABLE_PREFIX);
        saveAlertSettings(store, alerts.next);
        saveNotableSettings(store, notable.next);
        const changes: Record<string, unknown> = { ...alerts.changes };
        for (const [k, v] of Object.entries(notable.changes)) changes[`notable.${k}`] = v;
        const id = this.d.actions.audit(this.actor(s, ip), "alert_settings", null, null, {
          changes,
        });
        return this.redirect(`/admin/alerts?saved=${id}`);
      }
      if (which === "alerts") {
        const { next, changes } = parseAlertForm(store, form);
        saveAlertSettings(store, next);
        const id = this.d.actions.audit(this.actor(s, ip), "alert_settings", null, null, {
          changes,
        });
        return this.redirect(`/admin/alerts?saved=${id}`);
      }
      if (which === "notable") {
        const { next, changes } = parseNotableForm(store, form);
        saveNotableSettings(store, next);
        const id = this.d.actions.audit(this.actor(s, ip), "notable_settings", null, null, {
          changes,
        });
        return this.redirect(`/admin/alerts?saved=${id}#notable`);
      }
    } catch (e) {
      if (e instanceof SettingsError)
        return this.htmlResult(
          400,
          alertsPage(
            s,
            this.shell(s, new URL("https://relay.invalid/admin/alerts")),
            buildAlertsView(this.d.dashboard),
            { tone: "error", text: `Not saved: ${e.message}.` },
          ),
        );
      throw e;
    }
    return this.htmlResult(400, messagePage("Unknown form", "That settings form does not exist."));
  }

  private async reportNow(req: IncomingMessage, ip: string): Promise<HttpResult> {
    const { s } = await this.verifyPost(req);
    const period =
      getAlertSettings(this.d.dashboard.store).reportFrequency === "weekly" ? "weekly" : "daily";
    const result = await this.d.dashboard.alerts.sendReport(period);
    const id = this.d.actions.audit(this.actor(s, ip), "report_send", null, null, {
      period,
      result,
    });
    return this.redirect(`/admin/alerts?reported=${id}#report`);
  }

  /** "Check credentials": validation requests only (no notification), audited. */
  private async checkCredentials(req: IncomingMessage, ip: string): Promise<HttpResult> {
    const { s } = await this.verifyPost(req);
    let results: CredentialCheck[];
    try {
      results = await this.d.dashboard.checkCredentials();
    } catch {
      results = [];
    }
    const id = this.d.actions.audit(this.actor(s, ip), "credentials_check", null, null, {
      results,
    });
    return this.redirect(`/admin/delivery?checked=${id}`);
  }

  /** CSV or JSON of the (filtered) audit log, at most 10,000 entries; the export is audited. */
  auditExport(s: AdminSession, url: URL, ip: string): HttpResult {
    const format = url.searchParams.get("format") === "json" ? "json" : "csv";
    const f = auditFilterOf(url, this.d.dashboard.store.nowSeconds());
    const entries = this.d.actions.searchAudit(f, EXPORT_LIMIT);
    const { period: _p, since: _s, ...shown } = f;
    this.d.actions.audit(this.actor(s, ip), "audit_export", null, null, {
      format,
      entries: entries.length,
      filter: { ...shown, ...(f.period ? { period: f.period } : {}) },
    });
    const stamp = new Date().toISOString().slice(0, 10);
    const body =
      format === "json"
        ? JSON.stringify(
            entries.map((e) => ({
              id: e.id,
              time: new Date(e.at * 1000).toISOString(),
              actor: e.actor,
              actorSub: e.actorSub,
              action: e.action,
              target: e.target,
              reason: e.reason,
              ip: e.ip,
              details: e.details,
            })),
            null,
            2,
          )
        : auditCsv(entries);
    return {
      status: 200,
      body,
      headers: {
        "content-type":
          format === "json" ? "application/json; charset=utf-8" : "text/csv; charset=utf-8",
        "content-disposition": `attachment; filename="flowplan-push-audit-${stamp}.${format}"`,
        "cache-control": "no-store",
        "referrer-policy": ADMIN_REFERRER_POLICY,
        "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
      },
    };
  }

  private async testAlert(req: IncomingMessage, ip: string): Promise<HttpResult> {
    const { s } = await this.verifyPost(req);
    const actor = this.actor(s, ip);
    const results = await this.d.dashboard.alerts.sendTest(actor.id);
    const id = this.d.actions.audit(actor, "alert_test", null, null, { results });
    return this.redirect(`/admin/alerts?tested=${id}`);
  }

  private confirmToken(
    s: AdminSession,
    action: string,
    v: Record<string, string>,
    exp: number,
  ): string {
    const fields = Object.keys(v)
      .sort()
      .map((k) => [k, v[k]]);
    const mac = createHmac("sha256", s.csrf)
      .update(JSON.stringify(["flowplan-push/admin-confirm/v1", s.idHash, action, fields, exp]))
      .digest("base64url");
    return `${exp}.${mac}`;
  }

  private async action(req: IncomingMessage, ip: string): Promise<HttpResult> {
    const { form, s } = await this.verifyPost(req);
    const name = form.get("action") ?? "";
    const spec = Object.hasOwn(ACTIONS, name) ? ACTIONS[name] : undefined;
    if (!spec)
      return this.htmlResult(400, messagePage("Unknown action", "That action does not exist."));
    let v: Record<string, string>;
    try {
      v = spec.validate(form);
    } catch (e) {
      if (e instanceof ActionError)
        return this.htmlResult(400, messagePage("Invalid input", e.message));
      throw e;
    }
    const now = this.d.dashboard.store.nowSeconds();
    const step = form.get("step");
    const back = safeBack(form.get("back"));
    if (step !== "execute") {
      const view: ConfirmView = {
        action: name,
        title: spec.title,
        ...spec.describe(v),
        fields: v,
        token: this.confirmToken(s, name, v, now + CONFIRM_TTL_SECONDS),
        danger: spec.danger,
        back,
      };
      return this.htmlResult(
        200,
        confirmPage(s, view, this.shell(s, new URL("https://relay.invalid/admin"))),
      );
    }
    const token = form.get("confirm") ?? "";
    const exp = Number(token.split(".")[0]);
    if (
      !Number.isInteger(exp) ||
      exp < now ||
      exp > now + CONFIRM_TTL_SECONDS ||
      !safeEqual(token, this.confirmToken(s, name, v, exp))
    ) {
      return this.htmlResult(
        400,
        messagePage(
          "Confirmation expired",
          "The confirmation is invalid or has expired. Please start the action again.",
        ),
      );
    }
    let r: { id: number; text: string };
    try {
      r = spec.run(this.d.actions, this.actor(s, ip), v);
    } catch (e) {
      if (e instanceof ActionError)
        return this.htmlResult(400, messagePage("Invalid input", e.message));
      throw e;
    }
    // After deleting an instance's registrations its page has nothing left: back to the list.
    const to =
      name === "delete_instance" && back.startsWith("/admin/instance?") ? "/admin/instances" : back;
    return this.redirect(`${to}${to.includes("?") ? "&" : "?"}done=${r.id}`);
  }
}
