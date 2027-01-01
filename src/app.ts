import type http from "node:http";
import { AdminActions } from "./admin/actions.ts";
import { AdminHandler } from "./admin/handler.ts";
import { OidcClient, type OidcClientOptions } from "./admin/oidc.ts";
import { AdminSessions } from "./admin/sessions.ts";
import { AlertEngine } from "./alerts.ts";
import { Analytics } from "./analytics.ts";
import type { Config } from "./config.ts";
import { StorageCipher } from "./crypto/storage.ts";
import { Store } from "./db.ts";
import { buildDiagnostics } from "./diagnostics.ts";
import { createHttpServer } from "./http/server.ts";
import { InstanceKeyResolver } from "./instance/keys.ts";
import { createLogger, type Logger } from "./log.ts";
import { createRelayMetrics, type RelayMetrics } from "./metrics.ts";
import { type MailTransport, Notifier } from "./notify.ts";
import { ApnsClient } from "./push/apns.ts";
import { FcmClient } from "./push/fcm.ts";
import type { CredentialCheck } from "./push/types.ts";
import { UnifiedPushClient } from "./push/unifiedpush.ts";
import { Relay } from "./relay.ts";
import { buildReport } from "./report.ts";
import { getNotableSettings } from "./settings.ts";
import { StatsCollector } from "./stats.ts";
import { relayVersion } from "./version.ts";

export interface App {
  server: http.Server;
  relay: Relay;
  store: Store;
  metrics: RelayMetrics;
  logger: Logger;
  stats: StatsCollector;
  actions: AdminActions;
  admin: AdminHandler | null;
  analytics: Analytics;
  alerts: AlertEngine;
  close(): Promise<void>;
}

export interface AppOverrides {
  logger?: Logger;
  /** Tests: options for the OIDC client (e.g. an http mock identity provider). */
  oidc?: OidcClientOptions;
  /** Tests: replaces the SMTP transport and the fetch used for the alert webhook. */
  mailTransport?: MailTransport;
  alertFetch?: typeof fetch;
  /** Tests: do not start the alert timer. */
  alertTimer?: boolean;
  /** Tests: replaces the providers' credential check ("Check credentials"). */
  credentialCheck?: () => Promise<CredentialCheck[]>;
  /** Tests: the clock of the alert engine and the report. */
  now?: () => number;
}

export function createApp(config: Config, overrides: AppOverrides = {}): App {
  const startedAt = Date.now();
  const logger = overrides.logger ?? createLogger(config.logLevel);
  const metrics = createRelayMetrics();
  const cipher = new StorageCipher(config.storageKey, config.oldStorageKeys);
  const store = new Store(config.dataDir, cipher);
  const keys = new InstanceKeyResolver({
    fetchOptions: { allowPrivate: config.allowPrivateInstances },
    onFetch: (_origin, outcome) => metrics.wellKnownFetches({ outcome }),
  });
  const apns = config.apns ? new ApnsClient(config.apns) : null;
  const fcm = config.fcm ? new FcmClient(config.fcm) : null;
  const stats = new StatsCollector(store, { apns: !!apns, fcm: !!fcm });
  const actions = new AdminActions(store, logger);
  const analytics = new Analytics(store, stats);
  const notifier = new Notifier(config.alerts, {
    logger,
    publicUrl: config.publicUrl,
    transport: overrides.mailTransport,
    fetch: overrides.alertFetch,
  });
  const now = overrides.now ?? Date.now;
  const alerts: AlertEngine = new AlertEngine(store, stats, notifier, logger, now, {
    context: () => ({
      paused: store.getPause(),
      staleKeyDevices: store.staleKeyDeviceCount(),
      notable: analytics.notable(getNotableSettings(store)),
    }),
    report: (period) =>
      buildReport(
        {
          store,
          stats,
          analytics,
          alertStates: () => alerts.states(),
          publicUrl: config.publicUrl,
          now,
        },
        period,
      ),
  });
  if (overrides.alertTimer !== false) alerts.start();
  const relay = new Relay({
    store,
    keys,
    apns,
    fcm,
    unifiedPush: config.unifiedPush
      ? new UnifiedPushClient({ allowPrivate: config.allowPrivateInstances })
      : null,
    allowedBundleIds: config.allowedBundleIds,
    allowPrivateInstances: config.allowPrivateInstances,
    metrics,
    logger,
    events: stats,
    limits: { widgetPushesPerTokenPerHour: config.widgetPushesPerTokenPerHour },
  });
  metrics.registry.gauge("flowplan_push_devices", "Registered devices (all platforms)", () =>
    store.deviceCount(),
  );
  metrics.registry.gauge(
    "flowplan_push_instances",
    "Flowplan instances with at least one registered device",
    () => store.instanceCount(),
  );
  metrics.registry.gauge(
    "flowplan_push_instances_active_24h",
    "Flowplan instances that sent notifications in the last 24 hours",
    () => store.activeInstanceCount(24),
  );
  metrics.registry.gauge(
    "flowplan_push_instances_active_7d",
    "Flowplan instances that sent notifications in the last 7 days",
    () => store.activeInstanceCount(24 * 7),
  );
  metrics.registry.gauge(
    "flowplan_push_replay_cache_entries",
    "Signatures in the replay cache",
    () => relay.replay.size,
  );

  metrics.registry.gauge(
    "flowplan_push_sending_paused",
    "1 while sending is paused by the operator (kill switch)",
    () => (store.getPause() ? 1 : 0),
  );

  let admin: AdminHandler | null = null;
  let sessions: AdminSessions | null = null;
  if (config.admin) {
    sessions = new AdminSessions(store, config.admin);
    admin = new AdminHandler({
      config: config.admin,
      oidc: new OidcClient(config.admin, overrides.oidc),
      sessions,
      actions,
      logger,
      dashboard: {
        store,
        stats,
        actions,
        analytics,
        alerts,
        checkCredentials:
          overrides.credentialCheck ??
          (async () => {
            const out: CredentialCheck[] = [];
            const topic = config.allowedBundleIds[0] ?? "app.flowplan.mobile";
            if (apns) out.push(await apns.checkCredentials(topic));
            if (fcm) out.push(await fcm.checkCredentials());
            return out;
          }),
        version: relayVersion(),
        commit: config.commit,
        startedAt,
      },
    });
  }

  const server = createHttpServer({
    relay,
    metrics,
    logger,
    metricsToken: config.metricsToken,
    diagnostics: config.diagnosticsToken
      ? {
          token: config.diagnosticsToken,
          build: () =>
            buildDiagnostics({
              store,
              stats,
              alerts,
              version: relayVersion(),
              commit: config.commit,
              startedAt,
              unifiedPush: config.unifiedPush,
            }),
        }
      : null,
    trustProxyHops: config.trustProxyHops,
    hsts: config.publicUrl.startsWith("https://"),
    admin,
    healthCheck: () => {
      try {
        store.db.prepare("SELECT 1").get();
        return true;
      } catch {
        return false;
      }
    },
  });

  const purge = () => {
    try {
      const n = store.purgeExpired();
      if (n > 0) logger.info("purged expired registrations", { count: n });
      sessions?.purge();
      // Daily device aggregates: today's totals (refreshed hourly) and retention.
      store.snapshotDevices();
      store.pruneDeviceDaily();
    } catch (e) {
      logger.error("purge failed", { error: e });
    }
  };
  const purgeTimer = setInterval(purge, 3_600_000);
  purgeTimer.unref();
  purge();

  const keyStats = store.stats(0).devicesByKeyId;
  const stale = Object.entries(keyStats).filter(([id]) => id !== cipher.currentKeyId);
  if (stale.length > 0) {
    logger.warn("registrations encrypted with an old storage key exist; run `admin rotate-keys`", {
      keyIds: stale.map(([id, n]) => `${id}:${n}`),
    });
  }

  return {
    server,
    relay,
    store,
    metrics,
    logger,
    stats,
    actions,
    admin,
    analytics,
    alerts,
    async close() {
      clearInterval(purgeTimer);
      alerts.stop();
      stats.close();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      server.closeAllConnections?.();
      apns?.close();
      store.close();
    },
  };
}
