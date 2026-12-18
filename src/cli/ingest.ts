/**
 * Ingest a log file: parse, run detectors, fold detections into alerts, notify, and store
 * events, detections, alerts and notifications in Postgres.
 *
 *   npm run ingest -- --source ssh --year 2015 data/loghub/OpenSSH_2k.log
 *   npm run ingest -- --source ssh --dry-run --bf-threshold 10 --bf-window 300 auth.log
 *   npm run ingest -- --source nginx --dry-run --hh-mode cms --hh-min 300 access.log
 *   npm run ingest -- --source ssh --dry-run --geoip data/geo/dbip-city-lite.mmdb auth.log
 *   tail -F /var/log/auth.log | npm run ingest -- --source ssh --webhook https://... --metrics-port 9464 -
 *
 * Alert notifications go to stdout as NDJSON (--output detections prints raw detections instead);
 * the run summary goes to stderr. --dry-run skips the database, which makes threshold tuning fast.
 * Secrets come from the environment, never flags (flags show up in `ps`):
 *   AUTHWATCH_WEBHOOK_SECRET, SMTP_URL, ALERT_EMAIL_FROM.
 */
import { parseArgs } from 'node:util';
import { emailChannel, stdoutChannel, webhookChannel } from '../alerts/channels.ts';
import { isSeverity, parseCooldowns, parseDuration, POLICY_DEFAULTS, type AlertPolicy } from '../alerts/cooldown.ts';
import { AlertManager, MemoryAlertStore } from '../alerts/dedupe.ts';
import { type AlertMessage, Dispatcher, type GroupMessage, type Route } from '../alerts/dispatch.ts';
import { GROUP_DEFAULTS, NotificationGrouper } from '../alerts/group.ts';
import { createBruteForceDetector } from '../detectors/brute-force.ts';
import { createEwmaDetector, EWMA_DEFAULTS } from '../detectors/ewma.ts';
import { createImpossibleTravelDetector, TRAVEL_DEFAULTS } from '../detectors/impossible-travel.ts';
import { createHeavyHittersDetector } from '../detectors/heavy-hitters.ts';
import { createPasswordSprayDetector } from '../detectors/password-spraying.ts';
import type { Detector, Severity } from '../detectors/types.ts';
import { type GeoLookup, openMmdb } from '../geo/geo.ts';
import { runPipeline } from '../ingest/pipeline.ts';
import { readLines } from '../ingest/reader.ts';
import { Metrics } from '../metrics/registry.ts';
import { NotificationWriter, PgAlertStore } from '../storage/alerts.ts';
import { connectionStringFromEnv, createPool, DetectionWriter, EventWriter } from '../storage/postgres.ts';
import { makeFail, PARSER_ARG_OPTIONS, PARSER_ARG_USAGE, parserFromArgs, positiveNumber, writeStdout } from './common.ts';

const USAGE = `usage: ingest ${PARSER_ARG_USAGE} [--dry-run] [--batch-size N] [--quiet]
         [--bf-threshold N] [--bf-window SEC] [--http-login-path REGEX]
         [--spray-threshold N] [--spray-window SEC] [--distinct exact|hll] [--hll-precision P]
         [--hh-k N] [--hh-window SEC] [--hh-min N] [--hh-mode exact|cms]
         [--no-baseline] [--baseline-bucket SEC] [--baseline-z Z] [--baseline-alpha A]
         [--baseline-warmup N] [--baseline-min-delta N] [--no-drops]
         [--geoip FILE.mmdb] [--travel-kmh N] [--travel-min-km N]
         [--output alerts|detections] [--cooldown high=15m,...] [--resolve-after DURATION]
         [--group-wait DURATION] [--group-interval DURATION]
         [--webhook URL] [--webhook-format json|slack] [--webhook-min-severity S]
         [--email-to ADDR,...] [--email-min-severity S] [--rate-limit N]
         [--metrics-port PORT] [--metrics-file FILE]
         <file|->`;
const fail: (message: string) => never = makeFail(USAGE);

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    ...PARSER_ARG_OPTIONS,
    'dry-run': { type: 'boolean', default: false },
    'batch-size': { type: 'string', default: '5000' },
    'bf-threshold': { type: 'string', default: '5' },
    'bf-window': { type: 'string', default: '60' },
    'http-login-path': { type: 'string' },
    'spray-threshold': { type: 'string', default: '10' },
    'spray-window': { type: 'string', default: '600' },
    distinct: { type: 'string', default: 'exact' },
    'hll-precision': { type: 'string', default: '8' },
    'hh-k': { type: 'string', default: '10' },
    'hh-window': { type: 'string', default: '60' },
    'hh-min': { type: 'string', default: '600' },
    'hh-mode': { type: 'string', default: 'exact' },
    'no-baseline': { type: 'boolean', default: false },
    'baseline-bucket': { type: 'string', default: String(EWMA_DEFAULTS.bucketSec) },
    'baseline-z': { type: 'string', default: String(EWMA_DEFAULTS.zThreshold) },
    'baseline-alpha': { type: 'string', default: String(EWMA_DEFAULTS.alpha) },
    'baseline-warmup': { type: 'string', default: String(EWMA_DEFAULTS.warmupBuckets) },
    'baseline-min-delta': { type: 'string', default: String(EWMA_DEFAULTS.minDelta) },
    'no-drops': { type: 'boolean', default: false },
    geoip: { type: 'string' },
    'travel-kmh': { type: 'string', default: String(TRAVEL_DEFAULTS.maxKmh) },
    'travel-min-km': { type: 'string', default: String(TRAVEL_DEFAULTS.minDistanceKm) },
    output: { type: 'string', default: 'alerts' },
    cooldown: { type: 'string', default: '' },
    'resolve-after': { type: 'string', default: String(POLICY_DEFAULTS.resolveAfterSec) },
    'group-wait': { type: 'string', default: String(GROUP_DEFAULTS.groupWaitSec) },
    'group-interval': { type: 'string', default: String(GROUP_DEFAULTS.groupIntervalSec) },
    webhook: { type: 'string' },
    'webhook-format': { type: 'string', default: 'json' },
    'webhook-min-severity': { type: 'string', default: 'medium' },
    'email-to': { type: 'string' },
    'email-min-severity': { type: 'string', default: 'high' },
    'rate-limit': { type: 'string', default: '30' },
    'metrics-port': { type: 'string' },
    'metrics-file': { type: 'string' },
    quiet: { type: 'boolean', short: 'q', default: false },
    help: { type: 'boolean', short: 'h' },
  },
});

if (values.help) {
  process.stdout.write(`${USAGE}\n`);
  process.exit(0);
}
const file = positionals[0];
if (!file) fail('missing input file');
const parser = parserFromArgs(values, fail);
const threshold = positiveNumber(values['bf-threshold'], '--bf-threshold', fail);
if (!Number.isInteger(threshold)) fail('--bf-threshold must be an integer');
const windowSec = positiveNumber(values['bf-window'], '--bf-window', fail);
const batchSize = positiveNumber(values['batch-size'], '--batch-size', fail);
let httpLoginPath: RegExp | null = null;
if (values['http-login-path']) {
  try {
    httpLoginPath = new RegExp(values['http-login-path']);
  } catch (err) {
    fail(`invalid --http-login-path: ${(err as Error).message}`);
  }
}

const int = (value: string | undefined, name: string): number => {
  const n = positiveNumber(value, name, fail);
  if (!Number.isInteger(n)) fail(`${name} must be an integer`);
  return n;
};
const distinct = values.distinct;
if (distinct !== 'exact' && distinct !== 'hll') fail('--distinct must be exact or hll');
const hhMode = values['hh-mode'];
if (hhMode !== 'exact' && hhMode !== 'cms') fail('--hh-mode must be exact or cms');
const spray = {
  threshold: int(values['spray-threshold'], '--spray-threshold'),
  windowSec: positiveNumber(values['spray-window'], '--spray-window', fail),
  distinct,
  hllPrecision: int(values['hll-precision'], '--hll-precision'),
} as const;
const hh = {
  k: int(values['hh-k'], '--hh-k'),
  windowSec: positiveNumber(values['hh-window'], '--hh-window', fail),
  minCount: int(values['hh-min'], '--hh-min'),
  mode: hhMode,
} as const;

const alpha = positiveNumber(values['baseline-alpha'], '--baseline-alpha', fail);
if (alpha > 1) fail('--baseline-alpha must be in (0, 1]');
const baseline = values['no-baseline']
  ? null
  : {
      bucketSec: positiveNumber(values['baseline-bucket'], '--baseline-bucket', fail),
      zThreshold: positiveNumber(values['baseline-z'], '--baseline-z', fail),
      alpha,
      warmupBuckets: int(values['baseline-warmup'], '--baseline-warmup'),
      minDelta: positiveNumber(values['baseline-min-delta'], '--baseline-min-delta', fail),
      detectDrops: !values['no-drops'],
    };
const travel = {
  maxKmh: positiveNumber(values['travel-kmh'], '--travel-kmh', fail),
  minDistanceKm: positiveNumber(values['travel-min-km'], '--travel-min-km', fail),
};
let geo: GeoLookup | null = null;
if (values.geoip) {
  try {
    geo = await openMmdb(values.geoip);
  } catch (err) {
    fail(`cannot open --geoip ${values.geoip}: ${(err as Error).message}`);
  }
}

let detectors: Detector[] = [];
try {
  detectors = [
    createBruteForceDetector({ threshold, windowSec, httpLoginPath }),
    createPasswordSprayDetector(spray),
    createHeavyHittersDetector(hh),
    ...(baseline ? [createEwmaDetector(baseline)] : []),
    ...(geo ? [createImpossibleTravelDetector(geo, travel)] : []),
  ];
} catch (err) {
  fail((err as Error).message);
}

// ---------------------------------------------------------------- alerting options
const output = values.output;
if (output !== 'alerts' && output !== 'detections') fail('--output must be alerts or detections');
const severityArg = (value: string | undefined, name: string): Severity => {
  if (!value || !isSeverity(value)) fail(`${name} must be low, medium, high or critical`);
  return value;
};
let policy: AlertPolicy = POLICY_DEFAULTS;
let grouping = GROUP_DEFAULTS;
try {
  policy = { cooldownSec: parseCooldowns(values.cooldown ?? ''), resolveAfterSec: parseDuration(values['resolve-after'] ?? '') };
  grouping = { groupWaitSec: parseDuration(values['group-wait'] ?? ''), groupIntervalSec: parseDuration(values['group-interval'] ?? '') };
} catch (err) {
  fail((err as Error).message);
}
const rateLimit = Number(values['rate-limit']);
if (!Number.isInteger(rateLimit) || rateLimit < 0) fail('--rate-limit must be a whole number (0 = unlimited)');
const webhookFormat = values['webhook-format'];
if (webhookFormat !== 'json' && webhookFormat !== 'slack') fail('--webhook-format must be json or slack');
let metricsPort: number | null = null;
if (values['metrics-port'] !== undefined) {
  metricsPort = Number(values['metrics-port']);
  if (!Number.isInteger(metricsPort) || metricsPort < 0 || metricsPort > 65535) fail('--metrics-port must be a port number');
}

const routes: Route[] = [];
if (output === 'alerts' && !values.quiet) {
  routes.push({ channel: stdoutChannel(writeStdout), minSeverity: 'low', ratePerMinute: 0 });
}
if (values.webhook) {
  const secret = process.env['AUTHWATCH_WEBHOOK_SECRET'];
  if (!secret && webhookFormat === 'json') process.stderr.write('warning: AUTHWATCH_WEBHOOK_SECRET is not set; webhook requests are unsigned\n');
  try {
    new URL(values.webhook);
  } catch {
    fail(`invalid --webhook URL: ${values.webhook}`);
  }
  routes.push({
    channel: webhookChannel({ url: values.webhook, secret, format: webhookFormat }),
    minSeverity: severityArg(values['webhook-min-severity'], '--webhook-min-severity'),
    ratePerMinute: rateLimit,
  });
}
if (values['email-to']) {
  const smtpUrl = process.env['SMTP_URL'];
  if (!smtpUrl) fail('--email-to needs SMTP_URL in the environment (e.g. smtp://localhost:1025 for Mailpit)');
  routes.push({
    channel: emailChannel({
      smtpUrl,
      from: process.env['ALERT_EMAIL_FROM'] ?? 'authwatch@localhost',
      to: values['email-to'].split(',').map((a) => a.trim()).filter(Boolean),
    }),
    minSeverity: severityArg(values['email-min-severity'], '--email-min-severity'),
    ratePerMinute: rateLimit,
  });
}

const source = values.source ?? 'unknown';
const metrics = new Metrics({ source, detectors, defaultMetrics: metricsPort !== null });
let metricsServer: Awaited<ReturnType<Metrics['serve']>> | null = null;
if (metricsPort !== null) {
  try {
    metricsServer = await metrics.serve(metricsPort);
  } catch (err) {
    fail(`cannot listen on --metrics-port ${metricsPort}: ${(err as Error).message}`);
  }
  const addr = metricsServer.address();
  process.stderr.write(`metrics on http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : metricsPort}/metrics\n`);
}

const pool = values['dry-run'] ? null : createPool(connectionStringFromEnv());
const events = pool ? new EventWriter(pool, { batchSize }) : null;
const detections = pool ? new DetectionWriter(pool) : null;
const notificationLog = pool ? new NotificationWriter(pool) : null;
const alerts = new AlertManager(pool ? new PgAlertStore(pool) : new MemoryAlertStore(), policy);
// Memory-only alert ids restart at 1 every run; prefix them so receivers never see a reused delivery id.
const idPrefix = pool ? '' : `dry-${crypto.randomUUID().slice(0, 8)}-`;
const dispatcher = new Dispatcher({
  routes,
  onResult: async (r) => {
    metrics.delivery(r);
    if (r.outcome === 'failed') process.stderr.write(`warning: ${r.channel} delivery failed after ${r.attempts} attempts: ${r.error}\n`);
    if (r.channel !== 'stdout' && notificationLog) {
      await notificationLog.write(r);
      metrics.dbRows.inc({ table: 'alert_notifications' });
    }
  },
});

// Group wait 0 and interval 0 = every alert notifies on its own.
const grouper = grouping.groupWaitSec > 0 || grouping.groupIntervalSec > 0 ? new NotificationGrouper(grouping) : null;
let notifications = 0;
const send = async (batch: (AlertMessage | GroupMessage)[]): Promise<void> => {
  for (const m of batch) {
    notifications += 1;
    await dispatcher.dispatch(m);
  }
};

let eventsCounted = 0;
const started = performance.now();
try {
  const stats = await runPipeline({
    lines: readLines(file),
    parser,
    detectors,
    onLine: (result) => metrics.line(result),
    onEvent: async (e) => {
      metrics.event(e);
      if (grouper) await send(grouper.tick(e.ts));
      if (!events) return;
      await events.write(e);
      if (events.written !== eventsCounted) {
        metrics.dbRows.inc({ table: 'events' }, events.written - eventsCounted);
        eventsCounted = events.written;
      }
    },
    onDetection: async (d) => {
      metrics.detection(d);
      const decision = await alerts.process(d);
      metrics.alertDecision(d.rule, decision.action);
      if (detections) {
        await detections.write(d, decision.alert.id);
        metrics.dbRows.inc({ table: 'detections' });
      }
      if (output === 'detections' && !values.quiet) await writeStdout(`${JSON.stringify(d)}\n`);
      if (decision.action === 'suppressed') return;
      const message: AlertMessage = {
        kind: 'alert',
        reason: decision.action,
        alert: decision.alert,
        suppressedBefore: decision.suppressedBefore,
        deliveryId: `${idPrefix}alert-${decision.alert.id}-${decision.alert.notifications}`,
      };
      await send(grouper ? grouper.add(message, d.ts) : [message]);
    },
  });
  if (grouper) await send(grouper.flush());
  await events?.flush();
  if (events && events.written !== eventsCounted) metrics.dbRows.inc({ table: 'events' }, events.written - eventsCounted);
  await dispatcher.close();
  const elapsed = (performance.now() - started) / 1000;
  if (values['metrics-file']) await metrics.writeFile(values['metrics-file']);

  const byRule = [...stats.detectionsByRule].map(([rule, n]) => `${rule}=${n}`).join(' ') || 'none';
  const state = [...stats.detectorState].map(([name, n]) => `${name}=${n} keys`).join(' ');
  process.stderr.write(
    [
      '',
      `${file}: ${stats.lines} lines, ${stats.events} events, ${stats.skipped} skipped, ${stats.errors} parse errors in ${elapsed.toFixed(2)}s (${Math.round(stats.lines / (elapsed || 1))} lines/s)`,
      `  time range   ${stats.firstTs?.toISOString() ?? '-'} .. ${stats.lastTs?.toISOString() ?? '-'}`,
      `  detections   ${stats.detections} (${byRule})`,
      `  brute force  ${threshold} failures / ${windowSec}s${httpLoginPath ? `, http login path ${httpLoginPath}` : ''}`,
      `  spraying     ${spray.threshold} distinct users / ${spray.windowSec}s, counted ${spray.distinct === 'hll' ? `with HyperLogLog p=${spray.hllPrecision}` : 'exactly'}`,
      `  top talkers  top ${hh.k} per ${hh.windowSec}s with >= ${hh.minCount} events, counted ${hh.mode === 'cms' ? 'with Count-Min Sketch' : 'exactly'}`,
      baseline
        ? `  baseline     EWMA per ${baseline.bucketSec}s bucket, alpha ${baseline.alpha}, z >= ${baseline.zThreshold}, min delta ${baseline.minDelta}, warm-up ${baseline.warmupBuckets} buckets${baseline.detectDrops ? '' : ', drops off'}`
        : '  baseline     off (--no-baseline)',
      geo
        ? `  travel       > ${travel.maxKmh} km/h over >= ${travel.minDistanceKm} km, GeoIP ${values.geoip}`
        : '  travel       off (pass --geoip FILE.mmdb to enable)',
      `  state        ${state}`,
      `  alerts       ${alerts.counts.opened} opened, ${alerts.counts.escalated} escalated, ${alerts.counts.reminder} reminders, ${alerts.counts.suppressed} suppressed (cooldown ${fmtCooldowns(policy)}, resolve after ${policy.resolveAfterSec}s)`,
      `  grouping     ${grouper ? `by source IP, wait ${grouping.groupWaitSec}s, interval ${grouping.groupIntervalSec}s: ${notifications} notifications for ${alerts.counts.opened + alerts.counts.escalated + alerts.counts.reminder} alert updates` : 'off'}`,
      `  notified     ${routes.map((r) => `${r.channel.name}>=${r.minSeverity}`).join(' ') || 'nowhere'}: ${dispatcher.totals.sent} sent, ${dispatcher.totals.failed} failed, ${dispatcher.totals.rate_limited} rate limited`,
      events && detections
        ? `  stored       ${events.written} events in ${events.batches} COPY batches, ${detections.written} detections, ${notificationLog?.written ?? 0} notification records`
        : '  stored       nothing (--dry-run)',
      '',
    ].join('\n'),
  );
} finally {
  await pool?.end();
  metricsServer?.close();
}

function fmtCooldowns(p: AlertPolicy): string {
  return Object.entries(p.cooldownSec).map(([sev, sec]) => `${sev}=${sec}s`).join(',');
}
