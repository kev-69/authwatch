/**
 * Prometheus metrics.
 *
 * Labels are bounded on purpose: source, rule, severity, channel, outcome. Never an IP, a
 * username or a path: every distinct label value is a separate time series in Prometheus,
 * so an attacker rotating IPs would blow up the metrics store.
 */
import { createServer, type Server } from 'node:http';
import { writeFile } from 'node:fs/promises';
import client from 'prom-client';
import type { DeliveryResult } from '../alerts/dispatch.ts';
import type { AlertAction } from '../alerts/cooldown.ts';
import type { Detection, Detector } from '../detectors/types.ts';
import type { NormalizedEvent } from '../events/schema.ts';

export type LineResult = 'event' | 'skip' | 'error';

export class Metrics {
  readonly registry: client.Registry;
  readonly lines: client.Counter<'source' | 'result'>;
  readonly events: client.Counter<'source' | 'type'>;
  readonly lastEventTs: client.Gauge<'source'>;
  readonly detections: client.Counter<'rule' | 'severity'>;
  readonly alerts: client.Counter<'rule' | 'action'>;
  readonly notifications: client.Counter<'channel' | 'outcome'>;
  readonly deliverySeconds: client.Histogram<'channel'>;
  readonly deliveryAttempts: client.Histogram<'channel'>;
  readonly dbRows: client.Counter<'table'>;
  readonly detectorKeys: client.Gauge<'detector'>;
  readonly #source: string;
  readonly #lineChildren: Record<LineResult, client.Counter.Internal>;

  constructor(opts: { source: string; detectors?: readonly Detector[]; defaultMetrics?: boolean; registry?: client.Registry }) {
    const registers = [(this.registry = opts.registry ?? new client.Registry())];
    this.#source = opts.source;
    if (opts.defaultMetrics) client.collectDefaultMetrics({ register: this.registry, prefix: 'authwatch_' });

    this.lines = new client.Counter({ name: 'authwatch_lines_total', help: 'Log lines read, by parse result', labelNames: ['source', 'result'], registers });
    this.events = new client.Counter({ name: 'authwatch_events_total', help: 'Normalized events, by event type', labelNames: ['source', 'type'], registers });
    this.lastEventTs = new client.Gauge({
      name: 'authwatch_last_event_timestamp_seconds',
      help: 'Event time of the newest event; lag = time() - this',
      labelNames: ['source'],
      registers,
    });
    this.detections = new client.Counter({ name: 'authwatch_detections_total', help: 'Raw detector matches', labelNames: ['rule', 'severity'], registers });
    this.alerts = new client.Counter({
      name: 'authwatch_alert_decisions_total',
      help: 'What the alert policy did with each detection: opened, escalated, reminder, suppressed',
      labelNames: ['rule', 'action'],
      registers,
    });
    this.notifications = new client.Counter({ name: 'authwatch_notifications_total', help: 'Notifications by channel and outcome', labelNames: ['channel', 'outcome'], registers });
    this.deliverySeconds = new client.Histogram({
      name: 'authwatch_notification_delivery_seconds',
      help: 'Time to deliver a notification, retries included',
      labelNames: ['channel'],
      buckets: [0.005, 0.025, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30],
      registers,
    });
    this.deliveryAttempts = new client.Histogram({
      name: 'authwatch_notification_attempts',
      help: 'Attempts per delivered or failed notification',
      labelNames: ['channel'],
      buckets: [1, 2, 3, 4, 5],
      registers,
    });
    this.dbRows = new client.Counter({ name: 'authwatch_db_rows_written_total', help: 'Rows written to Postgres', labelNames: ['table'], registers });
    const detectors = opts.detectors ?? [];
    this.detectorKeys = new client.Gauge({
      name: 'authwatch_detector_state_keys',
      help: 'Keys of state held by each detector (memory watch)',
      labelNames: ['detector'],
      registers,
      // Read at scrape time instead of updated on every event.
      collect() {
        for (const d of detectors) this.set({ detector: d.name }, d.stateSize());
      },
    });

    // Resolve the label children once: lines are counted ~100k times a second.
    this.#lineChildren = {
      event: this.lines.labels(this.#source, 'event'),
      skip: this.lines.labels(this.#source, 'skip'),
      error: this.lines.labels(this.#source, 'error'),
    };
    for (const r of ['event', 'skip', 'error'] as const) this.#lineChildren[r].inc(0);
  }

  line(result: LineResult): void {
    this.#lineChildren[result].inc();
  }

  event(e: NormalizedEvent): void {
    this.events.inc({ source: e.source, type: e.eventType });
    this.lastEventTs.set({ source: e.source }, e.ts.getTime() / 1000);
  }

  detection(d: Detection): void {
    this.detections.inc({ rule: d.rule, severity: d.severity });
  }

  alertDecision(rule: string, action: AlertAction): void {
    this.alerts.inc({ rule, action });
  }

  delivery(r: DeliveryResult): void {
    this.notifications.inc({ channel: r.channel, outcome: r.outcome });
    if (r.outcome === 'rate_limited') return;
    this.deliverySeconds.observe({ channel: r.channel }, r.durationMs / 1000);
    this.deliveryAttempts.observe({ channel: r.channel }, r.attempts);
  }

  text(): Promise<string> {
    return this.registry.metrics();
  }

  /** For batch runs: write the exposition text for node_exporter's textfile collector. */
  async writeFile(path: string): Promise<void> {
    await writeFile(path, await this.text());
  }

  /** Serve GET /metrics. Port 0 picks a free port. */
  async serve(port: number, host = '127.0.0.1'): Promise<Server> {
    const server = createServer(async (req, res) => {
      if (req.url !== '/metrics') {
        res.writeHead(404).end();
        return;
      }
      try {
        const body = await this.text();
        res.writeHead(200, { 'content-type': this.registry.contentType }).end(body);
      } catch (err) {
        res.writeHead(500).end(String(err));
      }
    });
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, resolve);
    });
    return server;
  }
}
