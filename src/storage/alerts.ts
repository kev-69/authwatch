/** Postgres persistence for alerts and their notification log. */
import type pg from 'pg';
import type { Alert } from '../alerts/cooldown.ts';
import type { AlertStore } from '../alerts/dedupe.ts';
import type { DeliveryResult } from '../alerts/dispatch.ts';
import type { Severity } from '../detectors/types.ts';
import { clean, safeJson } from './postgres.ts';

interface AlertRow {
  id: string;
  fingerprint: string;
  rule: string;
  entity: string;
  severity: Severity;
  first_seen: Date;
  last_seen: Date;
  detections: number;
  notifications: number;
  notified_severity: Severity | null;
  last_notified_at: Date | null;
  suppressed: number;
  src_ip: string | null;
  username: string | null;
  summary: string;
  details: Record<string, unknown>;
}

const fromRow = (r: AlertRow): Alert => ({
  id: Number(r.id),
  fingerprint: r.fingerprint,
  rule: r.rule,
  entity: r.entity,
  severity: r.severity,
  firstSeen: r.first_seen,
  lastSeen: r.last_seen,
  detections: r.detections,
  notifications: r.notifications,
  notifiedSeverity: r.notified_severity,
  lastNotifiedAt: r.last_notified_at,
  suppressed: r.suppressed,
  srcIp: r.src_ip,
  username: r.username,
  summary: r.summary,
  details: r.details,
});

export class PgAlertStore implements AlertStore {
  readonly #pool: pg.Pool;

  constructor(pool: pg.Pool) {
    this.#pool = pool;
  }

  async findCovering(fingerprint: string, at: Date, slackSec: number): Promise<Alert | null> {
    const { rows } = await this.#pool.query<AlertRow>(
      `SELECT id, fingerprint, rule, entity, severity, first_seen, last_seen, detections, notifications,
              notified_severity, last_notified_at, suppressed, host(src_ip) AS src_ip, username, summary, details
         FROM alerts
        WHERE fingerprint = $1
          AND last_seen  >= $2::timestamptz - make_interval(secs => $3)
          AND first_seen <= $2::timestamptz + make_interval(secs => $3)
        ORDER BY last_seen DESC LIMIT 1`,
      // Cleaned the same way as on insert: the entity can hold an attacker's username, NUL bytes included.
      [clean(fingerprint), at, slackSec],
    );
    return rows[0] ? fromRow(rows[0]) : null;
  }

  async save(a: Alert): Promise<number> {
    const values = [
      a.severity, a.firstSeen, a.lastSeen, a.detections, a.notifications, a.notifiedSeverity,
      a.lastNotifiedAt, a.suppressed, a.srcIp, a.username === null ? null : clean(a.username),
      clean(a.summary), safeJson(a.details),
    ];
    if (a.id === null) {
      const { rows } = await this.#pool.query<{ id: string }>(
        `INSERT INTO alerts (severity, first_seen, last_seen, detections, notifications, notified_severity,
                             last_notified_at, suppressed, src_ip, username, summary, details, fingerprint, rule, entity)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING id`,
        [...values, clean(a.fingerprint), a.rule, clean(a.entity)],
      );
      return Number(rows[0]!.id);
    }
    await this.#pool.query(
      `UPDATE alerts SET severity = $1, first_seen = $2, last_seen = $3, detections = $4, notifications = $5,
              notified_severity = $6, last_notified_at = $7, suppressed = $8, src_ip = $9, username = $10,
              summary = $11, details = $12, updated_at = now()
        WHERE id = $13`,
      [...values, a.id],
    );
    return a.id;
  }
}

export class NotificationWriter {
  readonly #pool: pg.Pool;
  #written = 0;

  constructor(pool: pg.Pool) {
    this.#pool = pool;
  }

  get written(): number {
    return this.#written;
  }

  /** One row per alert told about: a group message writes a row for each member, a digest one row. */
  async write(r: DeliveryResult): Promise<void> {
    const m = r.message;
    const members = m.kind === 'alert' ? [m] : m.kind === 'group' ? m.alerts : [null];
    for (const a of members) {
      await this.#pool.query(
        `INSERT INTO alert_notifications (alert_id, delivery_id, channel, kind, reason, outcome, attempts, duration_ms, error)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
        [a?.alert.id ?? null, m.deliveryId, r.channel, m.kind, a?.reason ?? null, r.outcome, r.attempts, r.durationMs, r.error],
      );
      this.#written += 1;
    }
  }
}
