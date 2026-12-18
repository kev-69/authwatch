/**
 * Storage tests. The COPY encoding tests always run. The database tests run against
 * DATABASE_URL in a throwaway schema, and are skipped when Postgres is not reachable.
 */
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { after, before, describe, it } from 'node:test';
import pg from 'pg';
import type { NormalizedEvent } from '../src/events/schema.ts';
import { AlertManager } from '../src/alerts/dedupe.ts';
import type { Detection } from '../src/detectors/types.ts';
import { NotificationWriter, PgAlertStore } from '../src/storage/alerts.ts';
import { applyMigrations, DetectionWriter, encodeEventCsv, EventWriter } from '../src/storage/postgres.ts';
import { investigateIp } from '../src/storage/queries.ts';

function ev(iso: string, overrides: Partial<NormalizedEvent> = {}): NormalizedEvent {
  return {
    ts: new Date(iso),
    source: 'ssh',
    eventType: 'auth.login',
    outcome: 'failure',
    srcIp: '198.51.100.7',
    srcPort: 5555,
    username: 'root',
    host: 'vm',
    count: 1,
    http: null,
    attributes: { method: 'password' },
    raw: `${iso} raw line`,
    parserVersion: 1,
    ...overrides,
  };
}

describe('COPY CSV encoding', () => {
  it('quotes strings, doubles quotes, and writes NULL as an empty unquoted field', () => {
    const line = encodeEventCsv(ev('2026-12-16T10:00:00Z', { username: 'a"b,c', host: null, raw: 'x\ny' }));
    assert.ok(line.endsWith('\n'));
    assert.ok(line.includes('"a""b,c"'));
    assert.ok(line.includes(',,'), 'null host is an empty unquoted field');
    assert.ok(line.includes('"x\ny"'), 'newlines inside quotes are allowed in CSV');
  });

  it('keeps empty strings distinct from NULL', () => {
    assert.ok(encodeEventCsv(ev('2026-12-16T10:00:00Z', { username: '' })).includes(',"",'));
  });

  it('replaces NUL characters, which Postgres text and jsonb reject', () => {
    const line = encodeEventCsv(ev('2026-12-16T10:00:00Z', { username: 'ro\0ot', attributes: { x: 'a\0b' } }));
    assert.ok(!line.includes('\0'));
    assert.ok(!line.includes('\\u0000'));
  });
});

const url = process.env['DATABASE_URL'];
let reachable = false;
if (url) {
  const probe = new pg.Client({ connectionString: url, connectionTimeoutMillis: 1500 });
  try {
    await probe.connect();
    reachable = true;
  } catch {
    // Postgres not running: skip the database tests.
  } finally {
    await probe.end().catch(() => {});
  }
}

describe('Postgres storage', { skip: reachable ? false : 'Postgres not reachable (npm run db:up)' }, () => {
  const schema = `test_${randomBytes(4).toString('hex')}`;
  let pool: pg.Pool;

  before(async () => {
    const admin = new pg.Client({ connectionString: url });
    await admin.connect();
    await admin.query(`CREATE SCHEMA ${schema}`);
    await admin.end();
    pool = new pg.Pool({ connectionString: url, options: `-c search_path=${schema}` });
    const client = await pool.connect();
    try {
      await applyMigrations(client);
    } finally {
      client.release();
    }
  });

  after(async () => {
    await pool?.end();
    const admin = new pg.Client({ connectionString: url });
    await admin.connect();
    await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
    await admin.end();
  });

  it('writes events in COPY batches, creating the partitions each batch needs', async () => {
    const writer = new EventWriter(pool, { batchSize: 2 });
    await writer.write(ev('2015-12-10T23:59:59Z'));
    await writer.write(ev('2015-12-11T00:00:00Z', { username: 'ro\0ot', http: null }));
    await writer.write(ev('2015-12-13T08:00:00Z', {
      source: 'nginx', eventType: 'http.request', outcome: null, username: null,
      http: { method: 'POST', path: '/login', protocol: 'HTTP/1.1', status: 401, bytes: 12, referrer: null, userAgent: 'ua "q"' },
    }));
    await writer.flush();
    assert.equal(writer.written, 3);
    assert.equal(writer.batches, 2);

    const parts = await pool.query<{ relname: string }>(
      `SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
        WHERE i.inhparent = 'events'::regclass AND c.relname LIKE 'events_2015%' ORDER BY 1`,
    );
    // Batch 1 spans Dec 10-11 and batch 2 is Dec 13 only, so no Dec 12 partition is needed yet.
    assert.deepEqual(parts.rows.map((r) => r.relname), ['events_20151210', 'events_20151211', 'events_20151213']);

    const day = await pool.query<{ tableoid: string }>(
      `SELECT tableoid::regclass::text AS tableoid FROM events WHERE ts = '2015-12-11T00:00:00Z'`,
    );
    assert.equal(day.rows[0]!.tableoid, 'events_20151211', 'midnight UTC belongs to the new day');

    const ua = await pool.query<{ http_user_agent: string }>(`SELECT http_user_agent FROM events WHERE source = 'nginx'`);
    assert.equal(ua.rows[0]!.http_user_agent, 'ua "q"');
  });

  it('builds an IP investigation with summary, accounts, detections and timeline', async () => {
    const writer = new EventWriter(pool);
    await writer.write(ev('2015-12-12T10:00:00Z', { srcIp: '192.0.2.1', count: 3 }));
    await writer.write(ev('2015-12-12T10:00:05Z', { srcIp: '192.0.2.1', outcome: 'success', username: 'kofi' }));
    await writer.write(ev('2015-12-12T10:00:06Z', { srcIp: '192.0.2.99' }));
    await writer.flush();
    await new DetectionWriter(pool).write({
      rule: 'brute_force', ts: new Date('2015-12-12T10:00:00Z'), severity: 'high',
      entity: 'ip=192.0.2.1 user=root', srcIp: '192.0.2.1', username: 'root', summary: 'test', details: { failures: 3 },
    });

    const r = await investigateIp(pool, '192.0.2.1');
    assert.deepEqual(r.summary.map((s) => [s.outcome, s.events]), [['failure', 3], ['success', 1]]);
    assert.deepEqual(r.users.map((u) => [u.username, u.failures, u.successes]), [['root', 3, 0], ['kofi', 0, 1]]);
    assert.equal(r.detections.length, 1);
    assert.equal(r.timeline.length, 2);
    assert.equal(r.truncated, false);

    const limited = await investigateIp(pool, '192.0.2.1', { from: new Date('2015-12-12T10:00:01Z') }, 1);
    assert.equal(limited.timeline.length, 1);
    assert.equal(limited.timeline[0]!.username, 'kofi');
    assert.equal(limited.truncated, false);
    assert.equal((await investigateIp(pool, '192.0.2.1', {}, 1)).truncated, true);
  });

  it('prunes partitions when the timeline query has a time range', async () => {
    const plan = await pool.query<{ 'QUERY PLAN': string }>(
      `EXPLAIN SELECT * FROM events WHERE src_ip = '192.0.2.1'
         AND ts >= '2015-12-12T00:00:00Z' AND ts < '2015-12-13T00:00:00Z'`,
    );
    const text = plan.rows.map((r) => r['QUERY PLAN']).join('\n');
    assert.match(text, /events_20151212/);
    assert.doesNotMatch(text, /events_20151210|events_20151213/);
  });

  it('stores alerts, links detections, and continues an open alert in a later run', async () => {
    const det = (iso: string, severity: Detection['severity'] = 'high'): Detection => ({
      rule: 'brute_force', ts: new Date(iso), severity, entity: 'ip=192.0.2.44 user=ro\0ot', srcIp: '192.0.2.44',
      username: 'ro\0ot', summary: 'burst', details: { failures: 6 },
    });
    const run1 = new AlertManager(new PgAlertStore(pool));
    const first = await run1.process(det('2026-12-18T09:00:00Z'));
    await new DetectionWriter(pool).write(det('2026-12-18T09:00:00Z'), first.alert.id);
    assert.equal(first.action, 'opened');

    // A fresh manager (new process) finds the open alert in Postgres instead of opening a duplicate.
    const run2 = new AlertManager(new PgAlertStore(pool));
    assert.equal((await run2.process(det('2026-12-18T09:05:00Z'))).action, 'suppressed');
    const escalated = await run2.process(det('2026-12-18T09:06:00Z', 'critical'));
    assert.equal(escalated.action, 'escalated');
    assert.equal(escalated.alert.id, first.alert.id);

    const row = await pool.query(
      `SELECT severity, detections, notifications, host(src_ip) AS ip, username, last_seen FROM alerts WHERE id = $1`, [first.alert.id],
    );
    assert.deepEqual(
      { ...row.rows[0], last_seen: row.rows[0].last_seen.toISOString() },
      { severity: 'critical', detections: 3, notifications: 2, ip: '192.0.2.44', username: 'ro\ufffdot', last_seen: '2026-12-18T09:06:00.000Z' },
    );
    const linked = await pool.query(`SELECT count(*)::int AS n FROM detections WHERE alert_id = $1`, [first.alert.id]);
    assert.equal(linked.rows[0].n, 1);

    const log = new NotificationWriter(pool);
    const m = { kind: 'alert' as const, reason: 'opened' as const, alert: first.alert, suppressedBefore: 0, deliveryId: 'alert-x-1' };
    await log.write({ channel: 'webhook', message: m, outcome: 'sent', attempts: 2, durationMs: 12.5, error: null });
    await log.write({ channel: 'webhook', message: { kind: 'group', key: 'ip=192.0.2.44', alerts: [m, m], deliveryId: 'group-1' }, outcome: 'failed', attempts: 4, durationMs: 900, error: 'HTTP 503' });
    const rows = await pool.query(`SELECT kind, outcome, attempts FROM alert_notifications WHERE alert_id = $1 ORDER BY id`, [first.alert.id]);
    assert.deepEqual(rows.rows, [
      { kind: 'alert', outcome: 'sent', attempts: 2 },
      { kind: 'group', outcome: 'failed', attempts: 4 },
      { kind: 'group', outcome: 'failed', attempts: 4 },
    ]);
  });
});
