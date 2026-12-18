import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import pg from 'pg';
import { from as copyFrom } from 'pg-copy-streams';
import type { Detection } from '../detectors/types.ts';
import type { NormalizedEvent } from '../events/schema.ts';

export const MIGRATIONS_DIR = join(import.meta.dirname, '..', '..', 'migrations');

export function connectionStringFromEnv(): string {
  const url = process.env['DATABASE_URL'];
  if (!url) {
    process.stderr.write('DATABASE_URL is not set (copy .env.example to .env)\n');
    process.exit(2);
  }
  return url;
}

export function createPool(connectionString: string, options: pg.PoolConfig = {}): pg.Pool {
  return new pg.Pool({ connectionString, max: 4, connectionTimeoutMillis: 5_000, ...options });
}

/**
 * Forward-only migrations: apply migrations/NNN_*.sql in order, each in its own
 * transaction, and record them in schema_migrations. Returns the files applied.
 */
export async function applyMigrations(
  client: pg.ClientBase,
  onApplied: (file: string) => void = () => {},
  dir = MIGRATIONS_DIR,
): Promise<string[]> {
  await client.query(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version    text PRIMARY KEY,
      applied_at timestamptz NOT NULL DEFAULT now()
    )`);
  // Stops two runners from applying the same migration at the same time. Session-level, released below.
  await client.query('SELECT pg_advisory_lock(hashtext($1))', ['authwatch_migrations']);
  try {
    const done = new Set(
      (await client.query<{ version: string }>('SELECT version FROM schema_migrations')).rows.map((r) => r.version),
    );
    const files = (await readdir(dir)).filter((f) => /^\d+_.*\.sql$/.test(f)).sort();
    const applied: string[] = [];
    for (const file of files) {
      const version = file.replace(/\.sql$/, '');
      if (done.has(version)) continue;
      const sql = await readFile(join(dir, file), 'utf8');
      try {
        await client.query('BEGIN');
        await client.query(sql);
        await client.query('INSERT INTO schema_migrations (version) VALUES ($1)', [version]);
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK');
        throw new Error(`migration ${file} failed: ${(err as Error).message}`, { cause: err });
      }
      applied.push(file);
      onApplied(file);
    }
    return applied;
  } finally {
    await client.query('SELECT pg_advisory_unlock(hashtext($1))', ['authwatch_migrations']);
  }
}

// ---------------------------------------------------------------------------
// COPY encoding

/**
 * Postgres text and jsonb cannot hold NUL characters, and attackers do send them
 * (in usernames, URLs, user agents). Replace them instead of failing the whole batch.
 */
export function clean(s: string): string {
  return s.includes('\0') ? s.replaceAll('\0', '�') : s;
}

/** CSV field for COPY ... (FORMAT csv): unquoted empty is NULL, a quoted "" is an empty string. */
function csvField(value: string | number | null | undefined): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'number') return String(value);
  return `"${clean(value).replaceAll('"', '""')}"`;
}

/** JSON text that jsonb accepts: JSON.stringify escapes NUL as \u0000, which jsonb rejects. */
export function safeJson(value: unknown): string {
  return JSON.stringify(value).replace(/(?<!\\)\\u0000/g, '\\ufffd');
}

const jsonField = (value: unknown): string => csvField(safeJson(value));

export const EVENT_COLUMNS = [
  'ts', 'source', 'event_type', 'outcome', 'src_ip', 'src_port', 'username', 'host', 'repeat_count',
  'http_method', 'http_path', 'http_protocol', 'http_status', 'http_bytes', 'http_referrer', 'http_user_agent',
  'attributes', 'raw', 'parser_version',
] as const;

/** One CSV line (with trailing newline) for EVENT_COLUMNS. */
export function encodeEventCsv(e: NormalizedEvent): string {
  const h = e.http;
  return [
    csvField(e.ts.toISOString()),
    csvField(e.source),
    csvField(e.eventType),
    csvField(e.outcome),
    csvField(e.srcIp),
    csvField(e.srcPort),
    csvField(e.username),
    csvField(e.host),
    csvField(e.count),
    csvField(h?.method),
    csvField(h?.path),
    csvField(h?.protocol),
    csvField(h?.status),
    csvField(h?.bytes),
    csvField(h?.referrer),
    csvField(h?.userAgent),
    jsonField(e.attributes),
    csvField(e.raw),
    csvField(e.parserVersion),
  ].join(',') + '\n';
}

const DAY_MS = 86_400_000;
const utcDay = (d: Date): number => Math.floor(d.getTime() / DAY_MS);
const dayToDate = (day: number): string => new Date(day * DAY_MS).toISOString().slice(0, 10);

// ---------------------------------------------------------------------------
// Writers

/**
 * Buffers events and writes them in batches with COPY, which is several times faster than
 * multi-row INSERT. Before each batch, it creates any daily partitions the batch needs.
 *
 * write() waits while a batch is being flushed, so a slow database slows down reading the
 * file (backpressure) instead of filling memory.
 *
 * Not idempotent: replaying the same file twice stores its events twice.
 */
export class EventWriter {
  readonly #pool: pg.Pool;
  readonly #batchSize: number;
  #buffer: NormalizedEvent[] = [];
  readonly #partitionDays = new Set<number>();
  #written = 0;
  #batches = 0;

  constructor(pool: pg.Pool, options: { batchSize?: number } = {}) {
    this.#pool = pool;
    this.#batchSize = options.batchSize ?? 5_000;
  }

  get written(): number {
    return this.#written;
  }

  get batches(): number {
    return this.#batches;
  }

  async write(event: NormalizedEvent): Promise<void> {
    this.#buffer.push(event);
    if (this.#buffer.length >= this.#batchSize) await this.flush();
  }

  async flush(): Promise<void> {
    if (this.#buffer.length === 0) return;
    const batch = this.#buffer;
    this.#buffer = [];

    const client = await this.#pool.connect();
    try {
      await this.#ensurePartitions(client, batch);
      const copy = client.query(copyFrom(`COPY events (${EVENT_COLUMNS.join(', ')}) FROM STDIN WITH (FORMAT csv)`));
      await pipeline(Readable.from(batch.map(encodeEventCsv)), copy);
      this.#written += batch.length;
      this.#batches += 1;
    } finally {
      client.release();
    }
  }

  async #ensurePartitions(client: pg.PoolClient, batch: NormalizedEvent[]): Promise<void> {
    let min = Infinity;
    let max = -Infinity;
    for (const e of batch) {
      const day = utcDay(e.ts);
      if (this.#partitionDays.has(day)) continue;
      if (day < min) min = day;
      if (day > max) max = day;
    }
    if (min === Infinity) return;
    await client.query('SELECT ensure_event_partitions($1::date, $2::date)', [dayToDate(min), dayToDate(max)]);
    for (let d = min; d <= max; d++) this.#partitionDays.add(d);
  }
}

/** Detections are low-volume, so they are inserted one at a time. */
export class DetectionWriter {
  readonly #pool: pg.Pool;
  #written = 0;

  constructor(pool: pg.Pool) {
    this.#pool = pool;
  }

  get written(): number {
    return this.#written;
  }

  async write(d: Detection, alertId: number | null = null): Promise<void> {
    await this.#pool.query(
      `INSERT INTO detections (ts, rule, severity, entity, src_ip, username, summary, details, alert_id)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        d.ts, d.rule, d.severity, clean(d.entity), d.srcIp,
        d.username === null ? null : clean(d.username), clean(d.summary), safeJson(d.details), alertId,
      ],
    );
    this.#written += 1;
  }
}
