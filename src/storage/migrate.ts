/**
 * Minimal forward-only migration runner: applies migrations/NNN_*.sql in order,
 * each in its own transaction, and records them in schema_migrations.
 *
 *   npm run db:migrate
 */
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import pg from 'pg';

const MIGRATIONS_DIR = join(import.meta.dirname, '..', '..', 'migrations');

const connectionString = process.env['DATABASE_URL'];
if (!connectionString) {
  process.stderr.write('DATABASE_URL is not set (copy .env.example to .env)\n');
  process.exit(2);
}

const client = new pg.Client({ connectionString });
await client.connect();
try {
  await client.query(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version    text PRIMARY KEY,
      applied_at timestamptz NOT NULL DEFAULT now()
    )`);
  // Stops two runners from applying the same migration at the same time.
  await client.query('SELECT pg_advisory_lock(hashtext($1))', ['authwatch_migrations']);

  const applied = new Set(
    (await client.query<{ version: string }>('SELECT version FROM schema_migrations')).rows.map((r) => r.version),
  );
  const files = (await readdir(MIGRATIONS_DIR)).filter((f) => /^\d+_.*\.sql$/.test(f)).sort();

  let count = 0;
  for (const file of files) {
    const version = file.replace(/\.sql$/, '');
    if (applied.has(version)) continue;
    const sql = await readFile(join(MIGRATIONS_DIR, file), 'utf8');
    process.stdout.write(`applying ${file} ... `);
    try {
      await client.query('BEGIN');
      await client.query(sql);
      await client.query('INSERT INTO schema_migrations (version) VALUES ($1)', [version]);
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK');
      process.stdout.write('failed\n');
      throw err;
    }
    process.stdout.write('ok\n');
    count += 1;
  }
  process.stdout.write(count ? `${count} migration(s) applied\n` : 'database is up to date\n');
} finally {
  await client.end();
}
