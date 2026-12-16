/**
 * Apply pending migrations from migrations/NNN_*.sql.
 *
 *   npm run db:migrate
 */
import { applyMigrations, connectionStringFromEnv } from './postgres.ts';
import pg from 'pg';

const client = new pg.Client({ connectionString: connectionStringFromEnv() });
await client.connect();
try {
  const applied = await applyMigrations(client, (file) => process.stdout.write(`applied ${file}\n`));
  process.stdout.write(applied.length ? `${applied.length} migration(s) applied\n` : 'database is up to date\n');
} finally {
  await client.end();
}
