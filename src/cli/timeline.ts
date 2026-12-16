/**
 * Investigate one IP: what it did, which accounts it tried, which rules fired, and a timeline.
 *
 *   npm run timeline -- --ip 183.62.140.253
 *   npm run timeline -- --ip 183.62.140.253 --from 2015-12-10T07:00Z --to 2015-12-10T08:00Z --limit 50
 *   npm run timeline -- --ip 183.62.140.253 --json
 *
 * Giving --from/--to lets Postgres skip every daily partition outside the range.
 */
import { isIP } from 'node:net';
import { parseArgs } from 'node:util';
import { connectionStringFromEnv, createPool } from '../storage/postgres.ts';
import { investigateIp, type TimelineRow } from '../storage/queries.ts';
import { makeFail, positiveNumber } from './common.ts';

const USAGE = 'usage: timeline --ip ADDRESS [--from ISO8601] [--to ISO8601] [--limit N] [--json]';
const fail: (message: string) => never = makeFail(USAGE);

const { values } = parseArgs({
  options: {
    ip: { type: 'string' },
    from: { type: 'string' },
    to: { type: 'string' },
    limit: { type: 'string', default: '200' },
    json: { type: 'boolean', default: false },
    help: { type: 'boolean', short: 'h' },
  },
});

if (values.help) {
  process.stdout.write(`${USAGE}\n`);
  process.exit(0);
}
const ip = values.ip;
if (!ip || isIP(ip) === 0) fail('--ip must be an IPv4 or IPv6 address');

function parseDate(value: string | undefined, name: string): Date | undefined {
  if (value === undefined) return undefined;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) fail(`${name} is not a valid date: ${value}`);
  return d;
}
const from = parseDate(values.from, '--from');
const to = parseDate(values.to, '--to');
const limit = positiveNumber(values.limit, '--limit', fail);

const pool = createPool(connectionStringFromEnv());
try {
  const r = await investigateIp(pool, ip, { from, to }, limit);
  if (values.json) {
    process.stdout.write(`${JSON.stringify(r, null, 2)}\n`);
  } else {
    const out: string[] = [];
    const iso = (d: Date): string => d.toISOString().replace('.000Z', 'Z');
    out.push(`IP ${ip}${from || to ? `  [${from ? iso(from) : '…'} .. ${to ? iso(to) : '…'})` : ''}`, '');

    if (r.summary.length === 0) {
      out.push('  no events');
    } else {
      out.push('Activity');
      for (const s of r.summary) {
        const kind = s.outcome ? `${s.event_type}:${s.outcome}` : s.event_type;
        out.push(`  ${String(s.events).padStart(7)}  ${kind.padEnd(28)} ${iso(s.first_seen)} .. ${iso(s.last_seen)}`);
      }
    }
    if (r.users.length) {
      out.push('', 'Accounts (events / failed logins / successful logins)');
      for (const u of r.users) {
        out.push(`  ${String(u.events).padStart(7)} ${String(u.failures).padStart(6)} ${String(u.successes).padStart(4)}  ${u.username}`);
      }
    }
    if (r.detections.length) {
      out.push('', 'Detections');
      for (const d of r.detections) out.push(`  ${iso(d.ts)}  ${d.severity.padEnd(8)} ${d.rule.padEnd(20)} ${d.summary}`);
    }
    if (r.timeline.length) {
      out.push('', `Timeline (${r.timeline.length}${r.truncated ? `, truncated at --limit ${limit}` : ''})`);
      for (const t of r.timeline) out.push(`  ${iso(t.ts)}  ${describe(t)}`);
    }
    process.stdout.write(`${out.join('\n')}\n`);
  }
} finally {
  await pool.end();
}

function describe(t: TimelineRow): string {
  const times = t.repeat_count > 1 ? ` x${t.repeat_count}` : '';
  if (t.event_type === 'http.request') {
    return `${t.source.padEnd(5)} ${t.http_status ?? '-'} ${t.http_method ?? '?'} ${t.http_path ?? t.detail ?? ''}${times}`;
  }
  const kind = t.outcome ? `${t.event_type}:${t.outcome}` : t.event_type;
  const user = t.username !== null ? ` user=${t.username}` : '';
  const detail = t.event_type === 'auth.login' && t.detail ? ` (${t.detail})` : '';
  return `${t.source.padEnd(5)} ${kind}${user}${detail}${times}`;
}
