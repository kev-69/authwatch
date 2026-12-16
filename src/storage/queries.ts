import type pg from 'pg';

/**
 * Investigation queries. Every query filters on ts when a range is given, so Postgres only
 * reads the matching daily partitions (partition pruning) and uses the (src_ip, ts) index inside each.
 */

export interface TimeRange {
  from?: Date | undefined;
  to?: Date | undefined;
}

/** WHERE fragment and params for src_ip plus an optional [from, to) range. */
function ipFilter(ip: string, range: TimeRange): { where: string; params: unknown[] } {
  const params: unknown[] = [ip];
  const clauses = ['src_ip = $1'];
  if (range.from) {
    params.push(range.from);
    clauses.push(`ts >= $${params.length}`);
  }
  if (range.to) {
    params.push(range.to);
    clauses.push(`ts < $${params.length}`);
  }
  return { where: clauses.join(' AND '), params };
}

export interface IpSummaryRow {
  event_type: string;
  outcome: string | null;
  events: number;
  first_seen: Date;
  last_seen: Date;
}

export interface IpUserRow {
  username: string;
  events: number;
  failures: number;
  successes: number;
}

export interface TimelineRow {
  ts: Date;
  source: string;
  event_type: string;
  outcome: string | null;
  username: string | null;
  repeat_count: number;
  http_method: string | null;
  http_path: string | null;
  http_status: number | null;
  detail: string | null;
}

export interface DetectionRow {
  ts: Date;
  rule: string;
  severity: string;
  entity: string;
  summary: string;
}

export interface IpInvestigation {
  ip: string;
  summary: IpSummaryRow[];
  users: IpUserRow[];
  detections: DetectionRow[];
  timeline: TimelineRow[];
  /** True when the timeline hit the limit and older or newer events were left out. */
  truncated: boolean;
}

export async function investigateIp(
  db: pg.Pool | pg.ClientBase,
  ip: string,
  range: TimeRange = {},
  limit = 200,
): Promise<IpInvestigation> {
  const { where, params } = ipFilter(ip, range);

  const summary = db.query<IpSummaryRow>(
    `SELECT event_type, outcome, sum(repeat_count)::int AS events, min(ts) AS first_seen, max(ts) AS last_seen
       FROM events WHERE ${where}
      GROUP BY event_type, outcome
      ORDER BY events DESC`,
    params,
  );
  const users = db.query<IpUserRow>(
    `SELECT username,
            sum(repeat_count)::int AS events,
            (sum(repeat_count) FILTER (WHERE event_type = 'auth.login' AND outcome = 'failure'))::int AS failures,
            (sum(repeat_count) FILTER (WHERE event_type = 'auth.login' AND outcome = 'success'))::int AS successes
       FROM events WHERE ${where} AND username IS NOT NULL
      GROUP BY username
      ORDER BY events DESC
      LIMIT 50`,
    params,
  );
  const detections = db.query<DetectionRow>(
    `SELECT ts, rule, severity, entity, summary FROM detections WHERE ${where} ORDER BY ts`,
    params,
  );
  // Fetch one extra row to know whether the limit cut the timeline short.
  const timeline = db.query<TimelineRow>(
    `SELECT ts, source, event_type, outcome, username, repeat_count, http_method, http_path, http_status,
            coalesce(attributes->>'detail', attributes->>'request', attributes->>'method') AS detail
       FROM events WHERE ${where}
      ORDER BY ts, id
      LIMIT ${Math.max(1, Math.floor(limit)) + 1}`,
    params,
  );

  const [s, u, d, t] = await Promise.all([summary, users, detections, timeline]);
  const truncated = t.rows.length > limit;
  return {
    ip,
    summary: s.rows,
    users: u.rows.map((r) => ({ ...r, failures: r.failures ?? 0, successes: r.successes ?? 0 })),
    detections: d.rows,
    timeline: truncated ? t.rows.slice(0, limit) : t.rows,
    truncated,
  };
}
