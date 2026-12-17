import { ExactDistinctWindow, HllDistinctWindow, type DistinctWindow } from '../algorithms/distinct-window.ts';
import type { NormalizedEvent } from '../events/schema.ts';
import type { Detection, Detector, Severity } from './types.ts';

export interface SprayOptions {
  /** Distinct usernames with failed logins from one IP within the window that trigger a detection. */
  threshold: number;
  windowSec: number;
  /** How distinct usernames are counted: an exact set, or a HyperLogLog per time bucket. */
  distinct: 'exact' | 'hll';
  /** HLL precision (registers = 2^p bytes per bucket). */
  hllPrecision?: number;
  /** HLL buckets per window; the window edge is accurate to windowSec / buckets. */
  hllBuckets?: number;
  sweepEvery?: number;
}

export const SPRAY_DEFAULTS: SprayOptions = { threshold: 10, windowSec: 600, distinct: 'exact' };

/** How many recent usernames to keep per IP as examples for the analyst. */
const SAMPLE_SIZE = 10;

/**
 * Password spraying: one IP fails logins for many *different* usernames.
 *
 * Attackers spray one or two common passwords across many accounts to stay under
 * per-account lockout limits. Per-(IP, user) brute-force counting sees only one or two
 * failures per account and misses it. The signal is the number of distinct usernames.
 *
 * Fires once per burst, like brute force. A successful login from an IP that is currently
 * spraying raises spray_success (critical): one of the guesses probably worked.
 */
export function createPasswordSprayDetector(options: Partial<SprayOptions> = {}): Detector {
  const opts = { ...SPRAY_DEFAULTS, ...options };
  if (!Number.isInteger(opts.threshold) || opts.threshold < 2) throw new RangeError('threshold must be an integer >= 2');
  const windowMs = opts.windowSec * 1000;
  const users: DistinctWindow =
    opts.distinct === 'hll'
      ? new HllDistinctWindow(windowMs, {
          ...(opts.hllPrecision !== undefined && { precision: opts.hllPrecision }),
          ...(opts.hllBuckets !== undefined && { buckets: opts.hllBuckets }),
        })
      : new ExactDistinctWindow(windowMs);
  const samples = new Map<string, string[]>();
  const firing = new Set<string>();
  const sweepEvery = opts.sweepEvery ?? 10_000;
  let seen = 0;
  let watermark = -Infinity;

  function remember(ip: string, user: string): void {
    let list = samples.get(ip);
    if (!list) {
      list = [];
      samples.set(ip, list);
    }
    const i = list.indexOf(user);
    if (i !== -1) list.splice(i, 1);
    list.push(user);
    if (list.length > SAMPLE_SIZE) list.shift();
  }

  function detection(rule: string, severity: Severity, ip: string, ts: Date, distinct: number, summary: string, username: string | null): Detection {
    return {
      rule,
      ts,
      severity,
      entity: `ip=${ip}`,
      srcIp: ip,
      username,
      summary,
      details: {
        distinct_users: distinct,
        threshold: opts.threshold,
        window_sec: opts.windowSec,
        counting: opts.distinct,
        recent_users: [...(samples.get(ip) ?? [])],
      },
    };
  }

  return {
    name: 'password_spraying',
    stateSize: () => users.size,
    observe(event: NormalizedEvent): Detection[] {
      const tsMs = event.ts.getTime();
      if (tsMs > watermark) watermark = tsMs;
      if (++seen % sweepEvery === 0) {
        for (const ip of users.sweep(watermark)) {
          firing.delete(ip);
          samples.delete(ip);
        }
      }
      if (event.eventType !== 'auth.login' || !event.srcIp) return [];
      const ip = event.srcIp;

      if (event.outcome === 'success') {
        if (!firing.has(ip)) return [];
        const d = detection(
          'spray_success', 'critical', ip, event.ts, Math.round(users.count(ip, tsMs)),
          `successful login for ${event.username ?? '?'} from ${ip} while it was spraying many accounts`,
          event.username,
        );
        users.delete(ip);
        samples.delete(ip);
        firing.delete(ip);
        return [d];
      }

      if (event.outcome !== 'failure' || event.username === null) return [];
      remember(ip, event.username);
      const distinct = Math.round(users.add(ip, event.username, tsMs));
      if (distinct < opts.threshold) {
        firing.delete(ip);
        return [];
      }
      if (firing.has(ip)) return [];
      firing.add(ip);
      const severity: Severity = distinct >= 5 * opts.threshold ? 'high' : 'medium';
      return [
        detection(
          'password_spraying', severity, ip, event.ts, distinct,
          `${distinct} distinct usernames failed from ${ip} within ${opts.windowSec}s`,
          null,
        ),
      ];
    },
  };
}
