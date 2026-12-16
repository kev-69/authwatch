import { SlidingWindowCounter } from '../algorithms/sliding-window.ts';
import type { NormalizedEvent } from '../events/schema.ts';
import type { Detection, Detector, Severity } from './types.ts';

export interface BruteForceOptions {
  /** Failures for one (IP, user) within the window that trigger a detection. */
  threshold: number;
  windowSec: number;
  /**
   * Also count failed HTTP logins: POST requests whose path matches this pattern and
   * whose status is 401 or 403. Off by default, because a login endpoint's failure
   * status is application-specific (many return 200 with an error page).
   */
  httpLoginPath?: RegExp | null;
  /** Drop idle keys every N events. */
  sweepEvery?: number;
}

export const BRUTE_FORCE_DEFAULTS: BruteForceOptions = { threshold: 5, windowSec: 60 };

interface Attempt {
  ip: string;
  user: string | null;
  outcome: 'success' | 'failure';
  /** sshd says whether the account exists: attacks on real accounts matter more. */
  accountExists: boolean | null;
  channel: 'ssh' | 'http';
}

function toAttempt(e: NormalizedEvent, httpLoginPath: RegExp | null): Attempt | null {
  const ip = e.srcIp ?? (typeof e.attributes['src_host'] === 'string' ? e.attributes['src_host'] : null);
  if (!ip) return null;

  // Only auth.login counts. One bad SSH password also produces auth.pam_failure and often
  // auth.invalid_user lines; counting those as well would multiply every attempt by up to 3.
  if (e.eventType === 'auth.login' && e.outcome) {
    const invalid = e.attributes['invalid_user'];
    return {
      ip,
      user: e.username,
      outcome: e.outcome,
      accountExists: typeof invalid === 'boolean' ? !invalid : null,
      channel: 'ssh',
    };
  }
  if (
    httpLoginPath &&
    e.eventType === 'http.request' &&
    e.http?.method === 'POST' &&
    e.http.path !== null &&
    httpLoginPath.test(e.http.path.split('?')[0]!) &&
    (e.http.status === 401 || e.http.status === 403)
  ) {
    // The username is usually in the request body, which access logs do not record, so key on IP alone.
    return { ip, user: e.username, outcome: 'failure', accountExists: null, channel: 'http' };
  }
  return null;
}

/**
 * Brute force: at least `threshold` failed logins for the same (IP, user) within `windowSec`.
 *
 * Fires once per burst. After it fires for a key, it stays quiet until that key's count
 * drops below the threshold, so a 10,000-attempt attack is one detection, not 9,996.
 *
 * Also emits brute_force_success when a login succeeds for a key that is at or over the
 * threshold. That usually means the password was guessed, and it is the detection most
 * worth waking someone up for.
 */
export function createBruteForceDetector(options: Partial<BruteForceOptions> = {}): Detector {
  const opts = { ...BRUTE_FORCE_DEFAULTS, ...options };
  if (!Number.isInteger(opts.threshold) || opts.threshold < 1) throw new RangeError('threshold must be an integer >= 1');
  const windowMs = opts.windowSec * 1000;
  const failures = new SlidingWindowCounter<string>(windowMs);
  const firing = new Set<string>();
  const httpLoginPath = opts.httpLoginPath ?? null;
  const sweepEvery = opts.sweepEvery ?? 10_000;
  let seen = 0;
  let watermark = -Infinity;

  const keyOf = (a: Attempt): string => `ip=${a.ip} user=${a.user ?? ''}`;

  function detection(rule: string, severity: Severity, a: Attempt, ts: Date, count: number, summary: string): Detection {
    const key = keyOf(a);
    const oldest = failures.oldest(key);
    return {
      rule,
      ts,
      severity,
      entity: key,
      srcIp: a.ip,
      username: a.user,
      summary,
      details: {
        failures: count,
        threshold: opts.threshold,
        window_sec: opts.windowSec,
        first_failure_ts: oldest === null ? null : new Date(oldest).toISOString(),
        channel: a.channel,
        account_exists: a.accountExists,
      },
    };
  }

  return {
    name: 'brute_force',
    stateSize: () => failures.size,
    observe(event: NormalizedEvent): Detection[] {
      const tsMs = event.ts.getTime();
      if (tsMs > watermark) watermark = tsMs;
      if (++seen % sweepEvery === 0) {
        for (const key of failures.sweep(watermark)) firing.delete(key);
      }

      const a = toAttempt(event, httpLoginPath);
      if (!a) return [];
      const key = keyOf(a);
      const who = a.user === null ? '' : ` for ${a.user}`;

      if (a.outcome === 'success') {
        const count = failures.count(key, tsMs);
        if (count < opts.threshold) return [];
        const d = detection(
          'brute_force_success', 'critical', a, event.ts, count,
          `successful ${a.channel} login${who} from ${a.ip} after ${count} failures within ${opts.windowSec}s`,
        );
        // Start fresh: later failures from this key belong to a new attempt.
        failures.delete(key);
        firing.delete(key);
        return [d];
      }

      const count = failures.add(key, tsMs, event.count);
      if (count < opts.threshold) {
        firing.delete(key);
        return [];
      }
      if (firing.has(key)) return [];
      firing.add(key);
      const severity: Severity = a.accountExists === true ? 'high' : 'medium';
      return [
        detection(
          'brute_force', severity, a, event.ts, count,
          `${count} failed ${a.channel} logins${who} from ${a.ip} within ${opts.windowSec}s`,
        ),
      ];
    },
  };
}
