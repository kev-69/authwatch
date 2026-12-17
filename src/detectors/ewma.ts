import type { NormalizedEvent } from '../events/schema.ts';
import type { Detection, Detector, Severity } from './types.ts';

export interface EwmaOptions {
  /** Width of each time bucket; the series is "events per bucket". */
  bucketSec: number;
  /**
   * Smoothing factor in (0, 1]. Each closed bucket moves the baseline by this fraction of
   * its surprise. 0.1 means the last ~10 buckets dominate (half-life of about 6.6 buckets).
   */
  alpha: number;
  /** How many standard deviations from the baseline count as anomalous. */
  zThreshold: number;
  /** Buckets to learn from before alerting at all. */
  warmupBuckets: number;
  /** An anomaly must also differ from the baseline by at least this many events (ignores 2 -> 9). */
  minDelta: number;
  /**
   * While a series is anomalous the baseline is frozen, so an attack cannot teach the
   * baseline that the attack is normal. After this many anomalous buckets in a row the
   * new level is accepted as real (a deploy, a new client) and learning resumes.
   */
  maxFreezeBuckets: number;
  /** Also report sudden drops: an outage, or a log source that stopped sending. */
  detectDrops: boolean;
  /**
   * A drop must last this many buckets in a row before it is reported. Real outages persist;
   * a single empty minute on a quiet source is usually log batching, not an incident.
   */
  minDropBuckets: number;
  /**
   * Trend smoothing (Holt's double exponential smoothing). 0 = plain EWMA, which tracks only a
   * level and lags behind every ramp: on a morning traffic climb every minute is above the
   * lagging average, so z-scores drift up and ramps look like attacks. With a trend term the
   * baseline predicts level + trend for the next bucket.
   */
  trendBeta: number;
  /** Floor sigma at sqrt(mean) and 1 (see below). Turned off only to measure what it prevents. */
  sigmaFloor: boolean;
  /** Close empty buckets as zeros (see below). Turned off only to measure what it prevents. */
  fillGaps: boolean;
}

export const EWMA_DEFAULTS: EwmaOptions = {
  bucketSec: 60,
  alpha: 0.1,
  zThreshold: 4,
  warmupBuckets: 30,
  minDelta: 20,
  maxFreezeBuckets: 30,
  detectDrops: true,
  minDropBuckets: 3,
  trendBeta: 0.1,
  sigmaFloor: true,
  fillGaps: true,
};

/** Gaps longer than this restart the series instead of filling days of zero buckets. */
const MAX_GAP_BUCKETS = 24 * 60;

interface Series {
  bucketStart: number;
  count: number;
  /** Smoothed level. */
  mean: number;
  /** Smoothed change per bucket (0 when trendBeta is 0). */
  trend: number;
  /** Exponentially weighted variance of the forecast errors. */
  variance: number;
  learned: number;
  anomalyRun: number;
  dropRun: number;
  firing: 'spike' | 'drop' | null;
}

/** Which series an event belongs to. Each series gets its own baseline. */
export function seriesOf(e: NormalizedEvent): string[] {
  const keys = [`${e.source}:events`];
  if (e.eventType === 'auth.login' && e.outcome === 'failure') keys.push(`${e.source}:auth_failures`);
  if (e.http && e.http.status >= 400) keys.push(`${e.source}:http_errors`);
  return keys;
}

/**
 * Traffic baselines: flags minutes whose event count is far from what is normal for that series.
 *
 * Normal is an exponentially weighted moving average (EWMA) of past buckets, with an
 * exponentially weighted variance alongside it. A bucket's z-score is
 * (count - expected) / sigma, where expected = level + trend. These details stop it from crying wolf
 * (bench/baseline.ts measures each one):
 *
 * 1. Empty buckets are zeros. A series is closed bucket by bucket, including minutes with no
 *    events. Skipping them would make a quiet series look busy, and its first quiet minute
 *    after a burst would never be seen.
 * 2. A floor on sigma. Event counts are roughly Poisson, so variance is at least about the
 *    mean. A series that has been perfectly flat has a measured variance near zero, and
 *    any wobble would be "infinite sigma". sigma = max(measured, sqrt(mean), 1).
 * 3. The baseline freezes while anomalous (see maxFreezeBuckets), coasting on its trend.
 * 4. A trend term (trendBeta), so steady ramps are predicted instead of flagged.
 * 5. Drops must persist (minDropBuckets).
 *
 * The last bucket is not evaluated at end of input: it is usually incomplete and would look like a drop.
 */
export function createEwmaDetector(options: Partial<EwmaOptions> = {}): Detector {
  const opts = { ...EWMA_DEFAULTS, ...options };
  if (!(opts.alpha > 0 && opts.alpha <= 1)) throw new RangeError('alpha must be in (0, 1]');
  const bucketMs = opts.bucketSec * 1000;
  const series = new Map<string, Series>();

  /** The baseline's prediction for the next bucket. */
  const expected = (s: Series): number => Math.max(0, s.mean + s.trend);

  function learn(s: Series, x: number): void {
    if (s.learned === 0) {
      s.mean = x;
      s.trend = 0;
      s.variance = 0;
    } else {
      // Error-correction form of Holt's method. With trendBeta = 0 this is the plain
      // incremental EWMA mean and variance (West / Finch).
      const forecast = s.mean + s.trend;
      const err = x - forecast;
      s.mean = forecast + opts.alpha * err;
      s.trend += opts.alpha * opts.trendBeta * err;
      s.variance = (1 - opts.alpha) * (s.variance + opts.alpha * err * err);
    }
    s.learned += 1;
  }

  /** Frozen: keep predicting forward without learning from the anomaly. The trend is damped so it cannot run away. */
  function coast(s: Series): void {
    s.mean = Math.max(0, s.mean + s.trend);
    s.trend *= 0.9;
  }

  function closeBucket(key: string, s: Series, x: number, start: number): Detection | null {
    if (s.learned < opts.warmupBuckets) {
      learn(s, x);
      return null;
    }
    const exp = expected(s);
    const sigma = opts.sigmaFloor ? Math.max(Math.sqrt(s.variance), Math.sqrt(exp), 1) : Math.sqrt(s.variance) || 1e-9;
    const z = (x - exp) / sigma;
    const direction = z > 0 ? 'spike' : 'drop';
    const anomalous =
      Math.abs(z) >= opts.zThreshold && Math.abs(x - exp) >= opts.minDelta && (direction === 'spike' || opts.detectDrops);

    if (!anomalous) {
      s.anomalyRun = 0;
      s.dropRun = 0;
      s.firing = null;
      learn(s, x);
      return null;
    }

    s.anomalyRun += 1;
    s.dropRun = direction === 'drop' ? s.dropRun + 1 : 0;
    // Frozen baseline: learn nothing from the anomaly, until it has lasted long enough to be the new normal.
    if (s.anomalyRun > opts.maxFreezeBuckets) learn(s, x);
    else coast(s);
    if (direction === 'drop' && s.dropRun < opts.minDropBuckets) return null;
    if (s.firing === direction) return null;
    s.firing = direction;

    const severity: Severity = direction === 'drop' ? 'low' : Math.abs(z) >= 2 * opts.zThreshold ? 'medium' : 'low';
    const end = start + bucketMs;
    return {
      rule: direction === 'spike' ? 'traffic_spike' : 'traffic_drop',
      ts: new Date(end),
      severity,
      entity: `series=${key}`,
      srcIp: null,
      username: null,
      summary: `${key}: ${x} events in ${opts.bucketSec}s, expected ${exp.toFixed(1)} ± ${sigma.toFixed(1)} (z=${z.toFixed(1)})${direction === 'drop' ? `, ${s.dropRun} buckets in a row` : ''}`,
      details: {
        series: key,
        count: x,
        expected: Number(exp.toFixed(2)),
        baseline_sigma: Number(sigma.toFixed(2)),
        z: Number(z.toFixed(2)),
        bucket_start: new Date(start).toISOString(),
        bucket_sec: opts.bucketSec,
        ...(direction === 'drop' && { buckets_in_a_row: s.dropRun }),
      },
    };
  }

  return {
    name: 'traffic_baseline',
    stateSize: () => series.size,
    observe(event: NormalizedEvent): Detection[] {
      const tsMs = event.ts.getTime();
      const start = Math.floor(tsMs / bucketMs) * bucketMs;
      const out: Detection[] = [];
      for (const key of seriesOf(event)) {
        let s = series.get(key);
        if (!s) {
          s = { bucketStart: start, count: 0, mean: 0, trend: 0, variance: 0, learned: 0, anomalyRun: 0, dropRun: 0, firing: null };
          series.set(key, s);
        }
        if (start > s.bucketStart) {
          const gap = (start - s.bucketStart) / bucketMs;
          if (gap > MAX_GAP_BUCKETS) {
            // A gap of more than a day: the old baseline says little about now. Start learning again.
            Object.assign(s, { bucketStart: start, count: 0, mean: 0, trend: 0, variance: 0, learned: 0, anomalyRun: 0, dropRun: 0, firing: null });
          } else {
            const d = closeBucket(key, s, s.count, s.bucketStart);
            if (d) out.push(d);
            // Every empty bucket in between is a real zero.
            for (let b = s.bucketStart + bucketMs; opts.fillGaps && b < start; b += bucketMs) {
              const z = closeBucket(key, s, 0, b);
              if (z) out.push(z);
            }
            s.bucketStart = start;
            s.count = 0;
          }
        }
        // A late event (start < bucketStart) is counted in the current bucket.
        s.count += event.count;
      }
      return out;
    },
  };
}
