import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { prng } from '../bench/data.ts';
import { createEwmaDetector, type EwmaOptions } from '../src/detectors/ewma.ts';
import type { Detection } from '../src/detectors/types.ts';
import type { NormalizedEvent } from '../src/events/schema.ts';

const T0 = Date.parse('2026-12-18T00:00:00Z');

function ev(ms: number, count = 1): NormalizedEvent {
  return {
    ts: new Date(T0 + ms),
    source: 'nginx',
    eventType: 'http.request',
    outcome: null,
    srcIp: '10.0.0.1',
    srcPort: null,
    username: null,
    host: null,
    count,
    http: { method: 'GET', path: '/', protocol: 'HTTP/1.1', status: 200, bytes: 1, referrer: null, userAgent: null },
    attributes: {},
    raw: '',
    parserVersion: 1,
  };
}

/** One event per minute carrying that minute's count (count = 0 minutes get no event at all). */
function run(perMinute: number[], opts: Partial<EwmaOptions> = {}): Detection[] {
  const d = createEwmaDetector({ warmupBuckets: 20, ...opts });
  const out: Detection[] = [];
  perMinute.forEach((n, m) => {
    if (n > 0) out.push(...d.observe(ev(m * 60_000 + 1_000, n)));
  });
  // One more event to close the last real minute (end-of-input buckets are never evaluated).
  out.push(...d.observe(ev(perMinute.length * 60_000 + 1_000, 1)));
  return out.filter((x) => x.entity === 'series=nginx:events');
}

/** Noisy but steady traffic around `level` per minute. */
function steady(minutes: number, level: number, seed = 1): number[] {
  const r = prng(seed);
  return Array.from({ length: minutes }, () => Math.round(level + (r() - 0.5) * 2 * Math.sqrt(level)));
}

describe('EWMA traffic baseline', () => {
  it('stays quiet on steady, noisy traffic', () => {
    assert.deepEqual(run(steady(300, 200)), []);
  });

  it('flags a spike once, at the end of the anomalous minute', () => {
    const series = steady(60, 200);
    series.push(1500, 1400, 1450);
    series.push(...steady(20, 200, 2));
    const out = run(series);
    assert.equal(out.length, 1);
    assert.equal(out[0]!.rule, 'traffic_spike');
    assert.equal(out[0]!.ts.toISOString(), new Date(T0 + 61 * 60_000).toISOString());
    assert.equal(out[0]!.details['count'], 1500);
  });

  it('does not alert during warm-up', () => {
    assert.deepEqual(run([200, 200, 5000, 200], { warmupBuckets: 10 }), []);
  });

  it('treats empty minutes as zeros, so an outage is seen as a drop', () => {
    const series = [...steady(60, 200), 0, 0, 0, 0, 0, ...steady(5, 200, 3)];
    const out = run(series);
    assert.equal(out.length, 1);
    assert.equal(out[0]!.rule, 'traffic_drop');
    assert.equal(out[0]!.details['count'], 0);
  });

  it('can ignore drops', () => {
    assert.deepEqual(run([...steady(60, 200), 0, 0, ...steady(5, 200)], { detectDrops: false }), []);
  });

  it('floors sigma so a perfectly flat series does not alert on tiny wobbles', () => {
    // Variance is exactly 0 after 100 identical minutes; 100 -> 130 is z=3 with the sqrt(mean) floor.
    assert.deepEqual(run([...Array(100).fill(100), 130]), []);
  });

  it('ignores large z-scores on tiny absolute changes (minDelta)', () => {
    assert.deepEqual(run([...Array(60).fill(1), 12]), []);
  });

  it('freezes the baseline during a long attack, then accepts a lasting level shift', () => {
    const attack = Array(40).fill(1000);
    const out = run([...steady(60, 200), ...attack, ...Array(60).fill(1000), ...steady(30, 200, 4)], { maxFreezeBuckets: 30 });
    // One spike at the start. The frozen baseline keeps it anomalous for 30 minutes; it is not re-reported.
    assert.equal(out.filter((d) => d.rule === 'traffic_spike').length, 1);
    // After the level is accepted, going back to 200 is a genuine drop from the new normal.
    assert.equal(out.filter((d) => d.rule === 'traffic_drop').length, 1);
  });

  it('keeps separate baselines per series', () => {
    const d = createEwmaDetector({ warmupBuckets: 5 });
    const failure = (m: number): NormalizedEvent => ({ ...ev(m * 60_000), source: 'ssh', eventType: 'auth.login', outcome: 'failure', http: null });
    const out: Detection[] = [];
    for (let m = 0; m < 30; m++) out.push(...d.observe(failure(m)));
    for (let i = 0; i < 200; i++) out.push(...d.observe({ ...failure(30), count: 1 }));
    out.push(...d.observe(failure(31)));
    assert.deepEqual(out.map((x) => x.entity).sort(), ['series=ssh:auth_failures', 'series=ssh:events']);
  });
});
