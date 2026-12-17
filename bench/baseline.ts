/**
 * Ablation study for the EWMA traffic baseline: what does each safeguard buy?
 *
 *   npm run bench:baseline
 *
 * Three days of synthetic per-minute traffic with a day/night cycle (about 40 requests a
 * minute at night, 400 at the afternoon peak) and Poisson-like noise, plus labelled
 * incidents. A detection counts as a true positive if it falls inside an incident (or up
 * to 2 minutes after it starts being visible); anything else is a false positive.
 */
import { createEwmaDetector, type EwmaOptions } from '../src/detectors/ewma.ts';
import type { Detection } from '../src/detectors/types.ts';
import type { NormalizedEvent } from '../src/events/schema.ts';
import { prng } from './data.ts';

const MINUTES = 3 * 24 * 60;
const T0 = Date.parse('2026-12-01T00:00:00Z');

interface Incident {
  name: string;
  start: number;
  minutes: number;
  /** Multiplier on normal traffic (0 = outage). */
  factor: number;
}

const incidents: Incident[] = [
  { name: 'burst 5x, 10 min (night)', start: 1 * 60 + 30, minutes: 10, factor: 5 },
  { name: 'burst 3x, 5 min (peak)', start: 15 * 60, minutes: 5, factor: 3 },
  { name: 'outage, 15 min', start: 24 * 60 + 10 * 60, minutes: 15, factor: 0 },
  { name: 'long attack 4x, 3 hours', start: 24 * 60 + 20 * 60, minutes: 180, factor: 4 },
  { name: 'burst 8x, 3 min', start: 48 * 60 + 9 * 60, minutes: 3, factor: 8 },
];

// --- generate the series -----------------------------------------------------
const random = prng(2026);
const gauss = (): number => {
  // Box-Muller
  const u = Math.max(random(), 1e-12);
  return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * random());
};
const counts: number[] = [];
for (let m = 0; m < MINUTES; m++) {
  const hour = (m / 60) % 24;
  // Night trough at 03:00, afternoon peak at 15:00.
  const level = 220 - 180 * Math.cos(((hour - 3) / 24) * 2 * Math.PI);
  let n = Math.max(0, Math.round(level + Math.sqrt(level) * gauss()));
  for (const inc of incidents) if (m >= inc.start && m < inc.start + inc.minutes) n = Math.round(n * inc.factor);
  // A quiet log source: occasional minutes with no events at all at night (small sites do this).
  if (level < 50 && random() < 0.02) n = 0;
  counts.push(n);
}

function event(minute: number, count: number): NormalizedEvent {
  return {
    ts: new Date(T0 + minute * 60_000 + 500),
    source: 'nginx',
    eventType: 'http.request',
    outcome: null,
    srcIp: '10.0.0.1',
    srcPort: null,
    username: null,
    host: null,
    count,
    http: null,
    attributes: {},
    raw: '',
    parserVersion: 1,
  };
}

function evaluate(opts: Partial<EwmaOptions>): { tp: number; fp: number; caught: string[]; missed: string[] } {
  const d = createEwmaDetector(opts);
  const out: Detection[] = [];
  counts.forEach((n, m) => {
    if (n > 0) out.push(...d.observe(event(m, n)));
  });
  out.push(...d.observe(event(MINUTES, 1)));
  const minuteOf = (x: Detection): number => (x.ts.getTime() - T0) / 60_000 - 1;
  const hits = new Set<string>();
  let tp = 0;
  let fp = 0;
  for (const x of out) {
    const m = minuteOf(x);
    const inc = incidents.find((i) => m >= i.start && m < i.start + i.minutes + 2);
    if (inc) {
      tp += 1;
      hits.add(inc.name);
    } else fp += 1;
  }
  return { tp, fp, caught: [...hits], missed: incidents.map((i) => i.name).filter((n) => !hits.has(n)) };
}

const NAIVE: Partial<EwmaOptions> = {
  zThreshold: 3, sigmaFloor: false, maxFreezeBuckets: 0, fillGaps: false, minDelta: 0, minDropBuckets: 1, trendBeta: 0,
};
const variants: [string, Partial<EwmaOptions>][] = [
  ['naive EWMA: z>=3, no safeguards', NAIVE],
  ['+ sigma floor', { ...NAIVE, sigmaFloor: true }],
  ['+ minDelta 20', { ...NAIVE, sigmaFloor: true, minDelta: 20 }],
  ['+ gap filling (empty minutes are zeros)', { ...NAIVE, sigmaFloor: true, minDelta: 20, fillGaps: true }],
  ['+ baseline freeze (30 buckets)', { ...NAIVE, sigmaFloor: true, minDelta: 20, fillGaps: true, maxFreezeBuckets: 30 }],
  ['+ drops must last 3 minutes', { ...NAIVE, sigmaFloor: true, minDelta: 20, fillGaps: true, maxFreezeBuckets: 30, minDropBuckets: 3 }],
  ['+ trend term (Holt, beta 0.1)', { ...NAIVE, sigmaFloor: true, minDelta: 20, fillGaps: true, maxFreezeBuckets: 30, minDropBuckets: 3, trendBeta: 0.1 }],
  ['+ z>=4 (the defaults)', {}],
  ['defaults, z>=5', { zThreshold: 5 }],
];

console.log(`## EWMA ablation: ${MINUTES.toLocaleString('en-US')} minutes, ${incidents.length} labelled incidents\n`);
console.log('| configuration | detections | true positives | false positives | incidents caught | missed |');
console.log('| --- | --- | --- | --- | --- | --- |');
for (const [label, opts] of variants) {
  const r = evaluate(opts);
  console.log(`| ${label} | ${r.tp + r.fp} | ${r.tp} | ${r.fp} | ${r.caught.length}/${incidents.length} | ${r.missed.join('; ') || '-'} |`);
}
