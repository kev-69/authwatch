import { CountMinSketch } from '../algorithms/count-min-sketch.ts';
import { IndexedMinHeap, topK } from '../algorithms/min-heap.ts';
import type { NormalizedEvent } from '../events/schema.ts';
import type { Detection, Detector, Severity } from './types.ts';

export interface HeavyHitterOptions {
  /** How many top IPs to track per window. */
  k: number;
  /** Tumbling window length. */
  windowSec: number;
  /** An IP in the top K must also reach this many events in the window to be reported. */
  minCount: number;
  /**
   * exact: a Map of every IP's count, top K picked with a size-K min-heap at the window's end.
   * cms: a Count-Min Sketch plus a size-K heap of candidates, updated as events arrive.
   */
  mode: 'exact' | 'cms';
  /** CMS error: estimates exceed true counts by at most epsilon x (events in window), with probability 1 - delta. */
  epsilon?: number;
  delta?: number;
}

export const HEAVY_HITTER_DEFAULTS: HeavyHitterOptions = { k: 10, windowSec: 60, minCount: 600, mode: 'exact' };

interface Counter {
  add(ip: string, n: number): void;
  top(): { key: string; priority: number }[];
  reset(): void;
  /** Keys held: grows with distinct IPs for exact, fixed at K for CMS. */
  size(): number;
  errorBound(): number | null;
}

function exactCounter(k: number): Counter {
  const counts = new Map<string, number>();
  return {
    add: (ip, n) => void counts.set(ip, (counts.get(ip) ?? 0) + n),
    top: () => topK(counts, k),
    reset: () => counts.clear(),
    size: () => counts.size,
    errorBound: () => null,
  };
}

/**
 * The classic streaming heavy-hitters algorithm: every event updates the sketch, and the
 * IP's new estimate decides whether it enters the size-K heap of candidates. An IP outside
 * the heap enters only by beating the current minimum, so memory is the sketch plus K entries
 * whatever the number of distinct IPs.
 */
function cmsCounter(k: number, epsilon: number | undefined, delta: number | undefined): Counter {
  const sketch = new CountMinSketch({
    ...(epsilon !== undefined && { epsilon }),
    ...(delta !== undefined && { delta }),
  });
  const heap = new IndexedMinHeap<string>();
  return {
    add(ip, n) {
      const estimate = sketch.add(ip, n);
      if (heap.has(ip)) heap.update(ip, estimate);
      else if (heap.size < k) heap.push(ip, estimate);
      else if (estimate > heap.peek()!.priority) {
        heap.pop();
        heap.push(ip, estimate);
      }
    },
    top: () => heap.sortedDesc(),
    reset() {
      sketch.clear();
      heap.clear();
    },
    size: () => heap.size,
    errorBound: () => sketch.errorBound,
  };
}

/**
 * Heavy hitters: the IPs producing the most events in each tumbling window.
 *
 * Reports IPs that are both in the top K and above minCount. The top K alone is always
 * "someone" even on a quiet day; the absolute floor is what makes a report worth reading.
 *
 * Windows are tumbling (back to back, non-overlapping) and follow event time. A window
 * closes when the first event of a later window arrives, or at flush() for the last one.
 * A late event for an already-closed window is counted in the current one.
 */
export function createHeavyHittersDetector(options: Partial<HeavyHitterOptions> = {}): Detector {
  const opts = { ...HEAVY_HITTER_DEFAULTS, ...options };
  if (!Number.isInteger(opts.k) || opts.k < 1) throw new RangeError('k must be an integer >= 1');
  const windowMs = opts.windowSec * 1000;
  const counter = opts.mode === 'cms' ? cmsCounter(opts.k, opts.epsilon, opts.delta) : exactCounter(opts.k);
  let windowStart: number | null = null;
  let windowTotal = 0;

  function close(): Detection[] {
    if (windowStart === null) return [];
    const start = windowStart;
    const end = start + windowMs;
    const errorBound = counter.errorBound();
    const out: Detection[] = [];
    counter.top().forEach(({ key: ip, priority: count }, rank) => {
      if (count < opts.minCount) return;
      const severity: Severity = count >= 5 * opts.minCount ? 'medium' : 'low';
      out.push({
        rule: 'heavy_hitter',
        ts: new Date(end),
        severity,
        entity: `ip=${ip}`,
        srcIp: ip,
        username: null,
        summary: `${ip} produced ${count} events in ${opts.windowSec}s (rank ${rank + 1}, ${((100 * count) / windowTotal).toFixed(1)}% of traffic)`,
        details: {
          count,
          rank: rank + 1,
          k: opts.k,
          share: count / windowTotal,
          window_total: windowTotal,
          window_start: new Date(start).toISOString(),
          window_end: new Date(end).toISOString(),
          counting: opts.mode,
          ...(errorBound !== null && { max_overestimate: errorBound }),
        },
      });
    });
    counter.reset();
    windowTotal = 0;
    windowStart = null;
    return out;
  }

  return {
    name: 'heavy_hitters',
    stateSize: () => counter.size(),
    observe(event: NormalizedEvent): Detection[] {
      if (!event.srcIp) return [];
      const tsMs = event.ts.getTime();
      const start = Math.floor(tsMs / windowMs) * windowMs;
      let out: Detection[] = [];
      if (windowStart === null) windowStart = start;
      else if (start > windowStart) {
        out = close();
        windowStart = start;
      }
      counter.add(event.srcIp, event.count);
      windowTotal += event.count;
      return out;
    },
    flush: close,
  };
}
