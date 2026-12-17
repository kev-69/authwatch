/**
 * Exact counting vs Count-Min Sketch + heap for top-K heavy hitters.
 *
 *   npm run bench:hh
 *
 * One window of Zipf-distributed traffic (a few IPs send most requests, a long tail sends
 * a few each). Compares memory, speed, whether the right top 10 are found, and count error.
 */
import { CountMinSketch } from '../src/algorithms/count-min-sketch.ts';
import { IndexedMinHeap, topK } from '../src/algorithms/min-heap.ts';
import { ipFor, prng, zipf } from './data.ts';
import { fmtBytes, measure } from './measure.ts';

const K = 10;
const EVENTS = 2_000_000;

console.log(`## Heavy hitters: top ${K} of ${EVENTS.toLocaleString('en-US')} events\n`);
console.log('| distinct IPs | zipf s | method | memory | events/s | top-10 recall | max error in top 10 | bound (eps x N) |');
console.log('| --- | --- | --- | --- | --- | --- | --- | --- |');

for (const [distinctIps, s] of [[100_000, 1.1], [1_000_000, 1.1], [1_000_000, 0.8]] as const) {
  // Pre-generate the stream so generation time and memory are not measured.
  const next = zipf(distinctIps, s, prng(42));
  const stream: string[] = Array.from({ length: EVENTS }, () => ipFor(next()));
  const row = (method: string, bytes: number, seconds: number, rest: string): void =>
    console.log(`| ${distinctIps.toLocaleString('en-US')} | ${s} | ${method} | ${fmtBytes(bytes)} | ${(EVENTS / seconds / 1e6).toFixed(1)}M | ${rest} |`);

  // Exact: count everything, then pick the top K with a size-K min-heap.
  const exact = measure(
    () => {
      const counts = new Map<string, number>();
      for (const ip of stream) counts.set(ip, (counts.get(ip) ?? 0) + 1);
      return counts;
    },
    (counts) => ({ top: topK(counts, K), truth: new Map(counts) }),
  );
  const truth = exact.result.truth;
  const exactSet = new Set(exact.result.top.map((e) => e.key));
  row('exact Map + heap', exact.bytes, exact.seconds, '10/10 | 0 | -');

  for (const epsilon of [0.01, 0.001, 0.0001]) {
    const cms = measure(
      () => {
        const sketch = new CountMinSketch({ epsilon, delta: 0.01 });
        const heap = new IndexedMinHeap<string>();
        for (const ip of stream) {
          const est = sketch.add(ip);
          if (heap.has(ip)) heap.update(ip, est);
          else if (heap.size < K) heap.push(ip, est);
          else if (est > heap.peek()!.priority) {
            heap.pop();
            heap.push(ip, est);
          }
        }
        return { sketch, heap };
      },
      ({ sketch, heap }) => ({ top: heap.sortedDesc(), tableBytes: sketch.bytes, bound: sketch.errorBound }),
    );
    const { top, tableBytes, bound } = cms.result;
    const recall = top.filter((e) => exactSet.has(e.key)).length;
    const maxErr = Math.max(...top.map((e) => e.priority - (truth.get(e.key) ?? 0)));
    row(`CMS eps=${epsilon} (${fmtBytes(tableBytes)} table) + heap`, cms.bytes, cms.seconds, `${recall}/10 | ${maxErr} | ${bound}`);
  }
}
