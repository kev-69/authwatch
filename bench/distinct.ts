/**
 * Exact sets vs HyperLogLog for distinct counting: accuracy, memory and speed.
 *
 *   npm run bench:distinct
 *
 * Memory is what each structure retains (see measure.ts), including Map and object
 * overhead and typed-array registers, not just theoretical bytes.
 */
import { ExactDistinctWindow, HllDistinctWindow, type DistinctWindow } from '../src/algorithms/distinct-window.ts';
import { HyperLogLog } from '../src/algorithms/hyperloglog.ts';
import { fmtBytes, measure } from './measure.ts';

// ---------------------------------------------------------------------------
console.log('## HyperLogLog accuracy (one sketch, mean absolute error over trials)\n');
console.log('| distinct items | p=8 (256 B) | p=10 (1 KiB) | p=12 (4 KiB) | p=14 (16 KiB) |');
console.log('| --- | --- | --- | --- | --- |');
for (const n of [10, 100, 1_000, 10_000, 100_000, 1_000_000]) {
  const trials = n >= 1_000_000 ? 2 : 6;
  const cells: string[] = [];
  for (const p of [8, 10, 12, 14]) {
    let sumErr = 0;
    for (let t = 0; t < trials; t++) {
      const h = new HyperLogLog(p);
      for (let i = 0; i < n; i++) h.add(`t${t}-u${i}`);
      sumErr += Math.abs(h.estimate() - n) / n;
    }
    cells.push(`${((100 * sumErr) / trials).toFixed(2)}%`);
  }
  console.log(`| ${n.toLocaleString('en-US')} | ${cells.join(' | ')} |`);
}
console.log(`\nTheory: standard error 1.04/sqrt(2^p) = ${[8, 10, 12, 14].map((p) => `${((104 / Math.sqrt(2 ** p))).toFixed(1)}%`).join(', ')}.`);

// ---------------------------------------------------------------------------
interface Scenario {
  name: string;
  keys: number;
  itemsPerKey: number;
}

const scenarios: Scenario[] = [
  { name: 'SSH spraying: 10,000 IPs x 20 usernames', keys: 10_000, itemsPerKey: 20 },
  { name: 'Mixed: 1,000 IPs x 500 usernames', keys: 1_000, itemsPerKey: 500 },
  { name: 'Web scanners: 100 IPs x 20,000 distinct paths', keys: 100, itemsPerKey: 20_000 },
];

const makers: [string, (windowMs: number) => DistinctWindow][] = [
  ['exact Map', (w) => new ExactDistinctWindow(w)],
  ['HLL p=8, 10 buckets', (w) => new HllDistinctWindow(w, { precision: 8, buckets: 10 })],
  ['HLL p=10, 10 buckets', (w) => new HllDistinctWindow(w, { precision: 10, buckets: 10 })],
  ['HLL p=8, 1 bucket', (w) => new HllDistinctWindow(w, { precision: 8, buckets: 1 })],
];

console.log('\n## Distinct-count windows: memory and speed\n');
console.log('All items arrive within one 10-minute window. Error = mean absolute error of the final count per key.\n');
console.log('| scenario | structure | memory | per key | adds/s | error |');
console.log('| --- | --- | --- | --- | --- | --- |');
for (const sc of scenarios) {
  const total = sc.keys * sc.itemsPerKey;
  // Build the items first, so their strings are not counted as the structure's memory.
  const items: string[] = Array.from({ length: sc.itemsPerKey }, (_, i) => `user-${i}-${(i * 2654435761) >>> 0}`);
  const keys: string[] = Array.from({ length: sc.keys }, (_, i) => `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`);
  for (const [label, make] of makers) {
    const m = measure(
      () => {
        const w = make(600_000);
        // Interleave keys the way a real stream would; timestamps spread over 5 minutes.
        let t = 0;
        for (let i = 0; i < sc.itemsPerKey; i++) {
          for (let k = 0; k < sc.keys; k++) w.add(keys[k]!, items[i]!, Math.floor((t++ / total) * 300_000));
        }
        return w;
      },
      (w) => {
        let err = 0;
        for (const k of keys) err += Math.abs(w.count(k, 300_000) - sc.itemsPerKey) / sc.itemsPerKey;
        return err / sc.keys;
      },
    );
    console.log(
      `| ${sc.name} | ${label} | ${fmtBytes(m.bytes)} | ${fmtBytes(m.bytes / sc.keys)} | ${(total / m.seconds / 1e6).toFixed(2)}M | ${(100 * m.result).toFixed(2)}% |`,
    );
  }
}
