import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { ipFor, prng, zipf } from '../bench/data.ts';
import { CountMinSketch } from '../src/algorithms/count-min-sketch.ts';
import { ExactDistinctWindow, HllDistinctWindow } from '../src/algorithms/distinct-window.ts';
import { murmur3 } from '../src/algorithms/hash.ts';
import { HyperLogLog } from '../src/algorithms/hyperloglog.ts';
import { IndexedMinHeap, topK } from '../src/algorithms/min-heap.ts';

describe('murmur3', () => {
  it('is deterministic, seed-dependent and spreads similar keys evenly', () => {
    assert.equal(murmur3('root'), murmur3('root'));
    assert.notEqual(murmur3('root', 1), murmur3('root', 2));
    // 64 buckets, 64,000 near-identical keys: every bucket should get close to 1,000.
    const buckets = new Array<number>(64).fill(0);
    for (let i = 0; i < 64_000; i++) buckets[murmur3(`user${i}`) & 63]! += 1;
    assert.ok(Math.min(...buckets) > 850 && Math.max(...buckets) < 1150, `uneven: ${Math.min(...buckets)}..${Math.max(...buckets)}`);
  });
});

describe('HyperLogLog', () => {
  it('estimates within 3 standard errors across cardinalities', () => {
    for (const p of [8, 10, 12]) {
      const stdErr = 1.04 / Math.sqrt(2 ** p);
      for (const n of [10, 1_000, 50_000]) {
        const h = new HyperLogLog(p);
        for (let i = 0; i < n; i++) h.add(`item-${p}-${i}`);
        const err = Math.abs(h.estimate() - n) / n;
        assert.ok(err < 3 * stdErr + 0.01, `p=${p} n=${n}: estimate ${h.estimate().toFixed(0)}, error ${(100 * err).toFixed(1)}%`);
      }
    }
  });

  it('ignores duplicates and reports whether a register changed', () => {
    const h = new HyperLogLog(10);
    assert.equal(h.add('a'), true);
    assert.equal(h.add('a'), false);
    for (let i = 0; i < 100; i++) h.add('a');
    assert.equal(Math.round(h.estimate()), 1);
  });

  it('merges as a set union', () => {
    const a = new HyperLogLog(12);
    const b = new HyperLogLog(12);
    for (let i = 0; i < 6_000; i++) a.add(`x${i}`);
    for (let i = 3_000; i < 9_000; i++) b.add(`x${i}`);
    a.merge(b);
    assert.ok(Math.abs(a.estimate() - 9_000) / 9_000 < 0.05);
    assert.throws(() => a.merge(new HyperLogLog(10)));
  });
});

describe('distinct windows', () => {
  for (const make of [
    () => new ExactDistinctWindow(60_000),
    () => new HllDistinctWindow(60_000, { precision: 10, buckets: 6 }),
  ]) {
    const kind = make().kind;
    it(`${kind}: counts distinct items per key and forgets them after the window`, () => {
      const w = make();
      assert.equal(Math.round(w.add('ip', 'root', 0)), 1);
      assert.equal(Math.round(w.add('ip', 'root', 1_000)), 1);
      assert.equal(Math.round(w.add('ip', 'admin', 2_000)), 2);
      assert.equal(Math.round(w.add('other', 'x', 2_000)), 1);
      // 70s later: root and admin are both out of the window.
      assert.equal(Math.round(w.add('ip', 'oracle', 72_000)), 1);
      assert.equal(Math.round(w.count('ip', 72_000)), 1);
      assert.deepEqual(w.sweep(200_000).sort(), ['ip', 'other']);
      assert.equal(w.size, 0);
    });
  }

  it('exact: an item seen again stays in the window', () => {
    const w = new ExactDistinctWindow(60_000);
    w.add('ip', 'root', 0);
    w.add('ip', 'admin', 30_000);
    w.add('ip', 'root', 50_000);
    assert.equal(w.add('ip', 'x', 70_000), 3, 'root was refreshed at 50s; admin (30s) is still inside');
    assert.deepEqual(w.items('ip'), ['admin', 'root', 'x']);
  });

  it('hll: agrees with exact counting on a large random stream', () => {
    const exact = new ExactDistinctWindow(600_000);
    const hll = new HllDistinctWindow(600_000, { precision: 12, buckets: 10 });
    const rand = prng(7);
    let e = 0;
    let h = 0;
    for (let t = 0; t < 300_000; t += 10) {
      const user = `user${Math.floor(rand() * 20_000)}`;
      e = exact.add('ip', user, t);
      h = hll.add('ip', user, t);
    }
    assert.ok(Math.abs(h - e) / e < 0.05, `exact ${e}, hll ${h.toFixed(0)}`);
  });
});

describe('IndexedMinHeap', () => {
  it('pops in priority order and supports updates', () => {
    const heap = new IndexedMinHeap<string>();
    const rand = prng(1);
    const prios = new Map<string, number>();
    for (let i = 0; i < 500; i++) {
      const p = Math.floor(rand() * 1000);
      heap.push(`k${i}`, p);
      prios.set(`k${i}`, p);
    }
    for (let i = 0; i < 500; i += 3) {
      const p = Math.floor(rand() * 1000);
      heap.update(`k${i}`, p);
      prios.set(`k${i}`, p);
    }
    const popped: number[] = [];
    while (heap.size) popped.push(heap.pop()!.priority);
    assert.deepEqual(popped, [...prios.values()].sort((a, b) => a - b));
  });

  it('topK matches a full sort', () => {
    const rand = prng(2);
    const counts = new Map<string, number>();
    for (let i = 0; i < 2_000; i++) counts.set(`ip${i}`, Math.floor(rand() * 1e6));
    const expected = [...counts.values()].sort((a, b) => b - a).slice(0, 10);
    assert.deepEqual(topK(counts, 10).map((e) => e.priority), expected);
  });
});

describe('CountMinSketch', () => {
  it('never underestimates, and stays within epsilon x N on a skewed stream', () => {
    for (const conservative of [false, true]) {
      const cms = new CountMinSketch({ epsilon: 0.001, delta: 0.01, conservative });
      const truth = new Map<string, number>();
      const next = zipf(50_000, 1.1, prng(3));
      for (let i = 0; i < 200_000; i++) {
        const ip = ipFor(next());
        cms.add(ip);
        truth.set(ip, (truth.get(ip) ?? 0) + 1);
      }
      let over = 0;
      for (const [ip, n] of truth) {
        const est = cms.estimate(ip);
        assert.ok(est >= n, 'underestimate');
        if (est - n > cms.errorBound) over += 1;
      }
      // The bound may fail for at most a delta fraction of items.
      assert.ok(over / truth.size <= 0.01, `${over} of ${truth.size} items beyond the bound`);
    }
  });

  it('uses independent rows: no item shares every counter with another (regression)', () => {
    // A narrow table (width 272) makes correlated row hashes visible: with h1 + i x h2,
    // 9 of 100,000 IPs shared all 5 counters with one of the top 10 IPs.
    const cms = new CountMinSketch({ epsilon: 0.01, delta: 0.01 });
    const top = new Set(Array.from({ length: 10 }, (_, r) => cms.columns(ipFor(r)).join(',')));
    let full = 0;
    for (let r = 10; r < 100_000; r++) if (top.has(cms.columns(ipFor(r)).join(','))) full += 1;
    assert.equal(full, 0);
  });

  it('sizes its table from epsilon and delta', () => {
    const cms = new CountMinSketch({ epsilon: 0.01, delta: 0.05 });
    assert.equal(cms.width, Math.ceil(Math.E / 0.01));
    assert.equal(cms.depth, Math.ceil(Math.log(20)));
    assert.equal(cms.bytes, cms.width * cms.depth * 4);
  });
});
