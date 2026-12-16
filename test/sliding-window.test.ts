import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { SlidingWindowCounter } from '../src/algorithms/sliding-window.ts';

describe('SlidingWindowCounter', () => {
  it('counts events inside the trailing window and expires older ones', () => {
    const w = new SlidingWindowCounter<string>(10_000);
    assert.equal(w.add('a', 0), 1);
    assert.equal(w.add('a', 5_000), 2);
    assert.equal(w.add('a', 9_999), 3);
    // The window is (now - 10s, now]: the event at t=0 expires at exactly t=10s.
    assert.equal(w.add('a', 10_000), 3);
    assert.equal(w.oldest('a'), 5_000);
    assert.equal(w.count('a', 30_000), 0);
  });

  it('keeps keys independent and supports weights', () => {
    const w = new SlidingWindowCounter<string>(1_000);
    w.add('a', 0, 5);
    assert.equal(w.add('b', 0), 1);
    assert.equal(w.count('a', 500), 5);
  });

  it('inserts slightly out-of-order events in order and ignores ones older than the window', () => {
    const w = new SlidingWindowCounter<string>(10_000);
    w.add('a', 20_000);
    assert.equal(w.add('a', 15_000), 2, 'inside the window');
    assert.equal(w.oldest('a'), 15_000);
    assert.equal(w.add('a', 5_000), 2, 'too old: ignored');
    assert.equal(w.add('a', 26_000), 2, 'the 15s event expires at 25s');
  });

  it('sweeps idle keys', () => {
    const w = new SlidingWindowCounter<number>(1_000);
    w.add(1, 0);
    w.add(2, 5_000);
    assert.deepEqual(w.sweep(5_500), [1]);
    assert.equal(w.size, 1);
  });

  it('stays correct across internal compaction', () => {
    const w = new SlidingWindowCounter<string>(100);
    let last = 0;
    for (let t = 0; t < 10_000; t++) last = w.add('a', t);
    assert.equal(last, 100);
    assert.equal(w.oldest('a'), 9_900);
  });
});
