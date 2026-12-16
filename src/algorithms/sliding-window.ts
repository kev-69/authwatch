/**
 * Weighted event counts over a trailing time window, kept separately for each key.
 *
 * Time is event time: each key's window ends at the newest timestamp seen for that key,
 * not at the wall clock. Replaying a file therefore always produces the same counts.
 *
 * Every key stores the timestamps still inside its window, so memory is O(events in
 * window) per key. This is exact and fine for per-(IP, user) failure counting, because
 * windows are short and most keys see few events. sweep() drops idle keys; without it,
 * a scan from many IPs grows the map forever.
 */

interface Window {
  ts: number[];
  weight: number[];
  /** Index of the oldest live entry. Entries before it are expired and compacted away in batches. */
  head: number;
  sum: number;
}

export class SlidingWindowCounter<K> {
  readonly windowMs: number;
  readonly #windows = new Map<K, Window>();

  constructor(windowMs: number) {
    if (!(windowMs > 0)) throw new RangeError('windowMs must be positive');
    this.windowMs = windowMs;
  }

  /** Number of keys currently tracked. */
  get size(): number {
    return this.#windows.size;
  }

  /**
   * Record `weight` occurrences for `key` at `tsMs`, and return the key's total within the window.
   * A slightly out-of-order timestamp is inserted in order. One already older than the window is ignored.
   */
  add(key: K, tsMs: number, weight = 1): number {
    let w = this.#windows.get(key);
    if (!w) {
      w = { ts: [], weight: [], head: 0, sum: 0 };
      this.#windows.set(key, w);
    }
    const newest = w.ts.length > w.head ? w.ts[w.ts.length - 1]! : -Infinity;
    if (tsMs >= newest) {
      w.ts.push(tsMs);
      w.weight.push(weight);
    } else if (tsMs > newest - this.windowMs) {
      // Out of order but still inside the window: insert in order (binary search from head).
      let lo = w.head;
      let hi = w.ts.length;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (w.ts[mid]! <= tsMs) lo = mid + 1;
        else hi = mid;
      }
      w.ts.splice(lo, 0, tsMs);
      w.weight.splice(lo, 0, weight);
    } else {
      return w.sum;
    }
    w.sum += weight;
    this.#evict(w, w.ts[w.ts.length - 1]!);
    return w.sum;
  }

  /** The key's total within the window ending at `nowMs` (or at its newest event if that is later). */
  count(key: K, nowMs: number): number {
    const w = this.#windows.get(key);
    if (!w) return 0;
    this.#evict(w, nowMs);
    return w.sum;
  }

  /** Timestamp of the oldest event still inside the key's window, or null. */
  oldest(key: K): number | null {
    const w = this.#windows.get(key);
    return w && w.ts.length > w.head ? w.ts[w.head]! : null;
  }

  /** Remove keys with no events inside the window ending at `nowMs`. Returns the keys removed. */
  sweep(nowMs: number): K[] {
    const removed: K[] = [];
    for (const [key, w] of this.#windows) {
      this.#evict(w, nowMs);
      if (w.sum === 0) {
        this.#windows.delete(key);
        removed.push(key);
      }
    }
    return removed;
  }

  delete(key: K): void {
    this.#windows.delete(key);
  }

  /** The window is (nowMs - windowMs, nowMs]: an event exactly windowMs old has expired. */
  #evict(w: Window, nowMs: number): void {
    const cutoff = nowMs - this.windowMs;
    while (w.head < w.ts.length && w.ts[w.head]! <= cutoff) {
      w.sum -= w.weight[w.head]!;
      w.head += 1;
    }
    if (w.head === w.ts.length) {
      w.ts.length = 0;
      w.weight.length = 0;
      w.head = 0;
      w.sum = 0;
    } else if (w.head >= 64 && w.head * 2 >= w.ts.length) {
      w.ts.splice(0, w.head);
      w.weight.splice(0, w.head);
      w.head = 0;
    }
  }
}
