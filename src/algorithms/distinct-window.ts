import { murmur3 } from './hash.ts';
import { HyperLogLog, POW2_NEG } from './hyperloglog.ts';

/**
 * "How many distinct items has this key produced in the trailing window?", for example
 * distinct usernames tried by one IP in the last 10 minutes.
 *
 * Two implementations with the same interface, so detectors and benchmarks can swap them.
 */
export interface DistinctWindow {
  /** Record `item` for `key` at `tsMs`. Returns the key's distinct count in the window ending at `tsMs`. */
  add(key: string, item: string, tsMs: number): number;
  /** The key's distinct count in the window ending at `nowMs`, without adding anything. */
  count(key: string, nowMs: number): number;
  /** Drop keys with nothing left in the window ending at `nowMs`. Returns the keys removed. */
  sweep(nowMs: number): string[];
  delete(key: string): void;
  /** Number of keys tracked. */
  readonly size: number;
  readonly kind: 'exact' | 'hll';
}

/**
 * Exact: per key, a Map from item to the last time it was seen.
 *
 * A JavaScript Map iterates in insertion order. Deleting and re-inserting an item on every
 * sighting keeps the map ordered by last-seen time, oldest first, so expiring old items
 * only ever looks at the front: amortised O(1) per add.
 *
 * Memory grows with the number of distinct items per key.
 */
export class ExactDistinctWindow implements DistinctWindow {
  readonly kind = 'exact';
  readonly #windowMs: number;
  readonly #keys = new Map<string, Map<string, number>>();

  constructor(windowMs: number) {
    this.#windowMs = windowMs;
  }

  get size(): number {
    return this.#keys.size;
  }

  add(key: string, item: string, tsMs: number): number {
    let items = this.#keys.get(key);
    if (!items) {
      items = new Map();
      this.#keys.set(key, items);
    }
    const prev = items.get(item);
    // A late (out-of-order) sighting never moves an item's last-seen time backwards.
    const last = prev === undefined ? tsMs : Math.max(prev, tsMs);
    items.delete(item);
    items.set(item, last);
    this.#evict(items, tsMs);
    return items.size;
  }

  count(key: string, nowMs: number): number {
    const items = this.#keys.get(key);
    if (!items) return 0;
    this.#evict(items, nowMs);
    return items.size;
  }

  /** The key's items, most recently seen last. */
  items(key: string): string[] {
    return [...(this.#keys.get(key)?.keys() ?? [])];
  }

  sweep(nowMs: number): string[] {
    const removed: string[] = [];
    for (const [key, items] of this.#keys) {
      this.#evict(items, nowMs);
      if (items.size === 0) {
        this.#keys.delete(key);
        removed.push(key);
      }
    }
    return removed;
  }

  delete(key: string): void {
    this.#keys.delete(key);
  }

  #evict(items: Map<string, number>, nowMs: number): void {
    const cutoff = nowMs - this.#windowMs;
    for (const [item, seen] of items) {
      if (seen > cutoff) break;
      items.delete(item);
    }
  }
}

interface Bucket {
  start: number;
  registers: Uint8Array;
}

interface HllKeyState {
  buckets: Bucket[];
  /** Register-wise max of all live buckets: the HLL of the whole window. */
  merged: Uint8Array;
  /** sum(2^-merged[i]) and the count of zero registers, kept up to date for an O(1) estimate. */
  sum: number;
  zeros: number;
}

/**
 * Approximate: per key, one small HyperLogLog per time bucket (by default 10 buckets per window).
 *
 * HLL cannot remove items, so a single sketch cannot slide. Instead, each bucket covers
 * windowMs / buckets of time and whole buckets expire. The window's HLL is the union of the
 * live buckets, which for HLL is the register-wise max. The window edge is therefore
 * accurate to one bucket.
 *
 * Making it fast: a naive version re-merges every bucket (buckets x 2^p reads) and rescans
 * the merged registers (2^p reads) on every change. Instead, each key keeps the merged
 * registers plus the two numbers the estimate needs (sum of 2^-register, zero count), and
 * updates them in O(1) when a register rises. A full re-merge only happens when a bucket
 * expires, at most once per bucket length per key.
 *
 * Memory per key is (buckets + 1) x 2^p bytes whatever the number of items. That only
 * beats the exact Map when keys see many distinct items; bench/distinct.ts measures where.
 */
export class HllDistinctWindow implements DistinctWindow {
  readonly kind = 'hll';
  readonly #windowMs: number;
  readonly #bucketMs: number;
  readonly #p: number;
  readonly #m: number;
  readonly #keys = new Map<string, HllKeyState>();
  readonly #alphaMM: number;

  constructor(windowMs: number, options: { precision?: number; buckets?: number } = {}) {
    const buckets = options.buckets ?? 10;
    const p = options.precision ?? 8;
    if (!Number.isInteger(p) || p < 4 || p > 16) throw new RangeError('precision must be an integer in 4..16');
    this.#windowMs = windowMs;
    this.#bucketMs = windowMs / buckets;
    this.#p = p;
    this.#m = 1 << p;
    this.#alphaMM = HyperLogLog.alphaMM(this.#m);
  }

  get size(): number {
    return this.#keys.size;
  }

  /** Register bytes held by all keys (excludes Map and object overhead). */
  get registerBytes(): number {
    let n = 0;
    for (const s of this.#keys.values()) n += (s.buckets.length + 1) * this.#m;
    return n;
  }

  add(key: string, item: string, tsMs: number): number {
    let state = this.#keys.get(key);
    if (!state) {
      state = { buckets: [], merged: new Uint8Array(this.#m), sum: this.#m, zeros: this.#m };
      this.#keys.set(key, state);
    }
    const start = Math.floor(tsMs / this.#bucketMs) * this.#bucketMs;
    const newest = state.buckets.at(-1);
    let bucket: Bucket | undefined;
    if (!newest || start > newest.start) {
      bucket = { start, registers: new Uint8Array(this.#m) };
      state.buckets.push(bucket);
      this.#evict(state, tsMs);
    } else {
      bucket = state.buckets.findLast((b) => b.start === start);
      if (!bucket) {
        // Out of order. Still inside the window: its own bucket, in order. Older: dropped.
        if (start <= newest.start - this.#windowMs) return this.#estimate(state);
        bucket = { start, registers: new Uint8Array(this.#m) };
        state.buckets.splice(state.buckets.findIndex((b) => b.start > start), 0, bucket);
      }
    }

    const hash = murmur3(item);
    const index = HyperLogLog.indexOf(hash, this.#p);
    const rank = HyperLogLog.rankOf(hash, this.#p);
    if (rank > bucket.registers[index]!) bucket.registers[index] = rank;
    const old = state.merged[index]!;
    if (rank > old) {
      state.merged[index] = rank;
      state.sum += POW2_NEG[rank]! - POW2_NEG[old]!;
      if (old === 0) state.zeros -= 1;
    }
    return this.#estimate(state);
  }

  count(key: string, nowMs: number): number {
    const state = this.#keys.get(key);
    if (!state) return 0;
    this.#evict(state, nowMs);
    return this.#estimate(state);
  }

  sweep(nowMs: number): string[] {
    const removed: string[] = [];
    for (const [key, state] of this.#keys) {
      this.#evict(state, nowMs);
      if (state.buckets.length === 0) {
        this.#keys.delete(key);
        removed.push(key);
      }
    }
    return removed;
  }

  delete(key: string): void {
    this.#keys.delete(key);
  }

  /** A bucket expires once its whole time span is older than the window; then rebuild the merged registers. */
  #evict(state: HllKeyState, nowMs: number): void {
    const cutoff = nowMs - this.#windowMs;
    let n = 0;
    while (n < state.buckets.length && state.buckets[n]!.start + this.#bucketMs <= cutoff) n++;
    if (n === 0) return;
    state.buckets.splice(0, n);
    const merged = state.merged;
    merged.fill(0);
    for (const b of state.buckets) {
      const r = b.registers;
      for (let i = 0; i < r.length; i++) if (r[i]! > merged[i]!) merged[i] = r[i]!;
    }
    let sum = 0;
    let zeros = 0;
    for (let i = 0; i < merged.length; i++) {
      sum += POW2_NEG[merged[i]!]!;
      if (merged[i] === 0) zeros += 1;
    }
    state.sum = sum;
    state.zeros = zeros;
  }

  #estimate(state: HllKeyState): number {
    if (state.zeros === this.#m) return 0;
    return HyperLogLog.estimateFromSum(state.sum, state.zeros, this.#m, this.#alphaMM);
  }
}
