import { murmur3 } from './hash.ts';

/**
 * Count-Min Sketch: approximate counts for any number of distinct items in fixed memory.
 *
 * A grid of `depth` rows x `width` counters. Each row has its own hash function. Adding an
 * item increments one counter per row; its estimated count is the minimum of those counters.
 * Other items that collide with it inflate counters, never deflate them, so:
 *
 *   true count <= estimate <= true count + epsilon x total     (with probability 1 - delta)
 *   width = ceil(e / epsilon), depth = ceil(ln(1 / delta))
 *
 * It never underestimates, which suits heavy-hitter detection: a heavy item is never missed,
 * though a light one can occasionally look heavier than it is.
 *
 * Conservative update (on by default) only raises the counters that are at the current
 * minimum. That keeps every guarantee and noticeably reduces overestimation.
 */
export class CountMinSketch {
  readonly width: number;
  readonly depth: number;
  readonly epsilon: number;
  readonly delta: number;
  readonly conservative: boolean;
  readonly #table: Uint32Array;
  readonly #cols: Uint32Array;
  readonly #seeds: Uint32Array;
  #total = 0;

  constructor(options: { epsilon?: number; delta?: number; conservative?: boolean } = {}) {
    this.epsilon = options.epsilon ?? 0.001;
    this.delta = options.delta ?? 0.01;
    if (!(this.epsilon > 0 && this.epsilon < 1) || !(this.delta > 0 && this.delta < 1)) {
      throw new RangeError('epsilon and delta must be in (0, 1)');
    }
    this.width = Math.ceil(Math.E / this.epsilon);
    this.depth = Math.ceil(Math.log(1 / this.delta));
    this.conservative = options.conservative ?? true;
    this.#table = new Uint32Array(this.width * this.depth);
    this.#cols = new Uint32Array(this.depth);
    // One independent hash function per row: murmur3 with a different seed each.
    this.#seeds = Uint32Array.from({ length: this.depth }, (_, i) => murmur3(`cms-row-${i}`, 0x9747b28c));
  }

  get bytes(): number {
    return this.#table.byteLength;
  }

  /** Sum of all counts added: the N in the error bound epsilon x N. */
  get total(): number {
    return this.#total;
  }

  /** Worst-case overestimate at the current total (holds with probability 1 - delta). */
  get errorBound(): number {
    return Math.ceil(this.epsilon * this.#total);
  }

  /**
   * One independently seeded hash per row.
   *
   * The popular shortcut (Kirsch-Mitzenmacher: derive row i's column as h1 + i x h2 from two
   * hashes) was used first and failed the benchmark. Two items that agree on h1 and h2 modulo
   * the width collide in EVERY row at once, which happens with probability 1/width^2, not
   * 1/width^depth. At width 272 that is 1 in 74,000, so on 100,000 IPs, 9 tail IPs inherited
   * a top-10 IP's entire count and were reported as heavy hitters. The error bound assumes
   * independent rows; depth hashes instead of 2 is the price of keeping it.
   */
  #locate(item: string): void {
    for (let i = 0; i < this.depth; i++) {
      this.#cols[i] = i * this.width + (murmur3(item, this.#seeds[i]!) % this.width);
    }
  }

  /** The column `item` maps to in each row (for tests and diagnostics). */
  columns(item: string): number[] {
    this.#locate(item);
    return Array.from(this.#cols, (c, i) => c - i * this.width);
  }

  /** Add `count` occurrences of `item`; returns its new estimate. */
  add(item: string, count = 1): number {
    this.#locate(item);
    this.#total += count;
    const t = this.#table;
    let min = Infinity;
    for (let i = 0; i < this.depth; i++) min = Math.min(min, t[this.#cols[i]!]!);
    const target = min + count;
    for (let i = 0; i < this.depth; i++) {
      const c = this.#cols[i]!;
      if (!this.conservative) t[c] = t[c]! + count;
      else if (t[c]! < target) t[c] = target;
    }
    return this.conservative ? target : this.#minAt();
  }

  estimate(item: string): number {
    this.#locate(item);
    return this.#minAt();
  }

  clear(): void {
    this.#table.fill(0);
    this.#total = 0;
  }

  #minAt(): number {
    let min = Infinity;
    for (let i = 0; i < this.depth; i++) min = Math.min(min, this.#table[this.#cols[i]!]!);
    return min;
  }
}
