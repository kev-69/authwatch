import { murmur3 } from './hash.ts';

/** 2^-r for every possible register value (0..33), to avoid Math.pow in hot loops. */
export const POW2_NEG: Float64Array = Float64Array.from({ length: 34 }, (_, r) => 2 ** -r);

/**
 * HyperLogLog: estimates how many distinct items were added, in a fixed m = 2^p bytes,
 * no matter how many items there are. Standard error is about 1.04 / sqrt(m):
 * p=8 -> 256 B, 6.5%; p=10 -> 1 KiB, 3.3%; p=12 -> 4 KiB, 1.6%; p=14 -> 16 KiB, 0.8%.
 *
 * Idea: hash each item to 32 random-looking bits. The first p bits choose a register; the
 * register remembers the longest run of leading zeros seen in the remaining bits. Seeing
 * a run of k zeros suggests about 2^k distinct items. Averaging over many registers
 * (harmonic mean) turns that very noisy guess into a good one.
 *
 * Duplicates cost nothing: the same item always hashes to the same register and the same run.
 * Two sketches merge by taking the max of each register, which is what makes windows of
 * per-bucket sketches possible. Items can never be removed.
 */
export class HyperLogLog {
  readonly p: number;
  readonly m: number;
  readonly registers: Uint8Array;
  readonly #alphaMM: number;

  constructor(p = 10) {
    if (!Number.isInteger(p) || p < 4 || p > 16) throw new RangeError('precision p must be an integer in 4..16');
    this.p = p;
    this.m = 1 << p;
    this.registers = new Uint8Array(this.m);
    this.#alphaMM = HyperLogLog.alphaMM(this.m);
  }

  /** Memory used by the registers, in bytes. */
  get bytes(): number {
    return this.m;
  }

  /** Add an item. Returns true if a register changed, that is, if the estimate may have changed. */
  add(item: string): boolean {
    return this.addHash(murmur3(item));
  }

  addHash(hash: number): boolean {
    const index = HyperLogLog.indexOf(hash, this.p);
    const rank = HyperLogLog.rankOf(hash, this.p);
    if (rank > this.registers[index]!) {
      this.registers[index] = rank;
      return true;
    }
    return false;
  }

  estimate(): number {
    return HyperLogLog.estimateRegisters(this.registers, this.#alphaMM);
  }

  /** Fold another sketch of the same precision into this one (union of the two sets). */
  merge(other: HyperLogLog): void {
    if (other.p !== this.p) throw new RangeError('cannot merge sketches of different precision');
    const r = this.registers;
    const o = other.registers;
    for (let i = 0; i < r.length; i++) if (o[i]! > r[i]!) r[i] = o[i]!;
  }

  clear(): void {
    this.registers.fill(0);
  }

  /** The register a hash goes to: its first p bits. */
  static indexOf(hash: number, p: number): number {
    return hash >>> (32 - p);
  }

  /** Position of the first 1-bit in the remaining 32 - p bits (1-based), capped when they are all zero. */
  static rankOf(hash: number, p: number): number {
    return Math.min(Math.clz32((hash << p) | 0) + 1, 32 - p + 1);
  }

  /** alphaMM = alpha_m * m^2 for these registers' m. */
  static estimateRegisters(registers: Uint8Array, alphaMM: number): number {
    const m = registers.length;
    let sum = 0;
    let zeros = 0;
    for (let i = 0; i < m; i++) {
      const r = registers[i]!;
      sum += POW2_NEG[r]!;
      if (r === 0) zeros += 1;
    }
    return HyperLogLog.estimateFromSum(sum, zeros, m, alphaMM);
  }

  /**
   * The estimate from sum(2^-register) and the number of zero registers. Callers that keep
   * these two up to date incrementally get an O(1) estimate instead of an O(m) scan.
   */
  static estimateFromSum(sum: number, zeros: number, m: number, alphaMM: number): number {
    const raw = alphaMM / sum;
    // Small range: while many registers are still empty, "linear counting" on the empty
    // fraction is far more accurate than the raw estimate. This is why HLL is near-exact
    // for small sets.
    if (raw <= 2.5 * m && zeros > 0) return m * Math.log(m / zeros);
    // Large range: with 32-bit hashes, collisions start to matter near 2^32 / 30 items.
    const two32 = 2 ** 32;
    if (raw > two32 / 30) return -two32 * Math.log(1 - raw / two32);
    return raw;
  }

  static alphaMM(m: number): number {
    const alpha = m === 16 ? 0.673 : m === 32 ? 0.697 : m === 64 ? 0.709 : 0.7213 / (1 + 1.079 / m);
    return alpha * m * m;
  }
}
