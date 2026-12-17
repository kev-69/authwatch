/**
 * Deterministic synthetic data for tests and benchmarks. Same seed, same data, so results are reproducible.
 */

/** mulberry32: a tiny, fast, seedable PRNG returning floats in [0, 1). Not for cryptography. */
export function prng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Zipf-distributed ranks in [0, n): rank r is drawn with probability proportional to 1 / (r + 1)^s.
 * Real traffic looks like this: a few IPs send most requests, and a long tail sends a few each.
 * Inverse-CDF sampling with a precomputed table and binary search.
 */
export function zipf(n: number, s: number, random: () => number): () => number {
  const cdf = new Float64Array(n);
  let sum = 0;
  for (let i = 0; i < n; i++) {
    sum += 1 / (i + 1) ** s;
    cdf[i] = sum;
  }
  for (let i = 0; i < n; i++) cdf[i] = cdf[i]! / sum;
  return () => {
    const u = random();
    let lo = 0;
    let hi = n - 1;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (cdf[mid]! < u) lo = mid + 1;
      else hi = mid;
    }
    return lo;
  };
}

/** A fake IPv4 address for a rank: rank 0 -> 10.0.0.0, rank 1 -> 10.0.0.1, ... */
export function ipFor(rank: number): string {
  return `10.${(rank >>> 16) & 255}.${(rank >>> 8) & 255}.${rank & 255}`;
}
