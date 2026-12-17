/**
 * MurmurHash3 (x86, 32-bit) over a string's UTF-16 code units, two units per 32-bit block.
 *
 * Sketches need a fast hash whose output bits look uniformly random: HyperLogLog reads
 * leading zeros, and Count-Min Sketch needs counters picked evenly. String.hashCode-style
 * hashes (h * 31 + c) fail that badly on short, similar keys such as "user1", "user2".
 *
 * Not byte-compatible with murmur3 over UTF-8, which nothing here needs.
 */
export function murmur3(str: string, seed = 0): number {
  const c1 = 0xcc9e2d51;
  const c2 = 0x1b873593;
  const len = str.length;
  let h = seed | 0;
  let i = 0;
  for (; i + 1 < len; i += 2) {
    let k = (str.charCodeAt(i) & 0xffff) | ((str.charCodeAt(i + 1) & 0xffff) << 16);
    k = Math.imul(k, c1);
    k = (k << 15) | (k >>> 17);
    k = Math.imul(k, c2);
    h ^= k;
    h = (h << 13) | (h >>> 19);
    h = (Math.imul(h, 5) + 0xe6546b64) | 0;
  }
  if (i < len) {
    let k = str.charCodeAt(i) & 0xffff;
    k = Math.imul(k, c1);
    k = (k << 15) | (k >>> 17);
    k = Math.imul(k, c2);
    h ^= k;
  }
  // Finalizer ("fmix32"): every input bit affects every output bit.
  h ^= len * 2;
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b);
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35);
  h ^= h >>> 16;
  return h >>> 0;
}
