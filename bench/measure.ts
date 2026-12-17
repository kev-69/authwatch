/**
 * Memory retained by a data structure, measured robustly.
 *
 * Comparing heap size before and after building is unreliable: the garbage collector may
 * free unrelated memory in between, giving small or even negative numbers. Instead, measure
 * with the structure alive, drop it, collect, and measure again. The difference is exactly
 * what the structure keeps alive.
 *
 * Counts heapUsed + arrayBuffers: typed-array contents (HLL registers, CMS tables) live
 * outside the JS heap and would otherwise look free. Requires node --expose-gc.
 */
const gc = (globalThis as { gc?: () => void }).gc;

function used(): number {
  if (!gc) throw new Error('run with node --expose-gc');
  gc();
  gc();
  const m = process.memoryUsage();
  return m.heapUsed + m.arrayBuffers;
}

export interface Measured<R> {
  bytes: number;
  seconds: number;
  result: R;
}

/** Build a structure with `build`, read what you need from it with `read`, then measure what it retained. */
export function measure<T, R>(build: () => T, read: (built: T) => R): Measured<R> {
  used();
  const started = performance.now();
  let built: T | null = build();
  const seconds = (performance.now() - started) / 1000;
  const result = read(built);
  const alive = used();
  built = null;
  const freed = used();
  return { bytes: alive - freed, seconds, result };
}

export const fmtBytes = (b: number): string =>
  b >= 1 << 20 ? `${(b / (1 << 20)).toFixed(1)} MiB` : b >= 1024 ? `${(b / 1024).toFixed(1)} KiB` : `${Math.round(b)} B`;
