/**
 * Indexed binary min-heap: items with a numeric priority, smallest at the top.
 *
 * "Indexed" means it also keeps a Map from item to its position in the array. That makes
 * has(), get() and update() possible in O(1) / O(log n). A plain heap cannot change an
 * item's priority without searching the whole array.
 *
 * Top-K pattern: keep at most K items. A new item only gets in if it beats the smallest,
 * which sits at the top, so each step is O(log K) and memory is O(K).
 */
export class IndexedMinHeap<K> {
  readonly #keys: K[] = [];
  readonly #prios: number[] = [];
  readonly #index = new Map<K, number>();

  get size(): number {
    return this.#keys.length;
  }

  has(key: K): boolean {
    return this.#index.has(key);
  }

  get(key: K): number | undefined {
    const i = this.#index.get(key);
    return i === undefined ? undefined : this.#prios[i];
  }

  /** The smallest entry, without removing it. */
  peek(): { key: K; priority: number } | undefined {
    return this.#keys.length ? { key: this.#keys[0]!, priority: this.#prios[0]! } : undefined;
  }

  push(key: K, priority: number): void {
    if (this.#index.has(key)) throw new Error('key already in heap; use update()');
    this.#keys.push(key);
    this.#prios.push(priority);
    this.#index.set(key, this.#keys.length - 1);
    this.#up(this.#keys.length - 1);
  }

  pop(): { key: K; priority: number } | undefined {
    if (this.#keys.length === 0) return undefined;
    const top = { key: this.#keys[0]!, priority: this.#prios[0]! };
    const lastKey = this.#keys.pop()!;
    const lastPrio = this.#prios.pop()!;
    this.#index.delete(top.key);
    if (this.#keys.length > 0) {
      this.#keys[0] = lastKey;
      this.#prios[0] = lastPrio;
      this.#index.set(lastKey, 0);
      this.#down(0);
    }
    return top;
  }

  update(key: K, priority: number): void {
    const i = this.#index.get(key);
    if (i === undefined) throw new Error('key not in heap');
    const old = this.#prios[i]!;
    this.#prios[i] = priority;
    if (priority < old) this.#up(i);
    else if (priority > old) this.#down(i);
  }

  /** All entries, largest priority first. Does not modify the heap. */
  sortedDesc(): { key: K; priority: number }[] {
    return this.#keys.map((key, i) => ({ key, priority: this.#prios[i]! })).sort((a, b) => b.priority - a.priority);
  }

  clear(): void {
    this.#keys.length = 0;
    this.#prios.length = 0;
    this.#index.clear();
  }

  #swap(a: number, b: number): void {
    const k = this.#keys;
    const p = this.#prios;
    [k[a], k[b]] = [k[b]!, k[a]!];
    [p[a], p[b]] = [p[b]!, p[a]!];
    this.#index.set(k[a]!, a);
    this.#index.set(k[b]!, b);
  }

  #up(i: number): void {
    while (i > 0) {
      const parent = (i - 1) >> 1;
      if (this.#prios[parent]! <= this.#prios[i]!) break;
      this.#swap(i, parent);
      i = parent;
    }
  }

  #down(i: number): void {
    const n = this.#keys.length;
    for (;;) {
      const l = 2 * i + 1;
      const r = l + 1;
      let smallest = i;
      if (l < n && this.#prios[l]! < this.#prios[smallest]!) smallest = l;
      if (r < n && this.#prios[r]! < this.#prios[smallest]!) smallest = r;
      if (smallest === i) return;
      this.#swap(i, smallest);
      i = smallest;
    }
  }
}

/** Exact top-K of a counts map in O(n log K) time and O(K) extra memory, largest first. */
export function topK<K>(counts: Iterable<[K, number]>, k: number): { key: K; priority: number }[] {
  const heap = new IndexedMinHeap<K>();
  for (const [key, count] of counts) {
    if (heap.size < k) heap.push(key, count);
    else if (count > heap.peek()!.priority) {
      heap.pop();
      heap.push(key, count);
    }
  }
  return heap.sortedDesc();
}
