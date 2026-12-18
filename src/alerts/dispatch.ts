/**
 * Dispatch: route alert notifications to channels (stdout, webhook, email).
 *
 * - Routing: each channel has a minimum severity.
 * - Rate limiting: a token bucket per channel. Notifications over the limit are folded into a
 *   digest ("12 more alerts: brute_force=9 ...") sent with the next free token or at the end.
 *   Critical alerts are never held back.
 * - Delivery runs in a queue per channel, so a slow webhook does not stall parsing until the
 *   queue is full (then it applies backpressure). Failures are reported, never thrown.
 *
 * Rate limits use wall-clock time (they protect the receiver); the alert policy uses event time.
 */
import type { Severity } from '../detectors/types.ts';
import type { Alert, AlertAction } from './cooldown.ts';
import { severityRank } from './cooldown.ts';

export type NotifyReason = Exclude<AlertAction, 'suppressed'>;

export interface AlertMessage {
  kind: 'alert';
  reason: NotifyReason;
  alert: Alert;
  /** Repeats held back by the cooldown since the previous notification of this alert. */
  suppressedBefore: number;
  /** Idempotency key: identical across retries, so a receiver can drop duplicates. */
  deliveryId: string;
}

export interface DigestMessage {
  kind: 'digest';
  /** Notifications held back by the rate limit. */
  count: number;
  bySeverity: Partial<Record<Severity, number>>;
  byRule: Record<string, number>;
  from: Date;
  to: Date;
  deliveryId: string;
}

/** Several alerts about the same group key (source IP) sent as one notification. See group.ts. */
export interface GroupMessage {
  kind: 'group';
  key: string;
  alerts: AlertMessage[];
  deliveryId: string;
}

export type Message = AlertMessage | GroupMessage | DigestMessage;

export const severityOf = (m: AlertMessage | GroupMessage): Severity =>
  m.kind === 'alert' ? m.alert.severity : m.alerts.map((a) => a.alert.severity).reduce((x, y) => (severityRank(y) > severityRank(x) ? y : x));

export interface Channel {
  readonly name: string;
  /** Deliver, retrying as the channel sees fit. Resolves with the attempts used; throws DeliveryError. */
  send(message: Message): Promise<{ attempts: number }>;
  close?(): Promise<void>;
}

export class DeliveryError extends Error {
  readonly retryable: boolean;
  readonly retryAfterMs: number | null;
  attempts = 1;
  constructor(message: string, retryable: boolean, retryAfterMs: number | null = null) {
    super(message);
    this.retryable = retryable;
    this.retryAfterMs = retryAfterMs;
  }
}

export interface RetryOptions {
  /** Retries after the first attempt. */
  retries: number;
  baseDelayMs: number;
  maxDelayMs: number;
  sleep?: (ms: number) => Promise<void>;
  random?: () => number;
}

export const RETRY_DEFAULTS: RetryOptions = { retries: 3, baseDelayMs: 500, maxDelayMs: 10_000 };

const realSleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/**
 * Exponential backoff with full jitter: wait random(0, min(max, base * 2^attempt)).
 * Jitter spreads retries out, so many senders that failed together do not retry together.
 * A server's Retry-After wins when it gives one.
 */
export async function withRetry<T>(fn: (attempt: number) => Promise<T>, opts: RetryOptions): Promise<{ value: T; attempts: number }> {
  const sleep = opts.sleep ?? realSleep;
  const random = opts.random ?? Math.random;
  for (let attempt = 0; ; attempt++) {
    try {
      return { value: await fn(attempt), attempts: attempt + 1 };
    } catch (err) {
      const e = err instanceof DeliveryError ? err : new DeliveryError((err as Error).message, true);
      e.attempts = attempt + 1;
      if (!e.retryable || attempt >= opts.retries) throw e;
      const backoff = random() * Math.min(opts.maxDelayMs, opts.baseDelayMs * 2 ** attempt);
      await sleep(e.retryAfterMs ?? backoff);
    }
  }
}

/** Token bucket: `capacity` sends at once, refilled at `perMinute`. */
export class TokenBucket {
  readonly #capacity: number;
  readonly #refillPerMs: number;
  #tokens: number;
  #last: number;

  constructor(perMinute: number, capacity: number, now: number) {
    this.#capacity = capacity;
    this.#refillPerMs = perMinute / 60_000;
    this.#tokens = capacity;
    this.#last = now;
  }

  take(now: number): boolean {
    this.#tokens = Math.min(this.#capacity, this.#tokens + (now - this.#last) * this.#refillPerMs);
    this.#last = now;
    if (this.#tokens < 1) return false;
    this.#tokens -= 1;
    return true;
  }
}

export type Outcome = 'sent' | 'failed' | 'rate_limited';

export interface DeliveryResult {
  channel: string;
  message: Message;
  outcome: Outcome;
  attempts: number;
  durationMs: number;
  error: string | null;
}

export interface Route {
  channel: Channel;
  minSeverity: Severity;
  /** Sustained notifications per minute; 0 = unlimited. */
  ratePerMinute: number;
  /** Burst size; defaults to ratePerMinute. */
  burst?: number;
}

interface RouteState {
  route: Route;
  bucket: TokenBucket | null;
  held: DigestMessage | null;
  queue: Promise<void>;
  pending: number;
}

export interface DispatcherOptions {
  routes: Route[];
  /** Called once per message per channel, after delivery or when it is held back. */
  onResult?: (result: DeliveryResult) => void | Promise<void>;
  /** Queued messages per channel before dispatch() waits (backpressure). */
  maxQueue?: number;
  now?: () => number;
  newId?: () => string;
}

export class Dispatcher {
  readonly #routes: RouteState[];
  readonly #onResult: DispatcherOptions['onResult'];
  readonly #maxQueue: number;
  readonly #now: () => number;
  readonly #newId: () => string;
  readonly totals: Record<Outcome, number> = { sent: 0, failed: 0, rate_limited: 0 };

  constructor(opts: DispatcherOptions) {
    this.#onResult = opts.onResult;
    this.#maxQueue = opts.maxQueue ?? 1000;
    this.#now = opts.now ?? Date.now;
    this.#newId = opts.newId ?? (() => crypto.randomUUID());
    this.#routes = opts.routes.map((route) => ({
      route,
      bucket: route.ratePerMinute > 0 ? new TokenBucket(route.ratePerMinute, route.burst ?? route.ratePerMinute, this.#now()) : null,
      held: null,
      queue: Promise.resolve(),
      pending: 0,
    }));
  }

  /** Route one notification. Resolves once it is queued, not delivered. */
  async dispatch(input: AlertMessage | GroupMessage): Promise<void> {
    for (const state of this.#routes) {
      const message = forRoute(input, state.route.minSeverity);
      if (!message) continue;
      const now = this.#now();
      const critical = severityOf(message) === 'critical';
      if (state.bucket && !critical) {
        if (state.held && state.bucket.take(now)) this.#enqueue(state, this.#release(state));
        if (!state.bucket.take(now)) {
          this.#hold(state, message, now);
          this.totals.rate_limited += 1;
          await this.#onResult?.({ channel: state.route.channel.name, message, outcome: 'rate_limited', attempts: 0, durationMs: 0, error: null });
          continue;
        }
      }
      while (state.pending >= this.#maxQueue) await state.queue;
      this.#enqueue(state, message);
    }
  }

  /** Send held digests (ignoring the rate limit) and wait for every queue to empty. */
  async drain(): Promise<void> {
    for (const state of this.#routes) if (state.held) this.#enqueue(state, this.#release(state));
    await Promise.all(this.#routes.map((s) => s.queue));
  }

  async close(): Promise<void> {
    await this.drain();
    await Promise.all(this.#routes.map((s) => s.route.channel.close?.()));
  }

  #hold(state: RouteState, message: AlertMessage | GroupMessage, now: number): void {
    const at = new Date(now);
    const held = (state.held ??= { kind: 'digest', count: 0, bySeverity: {}, byRule: {}, from: at, to: at, deliveryId: '' });
    held.to = at;
    for (const { alert } of message.kind === 'alert' ? [message] : message.alerts) {
      held.count += 1;
      held.bySeverity[alert.severity] = (held.bySeverity[alert.severity] ?? 0) + 1;
      held.byRule[alert.rule] = (held.byRule[alert.rule] ?? 0) + 1;
    }
  }

  #release(state: RouteState): DigestMessage {
    const digest = { ...state.held!, deliveryId: `digest-${this.#newId()}` };
    state.held = null;
    return digest;
  }

  #enqueue(state: RouteState, message: Message): void {
    state.pending += 1;
    state.queue = state.queue.then(async () => {
      const started = performance.now();
      let result: DeliveryResult;
      try {
        const { attempts } = await state.route.channel.send(message);
        result = { channel: state.route.channel.name, message, outcome: 'sent', attempts, durationMs: performance.now() - started, error: null };
      } catch (err) {
        const attempts = err instanceof DeliveryError ? err.attempts : 1;
        result = { channel: state.route.channel.name, message, outcome: 'failed', attempts, durationMs: performance.now() - started, error: (err as Error).message };
      }
      state.pending -= 1;
      this.totals[result.outcome] += 1;
      try {
        await this.#onResult?.(result);
      } catch {
        // A failing result sink (for example the database) must not break delivery of later messages.
      }
    });
  }
}

/** A group keeps only the members this route wants; a group of one becomes a plain alert. */
function forRoute(m: AlertMessage | GroupMessage, minSeverity: Severity): AlertMessage | GroupMessage | null {
  const min = severityRank(minSeverity);
  if (m.kind === 'alert') return severityRank(m.alert.severity) >= min ? m : null;
  const alerts = m.alerts.filter((a) => severityRank(a.alert.severity) >= min);
  if (alerts.length === 0) return null;
  if (alerts.length === 1) return alerts[0]!;
  return alerts.length === m.alerts.length ? m : { ...m, alerts, deliveryId: `${m.deliveryId}-${minSeverity}` };
}

/** One-line human summary, shared by every text channel. */
export function describe(message: Message): string {
  if (message.kind === 'digest') {
    const rules = Object.entries(message.byRule).map(([r, n]) => `${r}=${n}`).join(' ');
    return `${message.count} more alert notifications were held back by the rate limit (${rules})`;
  }
  if (message.kind === 'group') {
    const rules = [...new Set(message.alerts.map((a) => a.alert.rule))].join(', ');
    return `[${severityOf(message).toUpperCase()}] ${message.key}: ${message.alerts.length} alerts (${rules})`;
  }
  const { alert, reason, suppressedBefore } = message;
  const head = `[${alert.severity.toUpperCase()}] ${alert.rule} ${alert.entity}`;
  const tail =
    reason === 'opened' ? '' :
    reason === 'escalated' ? ` (escalated, ${alert.detections} detections so far)` :
    ` (still active: ${suppressedBefore} repeats since last notice, ${alert.detections} in total)`;
  return `${head}: ${alert.summary}${tail}`;
}
