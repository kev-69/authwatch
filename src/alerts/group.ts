/**
 * Notification grouping, after Prometheus Alertmanager's group_wait / group_interval.
 *
 * Dedupe (fingerprint = rule + entity) stops one alert from paging twice. It does not stop one
 * attacker from paging three times: brute force, spraying and a traffic spike from the same IP
 * are three different alerts. Grouping batches notifications by a group key (the source IP):
 *
 * - group wait: hold the first notification of a group briefly so related alerts arrive with it;
 * - group interval: after that, send a group at most once per interval, with everything new.
 *
 * Driven by event time (tick() on every event), so replays stay deterministic. Critical
 * alerts skip the wait and go out at once, together with anything pending in their group.
 */
import { createHash } from 'node:crypto';
import type { AlertMessage, GroupMessage } from './dispatch.ts';

export interface GroupOptions {
  groupWaitSec: number;
  groupIntervalSec: number;
}

export const GROUP_DEFAULTS: GroupOptions = { groupWaitSec: 30, groupIntervalSec: 5 * 60 };

interface Group {
  key: string;
  pending: AlertMessage[];
  /** Event time (ms) when the pending batch may go out. */
  dueAt: number;
  lastSentAt: number | null;
}

/** Source IP when the alert has one; otherwise the alert stands alone. */
export const groupKeyOf = (m: AlertMessage): string => (m.alert.srcIp ? `ip=${m.alert.srcIp}` : m.alert.fingerprint);

export class NotificationGrouper {
  readonly #opts: GroupOptions;
  readonly #groups = new Map<string, Group>();
  #now = 0;
  #nextDue = Infinity;

  constructor(opts: GroupOptions = GROUP_DEFAULTS) {
    this.#opts = opts;
  }

  /** Add a notification at event time `at`; returns whatever is ready to send. */
  add(message: AlertMessage, at: Date): (AlertMessage | GroupMessage)[] {
    this.#now = Math.max(this.#now, at.getTime());
    const key = groupKeyOf(message);
    let g = this.#groups.get(key);
    if (!g) {
      g = { key, pending: [], dueAt: 0, lastSentAt: null };
      this.#groups.set(key, g);
    }
    if (g.pending.length === 0) {
      g.dueAt = g.lastSentAt === null
        ? this.#now + this.#opts.groupWaitSec * 1000
        : Math.max(this.#now, g.lastSentAt + this.#opts.groupIntervalSec * 1000);
    }
    g.pending.push(message);
    if (message.alert.severity === 'critical') g.dueAt = this.#now;
    this.#nextDue = Math.min(this.#nextDue, g.dueAt);
    return this.tick(at);
  }

  /** Advance event time; returns groups that became due. Cheap when nothing is due. */
  tick(at: Date): (AlertMessage | GroupMessage)[] {
    this.#now = Math.max(this.#now, at.getTime());
    if (this.#now < this.#nextDue) return [];
    return this.#release((g) => g.dueAt <= this.#now);
  }

  /** End of input: send everything still pending. */
  flush(): (AlertMessage | GroupMessage)[] {
    return this.#release(() => true);
  }

  get size(): number {
    return this.#groups.size;
  }

  #release(isDue: (g: Group) => boolean): (AlertMessage | GroupMessage)[] {
    const out: (AlertMessage | GroupMessage)[] = [];
    this.#nextDue = Infinity;
    const idleMs = this.#opts.groupIntervalSec * 1000;
    for (const [key, g] of this.#groups) {
      if (g.pending.length > 0 && isDue(g)) {
        out.push(toMessage(key, g.pending));
        g.pending = [];
        g.lastSentAt = this.#now;
      }
      if (g.pending.length > 0) this.#nextDue = Math.min(this.#nextDue, g.dueAt);
      // A group that has been quiet for a whole interval starts over (with a group wait) next time.
      else if (g.lastSentAt !== null && this.#now - g.lastSentAt >= idleMs) this.#groups.delete(key);
      else if (g.lastSentAt !== null) this.#nextDue = Math.min(this.#nextDue, g.lastSentAt + idleMs);
    }
    return out;
  }
}

export function toMessage(key: string, alerts: AlertMessage[]): AlertMessage | GroupMessage {
  if (alerts.length === 1) return alerts[0]!;
  // Deterministic id from the members: a retried or replayed group keeps its idempotency key.
  const id = createHash('sha256').update(alerts.map((a) => a.deliveryId).join('+')).digest('hex').slice(0, 16);
  return { kind: 'group', key, alerts, deliveryId: `group-${id}` };
}
