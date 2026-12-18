/**
 * Deduplication: fold detections into alerts keyed by fingerprint (rule + entity).
 *
 * Open alerts live in memory for speed. A store makes them durable, so a second run
 * (or a restarted tail) continues an alert instead of opening a duplicate.
 */
import type { Detection } from '../detectors/types.ts';
import { type Alert, type AlertDecision, type AlertPolicy, covers, decide, fingerprint, isResolved, POLICY_DEFAULTS } from './cooldown.ts';

export interface AlertStore {
  /**
   * The alert with this fingerprint whose span, widened by `slackSec` on both sides, covers `at`
   * (the newest such alert if several do); null if none does.
   */
  findCovering(fingerprint: string, at: Date, slackSec: number): Promise<Alert | null>;
  /** Insert (id null) or update an alert; returns its id. */
  save(alert: Alert): Promise<number>;
}

export class MemoryAlertStore implements AlertStore {
  readonly alerts: Alert[] = [];

  async findCovering(fp: string, at: Date, slackSec: number): Promise<Alert | null> {
    const t = at.getTime();
    const slack = slackSec * 1000;
    let best: Alert | null = null;
    for (const a of this.alerts) {
      if (a.fingerprint !== fp || t < a.firstSeen.getTime() - slack || t > a.lastSeen.getTime() + slack) continue;
      if (!best || a.lastSeen > best.lastSeen) best = a;
    }
    return best ? structuredClone(best) : null;
  }

  async save(alert: Alert): Promise<number> {
    const copy = structuredClone(alert);
    if (copy.id === null) {
      copy.id = this.alerts.length + 1;
      this.alerts.push(copy);
    } else {
      this.alerts[copy.id - 1] = copy;
    }
    return copy.id;
  }
}

export interface AlertCounts {
  opened: number;
  escalated: number;
  reminder: number;
  suppressed: number;
}

export class AlertManager {
  readonly #store: AlertStore;
  readonly #policy: AlertPolicy;
  /** The last alert touched per fingerprint, so a burst of detections asks the store only once. */
  readonly #cache = new Map<string, Alert>();
  #latestTs = 0;
  #sincePrune = 0;
  readonly counts: AlertCounts = { opened: 0, escalated: 0, reminder: 0, suppressed: 0 };

  constructor(store: AlertStore = new MemoryAlertStore(), policy: AlertPolicy = POLICY_DEFAULTS) {
    this.#store = store;
    this.#policy = policy;
  }

  async process(d: Detection): Promise<AlertDecision> {
    const fp = fingerprint(d);
    const cached = this.#cache.get(fp);
    const current = cached && covers(cached, d.ts, this.#policy)
      ? cached
      : await this.#store.findCovering(fp, d.ts, this.#policy.resolveAfterSec);

    const decision = decide(current, d, this.#policy);
    // Suppressed repeats are saved too: the stored count and last_seen must stay true.
    decision.alert.id = await this.#store.save(decision.alert);
    this.#cache.set(fp, decision.alert);
    this.counts[decision.action] += 1;

    this.#latestTs = Math.max(this.#latestTs, d.ts.getTime());
    if (++this.#sincePrune >= 1000) this.#prune();
    return decision;
  }

  /** Alerts currently held in memory. */
  get openAlerts(): number {
    return this.#cache.size;
  }

  /** Drop resolved alerts from memory so it stays bounded on long tails. They remain in the store. */
  #prune(): void {
    this.#sincePrune = 0;
    const now = new Date(this.#latestTs);
    for (const [fp, alert] of this.#cache) {
      if (isResolved(alert, now, this.#policy)) this.#cache.delete(fp);
    }
  }
}
