/**
 * The alert policy: given the current alert for a fingerprint (or none) and a new detection,
 * decide whether this is a new alert, an escalation, a reminder or a suppressed repeat.
 *
 * Pure and driven by event time only, so replaying a file always produces the same notifications.
 */
import type { Detection, Severity } from '../detectors/types.ts';

export const SEVERITIES: readonly Severity[] = ['low', 'medium', 'high', 'critical'];
export const severityRank = (s: Severity): number => SEVERITIES.indexOf(s);
export const isSeverity = (s: string): s is Severity => (SEVERITIES as readonly string[]).includes(s);

export interface AlertPolicy {
  /**
   * Minimum time between two notifications for the same alert, by the alert's severity.
   * Repeats inside the cooldown are counted, not sent; the next reminder reports how many there were.
   */
  cooldownSec: Record<Severity, number>;
  /** An alert with no detections for this long is resolved; the next detection opens a new alert. */
  resolveAfterSec: number;
}

export const POLICY_DEFAULTS: AlertPolicy = {
  cooldownSec: { critical: 5 * 60, high: 15 * 60, medium: 60 * 60, low: 4 * 60 * 60 },
  resolveAfterSec: 60 * 60,
};

export interface Alert {
  /** Database id once stored; null in memory-only runs until the store assigns one. */
  id: number | null;
  fingerprint: string;
  rule: string;
  entity: string;
  /** Highest severity seen while the alert was open. */
  severity: Severity;
  firstSeen: Date;
  lastSeen: Date;
  detections: number;
  notifications: number;
  /** Severity of the last notification sent, to detect escalation. */
  notifiedSeverity: Severity | null;
  lastNotifiedAt: Date | null;
  /** Detections folded into this alert since the last notification. */
  suppressed: number;
  srcIp: string | null;
  username: string | null;
  /** Summary and details of the most recent detection. */
  summary: string;
  details: Record<string, unknown>;
}

/**
 * opened: first detection for a fingerprint, or the first after the previous alert resolved.
 * escalated: severity rose above what was last notified; sent at once, cooldown or not.
 * reminder: still happening after the cooldown expired; sent with the count of suppressed repeats.
 * suppressed: inside the cooldown; counted, not sent.
 */
export type AlertAction = 'opened' | 'escalated' | 'reminder' | 'suppressed';

export interface AlertDecision {
  action: AlertAction;
  alert: Alert;
  /** Repeats suppressed before this notification (0 for opened and suppressed). */
  suppressedBefore: number;
}

export function fingerprint(d: Pick<Detection, 'rule' | 'entity'>): string {
  return `${d.rule}|${d.entity}`;
}

export function isResolved(alert: Alert, at: Date, policy: AlertPolicy): boolean {
  return at.getTime() - alert.lastSeen.getTime() > policy.resolveAfterSec * 1000;
}

/**
 * Does this alert's time span (widened by the resolve period on both sides) cover `at`?
 * A detection only joins an alert that covers it. Joining "the newest alert for this
 * fingerprint" instead is wrong for replays and late logs: an old detection would attach to
 * a later incident, escalate it and drag its notification clock backwards.
 */
export function covers(alert: Alert, at: Date, policy: AlertPolicy): boolean {
  const slack = policy.resolveAfterSec * 1000;
  const t = at.getTime();
  return t >= alert.firstSeen.getTime() - slack && t <= alert.lastSeen.getTime() + slack;
}

export function decide(current: Alert | null, d: Detection, policy: AlertPolicy): AlertDecision {
  if (!current || !covers(current, d.ts, policy)) {
    return {
      action: 'opened',
      suppressedBefore: 0,
      alert: {
        id: null,
        fingerprint: fingerprint(d),
        rule: d.rule,
        entity: d.entity,
        severity: d.severity,
        firstSeen: d.ts,
        lastSeen: d.ts,
        detections: 1,
        notifications: 1,
        notifiedSeverity: d.severity,
        lastNotifiedAt: d.ts,
        suppressed: 0,
        srcIp: d.srcIp,
        username: d.username,
        summary: d.summary,
        details: d.details,
      },
    };
  }

  const alert: Alert = {
    ...current,
    // Out-of-order detections join the alert without moving it backwards in time.
    lastSeen: d.ts > current.lastSeen ? d.ts : current.lastSeen,
    firstSeen: d.ts < current.firstSeen ? d.ts : current.firstSeen,
    detections: current.detections + 1,
    severity: severityRank(d.severity) > severityRank(current.severity) ? d.severity : current.severity,
    srcIp: d.srcIp ?? current.srcIp,
    username: d.username ?? current.username,
    summary: d.summary,
    details: d.details,
  };

  const notified = alert.notifiedSeverity === null ? -1 : severityRank(alert.notifiedSeverity);
  const escalated = severityRank(alert.severity) > notified;
  const cooldownMs = policy.cooldownSec[alert.severity] * 1000;
  // A late detection (older than the last notification) never counts as cooled down.
  const cooledDown = alert.lastNotifiedAt === null || d.ts.getTime() - alert.lastNotifiedAt.getTime() >= cooldownMs;

  if (!escalated && !cooledDown) {
    alert.suppressed += 1;
    return { action: 'suppressed', alert, suppressedBefore: 0 };
  }
  const suppressedBefore = alert.suppressed;
  alert.notifications += 1;
  alert.notifiedSeverity = alert.severity;
  // The notification clock only moves forward, even when a late detection escalates.
  if (alert.lastNotifiedAt === null || d.ts > alert.lastNotifiedAt) alert.lastNotifiedAt = d.ts;
  alert.suppressed = 0;
  return { action: escalated ? 'escalated' : 'reminder', alert, suppressedBefore };
}

const UNIT_SEC: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400 };

/** "90", "90s", "15m", "1h", "1d" -> seconds. */
export function parseDuration(text: string): number {
  const m = /^(\d+(?:\.\d+)?)([smhd]?)$/.exec(text.trim());
  if (!m) throw new Error(`invalid duration: ${text} (use e.g. 90s, 15m, 1h)`);
  return Number(m[1]) * UNIT_SEC[m[2] || 's']!;
}

/** "high=10m,low=2h" -> cooldowns, unspecified severities keep their defaults. */
export function parseCooldowns(text: string, base = POLICY_DEFAULTS.cooldownSec): Record<Severity, number> {
  const out = { ...base };
  for (const part of text.split(',').filter(Boolean)) {
    const [sev, dur] = part.split('=');
    if (!sev || !dur || !isSeverity(sev.trim())) throw new Error(`invalid cooldown: ${part} (use e.g. high=10m)`);
    out[sev.trim() as Severity] = parseDuration(dur);
  }
  return out;
}
