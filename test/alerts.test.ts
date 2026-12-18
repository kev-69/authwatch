import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { type AlertPolicy, decide, parseCooldowns, parseDuration, POLICY_DEFAULTS } from '../src/alerts/cooldown.ts';
import { AlertManager, MemoryAlertStore } from '../src/alerts/dedupe.ts';
import type { Detection, Severity } from '../src/detectors/types.ts';

const T0 = Date.UTC(2026, 11, 18, 9, 0, 0);
const det = (sec: number, severity: Severity = 'high', entity = 'ip=203.0.113.7 user=root', rule = 'brute_force'): Detection => ({
  rule,
  ts: new Date(T0 + sec * 1000),
  severity,
  entity,
  srcIp: '203.0.113.7',
  username: 'root',
  summary: `${rule} at +${sec}s`,
  details: { at: sec },
});

// high: 15 min cooldown, resolve after 1 h of silence.
const policy: AlertPolicy = POLICY_DEFAULTS;

async function run(dets: Detection[], p = policy) {
  const store = new MemoryAlertStore();
  const manager = new AlertManager(store, p);
  const actions: string[] = [];
  for (const d of dets) actions.push((await manager.process(d)).action);
  return { actions, store, manager };
}

describe('alert policy', () => {
  it('opens one alert and suppresses repeats inside the cooldown', async () => {
    const { actions, store } = await run([det(0), det(60), det(120), det(600)]);
    assert.deepEqual(actions, ['opened', 'suppressed', 'suppressed', 'suppressed']);
    assert.equal(store.alerts.length, 1);
    assert.equal(store.alerts[0]!.detections, 4);
    assert.equal(store.alerts[0]!.suppressed, 3);
    assert.equal(store.alerts[0]!.notifications, 1);
  });

  it('sends a reminder after the cooldown with the count of suppressed repeats', async () => {
    const store = new MemoryAlertStore();
    const manager = new AlertManager(store, policy);
    await manager.process(det(0));
    await manager.process(det(300));
    await manager.process(det(600));
    const reminder = await manager.process(det(15 * 60));
    assert.equal(reminder.action, 'reminder');
    assert.equal(reminder.suppressedBefore, 2);
    assert.equal(reminder.alert.suppressed, 0);
    assert.equal(reminder.alert.notifications, 2);
    assert.equal((await manager.process(det(15 * 60 + 30))).action, 'suppressed');
  });

  it('escalates at once when severity rises, cooldown or not', async () => {
    const { actions, store } = await run([det(0, 'medium'), det(30, 'medium'), det(60, 'critical'), det(90, 'high')]);
    assert.deepEqual(actions, ['opened', 'suppressed', 'escalated', 'suppressed']);
    assert.equal(store.alerts[0]!.severity, 'critical', 'severity is the highest seen and never drops');
  });

  it('uses the cooldown of the current severity', async () => {
    // critical: 5 min cooldown.
    const { actions } = await run([det(0, 'critical'), det(4 * 60, 'critical'), det(5 * 60, 'critical')]);
    assert.deepEqual(actions, ['opened', 'suppressed', 'reminder']);
  });

  it('resolves after a quiet period and opens a new alert next time', async () => {
    const { actions, store } = await run([det(0), det(60), det(60 + 3601)]);
    assert.deepEqual(actions, ['opened', 'suppressed', 'opened']);
    assert.equal(store.alerts.length, 2);
    assert.equal(store.alerts[0]!.lastSeen.getTime(), T0 + 60_000);
  });

  it('keeps alerts apart by rule and entity', async () => {
    const { actions, store } = await run([
      det(0),
      det(1, 'high', 'ip=203.0.113.7 user=admin'),
      det(2, 'high', 'ip=203.0.113.7', 'password_spraying'),
      det(3),
    ]);
    assert.deepEqual(actions, ['opened', 'opened', 'opened', 'suppressed']);
    assert.equal(store.alerts.length, 3);
  });

  it('joins an out-of-order detection without moving the alert back in time', () => {
    const opened = decide(null, det(600), policy).alert;
    const next = decide(opened, det(300), policy);
    assert.equal(next.action, 'suppressed');
    assert.equal(next.alert.lastSeen.getTime(), T0 + 600_000);
    assert.equal(next.alert.firstSeen.getTime(), T0 + 300_000);
  });

  it('continues an alert from the store across runs instead of duplicating it', async () => {
    const store = new MemoryAlertStore();
    await new AlertManager(store, policy).process(det(0));
    // A new process (restart, next file) with the same store.
    const again = await new AlertManager(store, policy).process(det(120));
    assert.equal(again.action, 'suppressed');
    assert.equal(store.alerts.length, 1);
  });

  it('cuts a 286-attempt burst down to a handful of notifications', async () => {
    // One detection every 10 s for ~48 min, as a noisy brute-force source would produce.
    const dets = Array.from({ length: 286 }, (_, i) => det(i * 10));
    const { manager } = await run(dets);
    assert.deepEqual(manager.counts, { opened: 1, escalated: 0, reminder: 3, suppressed: 282 });
  });

  it('parses durations and cooldown overrides', () => {
    assert.equal(parseDuration('90'), 90);
    assert.equal(parseDuration('15m'), 900);
    assert.equal(parseDuration('1.5h'), 5400);
    assert.throws(() => parseDuration('soon'));
    const c = parseCooldowns('high=10m, low=2h');
    assert.equal(c.high, 600);
    assert.equal(c.low, 7200);
    assert.equal(c.critical, POLICY_DEFAULTS.cooldownSec.critical);
    assert.throws(() => parseCooldowns('urgent=1m'));
  });
});

describe('replays and late detections', () => {
  it('replaying the same detections into the same store sends nothing new', async () => {
    // Two incidents of one fingerprint 3 hours apart; the first is medium, the second low.
    const dets = [det(0, 'medium', 'series=ssh:auth_failures', 'traffic_spike'), det(3 * 3600, 'low', 'series=ssh:auth_failures', 'traffic_spike')];
    const store = new MemoryAlertStore();
    const first = new AlertManager(store, policy);
    for (const d of dets) await first.process(d);
    assert.deepEqual(first.counts, { opened: 2, escalated: 0, reminder: 0, suppressed: 0 });

    const replay = new AlertManager(store, policy);
    for (const d of dets) await replay.process(d);
    assert.deepEqual(replay.counts, { opened: 0, escalated: 0, reminder: 0, suppressed: 2 },
      'the 0s detection must join the first incident, not escalate the second');
    assert.equal(store.alerts.length, 2);
  });

  it('a late escalation never moves the notification clock backwards', () => {
    const opened = decide(null, det(600, 'medium'), policy).alert;
    const late = decide(opened, det(300, 'critical'), policy);
    assert.equal(late.action, 'escalated');
    assert.equal(late.alert.lastNotifiedAt!.getTime(), T0 + 600_000);
    assert.equal(decide(late.alert, det(700, 'critical'), policy).action, 'suppressed', 'inside the cooldown from 600s');
  });
});
