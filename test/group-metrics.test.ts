import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { decide, POLICY_DEFAULTS } from '../src/alerts/cooldown.ts';
import type { AlertMessage, GroupMessage } from '../src/alerts/dispatch.ts';
import { NotificationGrouper } from '../src/alerts/group.ts';
import { createBruteForceDetector } from '../src/detectors/brute-force.ts';
import type { Detection, Severity } from '../src/detectors/types.ts';
import { runPipeline } from '../src/ingest/pipeline.ts';
import { Metrics } from '../src/metrics/registry.ts';
import { createParser } from '../src/parsers/index.ts';

const T0 = Date.UTC(2026, 11, 18, 9, 0, 0);
const at = (sec: number) => new Date(T0 + sec * 1000);
let seq = 0;
const message = (sec: number, rule: string, ip: string | null, severity: Severity = 'high', entity = `ip=${ip} n=${seq}`): AlertMessage => {
  const d: Detection = { rule, ts: at(sec), severity, entity, srcIp: ip, username: null, summary: rule, details: {} };
  const { alert } = decide(null, d, POLICY_DEFAULTS);
  alert.id = ++seq;
  return { kind: 'alert', reason: 'opened', alert, suppressedBefore: 0, deliveryId: `alert-${seq}-1` };
};
const count = (out: (AlertMessage | GroupMessage)[]) => out.map((m) => (m.kind === 'group' ? m.alerts.length : 1));

describe('notification grouping', () => {
  it('holds the first alert for the group wait and sends related ones with it', () => {
    const g = new NotificationGrouper({ groupWaitSec: 30, groupIntervalSec: 300 });
    assert.deepEqual(g.add(message(0, 'brute_force', '203.0.113.7'), at(0)), []);
    assert.deepEqual(g.add(message(10, 'password_spraying', '203.0.113.7'), at(10)), []);
    assert.deepEqual(g.add(message(12, 'brute_force', '198.51.100.9'), at(12)), [], 'another IP is its own group');
    const out = g.tick(at(30));
    assert.deepEqual(count(out), [2]);
    const group = out[0] as GroupMessage;
    assert.equal(group.kind, 'group');
    assert.equal(group.key, 'ip=203.0.113.7');
    assert.match(group.deliveryId, /^group-[0-9a-f]{16}$/);
    assert.deepEqual(count(g.tick(at(42))), [1]);
  });

  it('after the first send, batches new alerts once per group interval', () => {
    const g = new NotificationGrouper({ groupWaitSec: 30, groupIntervalSec: 300 });
    g.add(message(0, 'brute_force', '203.0.113.7'), at(0));
    assert.deepEqual(count(g.tick(at(30))), [1]);
    // 40 more alerts for the same IP (one per username tried) over the next 4 minutes.
    for (let i = 0; i < 40; i++) assert.deepEqual(g.add(message(31 + i * 6, 'brute_force', '203.0.113.7'), at(31 + i * 6)), []);
    assert.deepEqual(g.tick(at(329)), []);
    assert.deepEqual(count(g.tick(at(330))), [40], 'one notification for 40 alerts');
  });

  it('sends critical at once, taking anything pending in its group along', () => {
    const g = new NotificationGrouper({ groupWaitSec: 30, groupIntervalSec: 300 });
    g.add(message(0, 'brute_force', '203.0.113.7'), at(0));
    assert.deepEqual(count(g.add(message(5, 'brute_force_success', '203.0.113.7', 'critical'), at(5))), [2]);
  });

  it('keeps alerts without an IP apart, flushes at the end and forgets idle groups', () => {
    const g = new NotificationGrouper({ groupWaitSec: 30, groupIntervalSec: 300 });
    g.add(message(0, 'traffic_spike', null, 'medium', 'series=ssh:events'), at(0));
    g.add(message(1, 'traffic_spike', null, 'medium', 'series=ssh:auth_failures'), at(1));
    assert.deepEqual(count(g.flush()), [1, 1]);
    assert.equal(g.size, 2);
    g.tick(at(301));
    assert.equal(g.size, 0, 'quiet for a whole interval: the next alert starts a new group');
  });

  it('ignores event time going backwards', () => {
    const g = new NotificationGrouper({ groupWaitSec: 30, groupIntervalSec: 300 });
    g.add(message(100, 'brute_force', '203.0.113.7'), at(100));
    assert.deepEqual(g.tick(at(50)), []);
    assert.deepEqual(count(g.tick(at(130))), [1]);
  });
});

describe('metrics', () => {
  it('counts lines, events and detections with bounded labels only', async () => {
    const lines = [
      ...Array.from({ length: 6 }, (_, i) => `Dec 18 09:00:0${i} lab sshd[1]: Failed password for root from 203.0.113.7 port 4${i} ssh2`),
      'Dec 18 09:00:09 lab sshd[1]: Connection closed by 203.0.113.7 port 50 [preauth]',
      'not a syslog line',
    ];
    const detectors = [createBruteForceDetector({ threshold: 5, windowSec: 60, httpLoginPath: null })];
    const metrics = new Metrics({ source: 'ssh', detectors });
    await runPipeline({
      lines: (async function* () { yield* lines; })(),
      parser: createParser('ssh', { timeZone: 'UTC', year: 2026 }),
      detectors,
      onLine: (r) => metrics.line(r),
      onEvent: (e) => metrics.event(e),
      onDetection: (d) => metrics.detection(d),
    });
    const text = await metrics.text();
    assert.match(text, /authwatch_lines_total\{source="ssh",result="event"\} 7/);
    assert.match(text, /authwatch_lines_total\{source="ssh",result="error"\} 1/);
    assert.match(text, /authwatch_events_total\{source="ssh",type="auth\.login"\} 6/);
    assert.match(text, /authwatch_detections_total\{rule="brute_force",severity="(high|medium)"\} 1/);
    assert.match(text, /authwatch_detector_state_keys\{detector="brute_force"\} [1-9]/);
    assert.match(text, /authwatch_last_event_timestamp_seconds\{source="ssh"\} \d+/);
    assert.doesNotMatch(text, /203\.0\.113\.7|root/, 'no IPs or usernames in labels');
  });

  it('serves /metrics over HTTP', async () => {
    const metrics = new Metrics({ source: 'nginx' });
    metrics.line('event');
    const server = await metrics.serve(0);
    try {
      const { port } = server.address() as { port: number };
      const res = await fetch(`http://127.0.0.1:${port}/metrics`);
      assert.equal(res.status, 200);
      assert.match(res.headers.get('content-type') ?? '', /text\/plain/);
      assert.match(await res.text(), /authwatch_lines_total\{source="nginx",result="event"\} 1/);
      assert.equal((await fetch(`http://127.0.0.1:${port}/`)).status, 404);
    } finally {
      server.close();
    }
  });
});
