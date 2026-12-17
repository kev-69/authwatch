import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { ipFor, prng, zipf } from '../bench/data.ts';
import { createHeavyHittersDetector } from '../src/detectors/heavy-hitters.ts';
import { createPasswordSprayDetector } from '../src/detectors/password-spraying.ts';
import type { Detection, Detector } from '../src/detectors/types.ts';
import type { NormalizedEvent } from '../src/events/schema.ts';

const T0 = Date.parse('2026-12-17T10:00:00Z');

function login(sec: number, username: string, outcome: 'success' | 'failure', srcIp = '203.0.113.9'): NormalizedEvent {
  return {
    ts: new Date(T0 + sec * 1000),
    source: 'ssh',
    eventType: 'auth.login',
    outcome,
    srcIp,
    srcPort: 1,
    username,
    host: 'vm',
    count: 1,
    http: null,
    attributes: {},
    raw: '',
    parserVersion: 1,
  };
}

function run(d: Detector, events: NormalizedEvent[]): Detection[] {
  return [...events.flatMap((e) => d.observe(e)), ...(d.flush?.() ?? [])];
}

describe('password spraying detector', () => {
  for (const distinct of ['exact', 'hll'] as const) {
    it(`${distinct}: fires once when one IP fails for N distinct usernames`, () => {
      const d = createPasswordSprayDetector({ threshold: 5, windowSec: 600, distinct });
      const users = ['admin', 'oracle', 'test', 'ubuntu', 'git', 'pi', 'guest'];
      const out = run(d, users.map((u, i) => login(i * 10, u, 'failure')));
      assert.equal(out.length, 1);
      assert.equal(out[0]!.rule, 'password_spraying');
      assert.equal(out[0]!.entity, 'ip=203.0.113.9');
      assert.equal(out[0]!.details['distinct_users'], 5);
      assert.deepEqual(out[0]!.details['recent_users'], ['admin', 'oracle', 'test', 'ubuntu', 'git']);
    });
  }

  it('is not fooled by many failures for the same account (that is brute force)', () => {
    const d = createPasswordSprayDetector({ threshold: 5, windowSec: 600 });
    assert.equal(run(d, Array.from({ length: 50 }, (_, i) => login(i, 'root', 'failure'))).length, 0);
  });

  it('does not fire when the usernames are spread over more than the window', () => {
    const d = createPasswordSprayDetector({ threshold: 5, windowSec: 60 });
    assert.equal(run(d, ['a', 'b', 'c', 'd', 'e', 'f'].map((u, i) => login(i * 30, u, 'failure'))).length, 0);
  });

  it('keeps IPs separate', () => {
    const d = createPasswordSprayDetector({ threshold: 3, windowSec: 600 });
    const events = ['a', 'b'].flatMap((u, i) => [login(i, u, 'failure', '10.0.0.1'), login(i, u, 'failure', '10.0.0.2')]);
    assert.equal(run(d, events).length, 0);
  });

  it('raises spray_success for a successful login from a spraying IP', () => {
    const d = createPasswordSprayDetector({ threshold: 3, windowSec: 600 });
    const out = run(d, [login(0, 'a', 'failure'), login(1, 'b', 'failure'), login(2, 'c', 'failure'), login(3, 'b', 'success')]);
    assert.deepEqual(out.map((x) => [x.rule, x.severity]), [['password_spraying', 'medium'], ['spray_success', 'critical']]);
    assert.equal(out[1]!.username, 'b');
    assert.equal(out[1]!.details['distinct_users'], 3);
  });

  it('ignores successes from IPs that are not spraying', () => {
    const d = createPasswordSprayDetector({ threshold: 3, windowSec: 600 });
    assert.equal(run(d, [login(0, 'a', 'failure'), login(1, 'a', 'success')]).length, 0);
  });
});

describe('heavy hitters detector', () => {
  const req = (sec: number, ip: string, count = 1): NormalizedEvent => ({ ...login(sec, '', 'failure', ip), eventType: 'http.request', outcome: null, username: null, count });

  it('reports IPs in the top K that reach the floor, once per tumbling window', () => {
    const d = createHeavyHittersDetector({ k: 2, windowSec: 60, minCount: 10 });
    const events = [
      ...Array.from({ length: 30 }, (_, i) => req(i, '10.0.0.1')),
      ...Array.from({ length: 12 }, (_, i) => req(i, '10.0.0.2')),
      ...Array.from({ length: 11 }, (_, i) => req(i, '10.0.0.3')), // above the floor but rank 3
      ...Array.from({ length: 5 }, (_, i) => req(i, '10.0.0.4')),
      req(65, '10.0.0.9', 50), // next window
    ];
    const out = run(d, events);
    assert.deepEqual(out.map((x) => [x.srcIp, x.details['count'], x.details['rank']]), [
      ['10.0.0.1', 30, 1],
      ['10.0.0.2', 12, 2],
      ['10.0.0.9', 50, 1],
    ]);
    assert.equal(out[0]!.ts.toISOString(), '2026-12-17T10:01:00.000Z', 'reported at the window end');
    assert.equal(out[0]!.details['window_total'], 58);
  });

  it('reports nothing on a quiet window even though a top K always exists', () => {
    const d = createHeavyHittersDetector({ k: 3, windowSec: 60, minCount: 100 });
    assert.equal(run(d, [req(0, '10.0.0.1'), req(1, '10.0.0.2')]).length, 0);
  });

  it('cms mode finds the same heavy hitters as exact mode on a skewed stream', () => {
    const events: NormalizedEvent[] = [];
    const next = zipf(20_000, 1.2, prng(11));
    for (let i = 0; i < 100_000; i++) events.push(req(i * 0.0005, ipFor(next())));
    const opts = { k: 5, windowSec: 60, minCount: 500 };
    const exact = run(createHeavyHittersDetector({ ...opts, mode: 'exact' }), events);
    const cms = run(createHeavyHittersDetector({ ...opts, mode: 'cms', epsilon: 0.001 }), events);
    assert.deepEqual(cms.map((x) => x.srcIp), exact.map((x) => x.srcIp));
    for (let i = 0; i < exact.length; i++) {
      const e = exact[i]!.details['count'] as number;
      const c = cms[i]!.details['count'] as number;
      assert.ok(c >= e && c - e <= (cms[i]!.details['max_overestimate'] as number), `${exact[i]!.srcIp}: exact ${e}, cms ${c}`);
    }
  });
});
