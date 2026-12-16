import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createBruteForceDetector } from '../src/detectors/brute-force.ts';
import type { Detection } from '../src/detectors/types.ts';
import type { NormalizedEvent } from '../src/events/schema.ts';

const T0 = Date.parse('2026-12-16T10:00:00Z');

function ssh(sec: number, outcome: 'success' | 'failure', opts: Partial<NormalizedEvent> & { invalid?: boolean } = {}): NormalizedEvent {
  const { invalid = false, ...rest } = opts;
  return {
    ts: new Date(T0 + sec * 1000),
    source: 'ssh',
    eventType: 'auth.login',
    outcome,
    srcIp: '203.0.113.5',
    srcPort: 40000,
    username: 'root',
    host: 'vm',
    count: 1,
    http: null,
    attributes: { method: 'password', invalid_user: invalid },
    raw: '',
    parserVersion: 1,
    ...rest,
  };
}

function run(events: NormalizedEvent[], opts = {}): Detection[] {
  const d = createBruteForceDetector({ threshold: 5, windowSec: 60, ...opts });
  return events.flatMap((e) => d.observe(e));
}

describe('brute force detector', () => {
  it('fires once when the threshold is reached within the window', () => {
    const out = run([0, 10, 20, 30, 40, 50, 55].map((s) => ssh(s, 'failure')));
    assert.equal(out.length, 1);
    assert.equal(out[0]!.rule, 'brute_force');
    assert.equal(out[0]!.ts.toISOString(), '2026-12-16T10:00:40.000Z');
    assert.equal(out[0]!.entity, 'ip=203.0.113.5 user=root');
    assert.equal(out[0]!.details['failures'], 5);
    assert.equal(out[0]!.details['first_failure_ts'], '2026-12-16T10:00:00.000Z');
  });

  it('does not fire when failures are spread wider than the window', () => {
    assert.equal(run([0, 20, 40, 60, 80, 100].map((s) => ssh(s, 'failure'))).length, 0);
  });

  it('re-arms after the count drops below the threshold', () => {
    const burst = (start: number) => [0, 1, 2, 3, 4].map((s) => ssh(start + s, 'failure'));
    assert.equal(run([...burst(0), ...burst(300)]).length, 2);
  });

  it('tracks (IP, user) pairs separately', () => {
    const events = [0, 1, 2, 3, 4].flatMap((s) => [
      ssh(s, 'failure', { username: 'root' }),
      ssh(s, 'failure', { username: 'admin', invalid: true }),
    ]);
    const out = run(events);
    assert.deepEqual(out.map((d) => d.username).sort(), ['admin', 'root']);
    assert.equal(out.find((d) => d.username === 'root')!.severity, 'high', 'existing account');
    assert.equal(out.find((d) => d.username === 'admin')!.severity, 'medium', 'invalid user');
  });

  it('weights "message repeated N times" events by their count', () => {
    const out = run([ssh(0, 'failure'), ssh(1, 'failure', { count: 4 })]);
    assert.equal(out.length, 1);
    assert.equal(out[0]!.details['failures'], 5);
  });

  it('ignores PAM and invalid-user lines so one attempt is not counted three times', () => {
    const noise = [0, 1, 2, 3, 4, 5].flatMap((s) => [
      ssh(s, 'failure', { eventType: 'auth.pam_failure' }),
      ssh(s, 'failure', { eventType: 'auth.invalid_user' }),
    ]);
    assert.equal(run(noise).length, 0);
  });

  it('raises a critical detection for a success after brute force, then resets', () => {
    const out = run([...[0, 1, 2, 3, 4].map((s) => ssh(s, 'failure')), ssh(6, 'success'), ssh(7, 'failure')]);
    assert.deepEqual(out.map((d) => [d.rule, d.severity]), [['brute_force', 'high'], ['brute_force_success', 'critical']]);
  });

  it('does not flag a success after a couple of typos', () => {
    assert.equal(run([ssh(0, 'failure'), ssh(5, 'failure'), ssh(9, 'success')]).length, 0);
  });

  it('counts failed HTTP logins only when a login path is configured', () => {
    const http = (sec: number, status: number): NormalizedEvent => ({
      ...ssh(sec, 'failure'),
      source: 'nginx',
      eventType: 'http.request',
      outcome: null,
      username: null,
      http: { method: 'POST', path: '/wp-login.php?x=1', protocol: 'HTTP/1.1', status, bytes: 0, referrer: null, userAgent: null },
    });
    const events = [0, 1, 2, 3, 4].map((s) => http(s, 401));
    assert.equal(run(events).length, 0);
    const out = run(events, { httpLoginPath: /^\/wp-login\.php$/ });
    assert.equal(out.length, 1);
    assert.equal(out[0]!.entity, 'ip=203.0.113.5 user=');
    assert.equal(run([0, 1, 2, 3, 4].map((s) => http(s, 200)), { httpLoginPath: /login/ }).length, 0);
  });

  it('sweeps idle keys so state does not grow without bound', () => {
    const d = createBruteForceDetector({ threshold: 5, windowSec: 60, sweepEvery: 100 });
    for (let i = 0; i < 1000; i++) d.observe(ssh(i * 10, 'failure', { srcIp: `10.0.${i >> 8}.${i & 255}` }));
    assert.ok(d.stateSize() < 110, `state size ${d.stateSize()}`);
  });
});
