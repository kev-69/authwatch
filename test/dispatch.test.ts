import assert from 'node:assert/strict';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import nodemailer, { type SendMailOptions } from 'nodemailer';
import { emailChannel, SIGNATURE_HEADER, signWebhook, verifyWebhook, webhookChannel } from '../src/alerts/channels.ts';
import type { Alert } from '../src/alerts/cooldown.ts';
import {
  type AlertMessage, type Channel, DeliveryError, type DeliveryResult, Dispatcher, type Message, withRetry,
} from '../src/alerts/dispatch.ts';
import type { Severity } from '../src/detectors/types.ts';

const alert = (severity: Severity = 'high', rule = 'brute_force', id = 1): Alert => ({
  id,
  fingerprint: `${rule}|ip=203.0.113.7`,
  rule,
  entity: 'ip=203.0.113.7',
  severity,
  firstSeen: new Date('2026-12-18T09:00:00Z'),
  lastSeen: new Date('2026-12-18T09:00:00Z'),
  detections: 1,
  notifications: 1,
  notifiedSeverity: severity,
  lastNotifiedAt: new Date('2026-12-18T09:00:00Z'),
  suppressed: 0,
  srcIp: '203.0.113.7',
  username: 'root',
  summary: '5 failed logins in 60s',
  details: {},
});
const msg = (severity: Severity = 'high', rule = 'brute_force', id = 1): AlertMessage => ({
  kind: 'alert', reason: 'opened', alert: alert(severity, rule, id), suppressedBefore: 0, deliveryId: `alert-${id}-1`,
});
const noSleep = { sleep: async () => {}, random: () => 0.5 };

function recorder(name = 'mem'): Channel & { sent: Message[] } {
  const sent: Message[] = [];
  return { name, sent, async send(m) { sent.push(m); return { attempts: 1 }; } };
}

describe('retry', () => {
  it('backs off exponentially with jitter and gives up after the retries', async () => {
    const waits: number[] = [];
    let calls = 0;
    await assert.rejects(
      withRetry(async () => { calls++; throw new DeliveryError('HTTP 503', true); },
        { retries: 3, baseDelayMs: 100, maxDelayMs: 300, sleep: async (ms) => { waits.push(ms); }, random: () => 1 }),
      (err: DeliveryError) => err.attempts === 4,
    );
    assert.equal(calls, 4);
    assert.deepEqual(waits, [100, 200, 300], 'doubles each time, capped at maxDelayMs');
  });

  it('does not retry permanent failures and honours Retry-After', async () => {
    let calls = 0;
    await assert.rejects(withRetry(async () => { calls++; throw new DeliveryError('HTTP 400', false); }, { retries: 3, baseDelayMs: 1, maxDelayMs: 1, ...noSleep }));
    assert.equal(calls, 1);
    const waits: number[] = [];
    let n = 0;
    const r = await withRetry(async () => { if (n++ === 0) throw new DeliveryError('HTTP 429', true, 2000); return 'ok'; },
      { retries: 3, baseDelayMs: 1, maxDelayMs: 1, sleep: async (ms) => { waits.push(ms); } });
    assert.deepEqual([r.value, r.attempts, waits], ['ok', 2, [2000]]);
  });
});

describe('dispatcher', () => {
  it('routes by minimum severity per channel', async () => {
    const all = recorder('all');
    const pager = recorder('pager');
    const d = new Dispatcher({ routes: [{ channel: all, minSeverity: 'low', ratePerMinute: 0 }, { channel: pager, minSeverity: 'high', ratePerMinute: 0 }] });
    await d.dispatch(msg('medium'));
    await d.dispatch(msg('high'));
    await d.drain();
    assert.equal(all.sent.length, 2);
    assert.equal(pager.sent.length, 1);
  });

  it('rate-limits into a digest, sent when a token frees up, and never holds back critical', async () => {
    let now = 0;
    const ch = recorder();
    const results: DeliveryResult[] = [];
    const d = new Dispatcher({ routes: [{ channel: ch, minSeverity: 'low', ratePerMinute: 2 }], now: () => now, onResult: (r) => { results.push(r); } });
    for (let i = 0; i < 5; i++) await d.dispatch(msg('high', i % 2 ? 'password_spraying' : 'brute_force', i));
    await d.dispatch(msg('critical', 'brute_force_success', 99));
    await d.drain();
    // 2 fit the burst, 3 were held; critical bypassed; drain released the digest.
    assert.deepEqual(ch.sent.map((m) => m.kind), ['alert', 'alert', 'alert', 'digest']);
    const digest = ch.sent[3]!;
    assert.ok(digest.kind === 'digest');
    assert.equal(digest.count, 3);
    assert.deepEqual(digest.byRule, { brute_force: 2, password_spraying: 1 });
    assert.equal(results.filter((r) => r.outcome === 'rate_limited').length, 3);

    // After a minute the bucket refills: the next held digest goes out ahead of the new alert.
    for (let i = 0; i < 3; i++) await d.dispatch(msg('high', 'brute_force', 10 + i));
    now += 60_000;
    await d.dispatch(msg('high', 'brute_force', 20));
    await d.drain();
    assert.deepEqual(ch.sent.slice(4).map((m) => m.kind), ['digest', 'alert']);
  });

  it('reports a failing channel without throwing or blocking others', async () => {
    const bad: Channel = { name: 'bad', async send() { throw Object.assign(new DeliveryError('HTTP 500', true), { attempts: 4 }); } };
    const good = recorder();
    const results: DeliveryResult[] = [];
    const d = new Dispatcher({ routes: [{ channel: bad, minSeverity: 'low', ratePerMinute: 0 }, { channel: good, minSeverity: 'low', ratePerMinute: 0 }], onResult: (r) => { results.push(r); } });
    await d.dispatch(msg());
    await d.drain();
    assert.deepEqual(results.map((r) => [r.channel, r.outcome, r.attempts]).sort(), [['bad', 'failed', 4], ['mem', 'sent', 1]]);
    assert.equal(d.totals.failed, 1);
  });
});

describe('webhook channel', () => {
  let server: Server;
  let url: string;
  let handler: (req: IncomingMessage, body: string, res: ServerResponse) => void;
  before(async () => {
    server = createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => handler(req, body, res));
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/hook`;
  });
  after(() => new Promise<void>((r) => { server.close(() => r()); server.closeAllConnections(); }));

  it('posts a signed JSON payload the receiver can verify', async () => {
    let seen: { sig: string | undefined; body: string; delivery: string | undefined } | null = null;
    handler = (req, body, res) => {
      seen = { sig: req.headers[SIGNATURE_HEADER] as string, body, delivery: req.headers['x-authwatch-delivery'] as string };
      res.writeHead(204).end();
    };
    const r = await webhookChannel({ url, secret: 's3cret' }).send(msg());
    assert.equal(r.attempts, 1);
    assert.ok(seen);
    const { sig, body, delivery } = seen as { sig: string; body: string; delivery: string };
    assert.equal(delivery, 'alert-1-1');
    assert.ok(verifyWebhook('s3cret', sig, body));
    assert.ok(!verifyWebhook('wrong', sig, body), 'wrong secret');
    assert.ok(!verifyWebhook('s3cret', sig, body.replace('203.0.113.7', '198.51.100.1')), 'tampered body');
    const payload = JSON.parse(body);
    assert.equal(payload.type, 'alert');
    assert.equal(payload.alert.rule, 'brute_force');
  });

  it('rejects stale signatures (replay protection)', () => {
    const sig = signWebhook('k', '{}', 1_000_000);
    assert.ok(verifyWebhook('k', sig, '{}', { nowSec: 1_000_100 }));
    assert.ok(!verifyWebhook('k', sig, '{}', { nowSec: 1_000_400 }));
  });

  it('retries 5xx with the same delivery id, and stops on 4xx', async () => {
    const ids: string[] = [];
    handler = (req, _body, res) => {
      ids.push(req.headers['x-authwatch-delivery'] as string);
      res.writeHead(ids.length < 3 ? 503 : 200).end();
    };
    const r = await webhookChannel({ url, retry: noSleep }).send(msg());
    assert.equal(r.attempts, 3);
    assert.deepEqual(new Set(ids), new Set(['alert-1-1']));

    let calls = 0;
    handler = (_req, _body, res) => { calls++; res.writeHead(404).end(); };
    await assert.rejects(webhookChannel({ url, retry: noSleep }).send(msg()), /HTTP 404/);
    assert.equal(calls, 1);
  });

  it('times out a hanging receiver and sends Slack-format text', async () => {
    handler = () => {}; // never answers
    await assert.rejects(webhookChannel({ url, timeoutMs: 50, retry: { retries: 0 } }).send(msg()), /timed out after 50 ms/);
    let body = '';
    handler = (_req, b, res) => { body = b; res.writeHead(200).end('ok'); };
    await webhookChannel({ url, format: 'slack' }).send(msg('critical'));
    assert.match(JSON.parse(body).text, /^\[CRITICAL\] brute_force ip=203\.0\.113\.7/);
  });
});

describe('email channel', () => {
  it('sends a subject with severity and threads reminders to the original', async () => {
    const transport = nodemailer.createTransport({ jsonTransport: true });
    const sent: { subject: string; messageId: string; inReplyTo?: string }[] = [];
    const orig = transport.sendMail.bind(transport);
    transport.sendMail = (async (mail: SendMailOptions) => {
      const info = await orig(mail);
      sent.push(JSON.parse(info.message as unknown as string));
      return info;
    }) as typeof transport.sendMail;
    const ch = emailChannel({ transport, from: 'authwatch@lab.local', to: ['soc@lab.local'] });
    await ch.send(msg('high', 'brute_force', 7));
    await ch.send({ ...msg('high', 'brute_force', 7), reason: 'reminder', suppressedBefore: 12, deliveryId: 'alert-7-2' });
    assert.equal(sent[0]!.subject, '[authwatch] HIGH brute_force ip=203.0.113.7');
    assert.equal(sent[0]!.messageId, '<alert-7@authwatch>');
    assert.equal(sent[1]!.subject, '[authwatch] HIGH brute_force ip=203.0.113.7 (reminder)');
    assert.equal(sent[1]!.inReplyTo, '<alert-7@authwatch>');
  });
});
