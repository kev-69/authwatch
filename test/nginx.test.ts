import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { NormalizedEvent } from '../src/events/schema.ts';
import { createNginxParser } from '../src/parsers/nginx.ts';
import type { ParseResult } from '../src/parsers/types.ts';

function event(result: ParseResult): NormalizedEvent {
  assert.equal(result.kind, 'event', `expected an event, got ${JSON.stringify(result)}`);
  return (result as { event: NormalizedEvent }).event;
}

const parse = (line: string) => createNginxParser().parse(line);

describe('nginx combined log parser', () => {
  it('parses a combined-format line and converts the offset to UTC', () => {
    const e = event(parse('203.0.113.9 - - [15/Dec/2026:10:15:32 +0100] "POST /api/login?next=%2F HTTP/1.1" 401 52 "https://example.test/login" "Mozilla/5.0 (X11; Linux x86_64)"'));
    assert.equal(e.ts.toISOString(), '2026-12-15T09:15:32.000Z');
    assert.equal(e.srcIp, '203.0.113.9');
    assert.equal(e.username, null);
    assert.deepEqual(e.http, {
      method: 'POST',
      path: '/api/login?next=%2F',
      protocol: 'HTTP/1.1',
      status: 401,
      bytes: 52,
      referrer: 'https://example.test/login',
      userAgent: 'Mozilla/5.0 (X11; Linux x86_64)',
    });
  });

  it('handles escaped quotes, basic-auth users and "-" fields', () => {
    const e = event(parse('2001:db8::1 - admin [15/Dec/2026:00:00:00 +0000] "GET / HTTP/2.0" 304 - "-" "curl \\x22quoted\\x22"'));
    assert.equal(e.username, 'admin');
    assert.equal(e.srcIp, '2001:db8::1');
    assert.equal(e.http?.bytes, null);
    assert.equal(e.http?.referrer, null);
    assert.equal(e.http?.userAgent, 'curl \\x22quoted\\x22');
  });

  it('keeps malformed requests (scanner traffic) as signals', () => {
    const e = event(parse('198.51.100.4 - - [15/Dec/2026:03:01:02 +0000] "\\x16\\x03\\x01\\x00\\xA5\\x01" 400 157 "-" "-"'));
    assert.equal(e.http?.method, null);
    assert.equal(e.attributes['malformed_request'], true);
    assert.equal(e.http?.status, 400);
  });

  it('accepts common format and keeps extra custom fields', () => {
    assert.equal(event(parse('10.0.0.1 - - [15/Dec/2026:00:00:00 +0000] "GET /a HTTP/1.0" 200 10')).http?.userAgent, null);
    const extra = event(parse('10.0.0.1 - - [15/Dec/2026:00:00:00 +0000] "GET /a HTTP/1.1" 200 10 "-" "ua" "10.9.9.9" rt=0.012'));
    assert.equal(extra.attributes['extra'], '"10.9.9.9" rt=0.012');
  });

  it('reports lines in other formats as errors', () => {
    assert.deepEqual(parse('2026/12/15 10:00:00 [error] 12#12: *1 open() failed'), { kind: 'error', reason: 'not_combined_format' });
    assert.deepEqual(parse('10.0.0.1 - - [15/Dec/2026 00:00:00] "GET / HTTP/1.1" 200 1 "-" "-"'), { kind: 'error', reason: 'bad_timestamp' });
  });
});
