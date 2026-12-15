import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { NormalizedEvent } from '../src/events/schema.ts';
import { createSshAuthParser, type SshParserOptions } from '../src/parsers/ssh-auth.ts';
import type { ParseResult } from '../src/parsers/types.ts';

function event(result: ParseResult): NormalizedEvent {
  assert.equal(result.kind, 'event', `expected an event, got ${JSON.stringify(result)}`);
  return (result as { event: NormalizedEvent }).event;
}

const parse = (line: string, opts: SshParserOptions = { year: 2026 }) => createSshAuthParser(opts).parse(line);

describe('ssh auth.log parser', () => {
  it('parses a failed password for an invalid user (LogHub format)', () => {
    const e = event(parse('Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2'));
    assert.equal(e.eventType, 'auth.login');
    assert.equal(e.outcome, 'failure');
    assert.equal(e.username, 'webmaster');
    assert.equal(e.srcIp, '173.234.31.186');
    assert.equal(e.srcPort, 38926);
    assert.equal(e.host, 'LabSZ');
    assert.equal(e.ts.toISOString(), '2026-12-10T06:55:48.000Z');
    assert.deepEqual(e.attributes, { rule: 'failed', method: 'password', invalid_user: true, pid: 24200 });
  });

  it('parses a failed password for a valid user', () => {
    const e = event(parse('Dec 10 09:32:20 LabSZ sshd[24680]: Failed password for root from 5.36.59.76 port 42393 ssh2'));
    assert.equal(e.username, 'root');
    assert.equal(e.attributes['invalid_user'], false);
  });

  it('uses the last " from " when the username contains one', () => {
    const e = event(parse('Dec 10 09:32:20 h sshd[1]: Failed password for invalid user a from b from 10.0.0.9 port 22 ssh2'));
    assert.equal(e.username, 'a from b');
    assert.equal(e.srcIp, '10.0.0.9');
  });

  it('parses accepted logins with key details after the port', () => {
    const e = event(parse('Dec 15 09:40:01 vm sshd[901]: Accepted publickey for kofi from 2001:db8::7 port 51122 ssh2: ED25519 SHA256:abc'));
    assert.equal(e.outcome, 'success');
    assert.equal(e.username, 'kofi');
    assert.equal(e.srcIp, '2001:db8::7');
    assert.equal(e.attributes['method'], 'publickey');
  });

  it('expands "message repeated N times" into a count', () => {
    const e = event(parse('Dec 10 07:08:30 LabSZ sshd[24208]: message repeated 5 times: [ Failed password for root from 112.95.230.3 port 56512 ssh2]'));
    assert.equal(e.eventType, 'auth.login');
    assert.equal(e.count, 5);
    assert.equal(e.username, 'root');
  });

  it('parses invalid user lines with and without a port', () => {
    const a = event(parse('Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186'));
    assert.equal(a.eventType, 'auth.invalid_user');
    assert.equal(a.srcPort, null);
    const b = event(parse('Dec 10 06:55:46 h sshd[1]: Invalid user admin from 10.1.1.1 port 4242'));
    assert.equal(b.srcPort, 4242);
  });

  it('maps an empty username to null', () => {
    const e = event(parse('Dec 10 06:55:46 h sshd[1]: Invalid user  from 10.1.1.1 port 4242'));
    assert.equal(e.username, null);
  });

  it('parses PAM failures, keeping a hostname rhost out of srcIp', () => {
    const ip = event(parse('Dec 10 06:55:48 LabSZ sshd[24200]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=173.234.31.186  user=root'));
    assert.equal(ip.eventType, 'auth.pam_failure');
    assert.equal(ip.srcIp, '173.234.31.186');
    assert.equal(ip.username, 'root');
    const host = event(parse('Dec 10 09:32:20 LabSZ sshd[24680]: PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=5.36.59.76.dynamic-dsl-ip.omantel.net.om  user=root'));
    assert.equal(host.srcIp, null);
    assert.equal(host.attributes['rhost'], '5.36.59.76.dynamic-dsl-ip.omantel.net.om');
    assert.equal(host.attributes['additional_failures'], 5);
  });

  it('classifies disconnects and probes', () => {
    const d = event(parse('Dec 10 07:02:47 LabSZ sshd[24203]: Connection closed by authenticating user root 212.47.254.145 port 51130 [preauth]'));
    assert.equal(d.eventType, 'session.disconnect');
    assert.equal(d.username, 'root');
    assert.equal(d.srcIp, '212.47.254.145');
    assert.equal(d.attributes['preauth'], true);

    const tooMany = event(parse('Dec 10 09:32:20 LabSZ sshd[24680]: Disconnecting: Too many authentication failures for admin [preauth]'));
    assert.equal(tooMany.username, 'admin');
    assert.equal(tooMany.attributes['too_many_failures'], true);

    const rd = event(parse('Dec 10 06:55:48 LabSZ sshd[24200]: Received disconnect from 173.234.31.186: 11: Bye Bye [preauth]'));
    assert.equal(rd.srcIp, '173.234.31.186');

    const p = event(parse('Dec 10 11:03:44 LabSZ sshd[25455]: Did not receive identification string from 103.99.0.122'));
    assert.equal(p.eventType, 'net.probe');
    assert.equal(p.srcIp, '103.99.0.122');
  });

  it('parses reverse-mapping warnings', () => {
    const e = event(parse('Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for ns.marryaldkfaczcz.com [173.234.31.186] failed - POSSIBLE BREAK-IN ATTEMPT!'));
    assert.equal(e.eventType, 'net.reverse_mapping_failed');
    assert.equal(e.srcIp, '173.234.31.186');
  });

  it('accepts sshd-session (OpenSSH 9.8+) and ISO timestamps with microseconds', () => {
    const e = event(parse('2026-12-15T09:40:00.123456+01:00 vm sshd-session[77]: Failed password for root from 10.0.0.5 port 2200 ssh2'));
    assert.equal(e.ts.toISOString(), '2026-12-15T08:40:00.123Z');
    assert.equal(e.attributes['program'], 'sshd-session');
  });

  it('skips other programs and irrelevant sshd lines, and errors on unknown ones', () => {
    assert.deepEqual(parse('Dec 10 06:55:46 vm CRON[123]: pam_unix(cron:session): session opened for user root'), { kind: 'skip', reason: 'not_sshd' });
    assert.deepEqual(parse('Dec 10 06:55:46 vm sshd[1]: pam_unix(sshd:session): session opened for user kofi by (uid=0)'), { kind: 'skip', reason: 'irrelevant_sshd_message' });
    assert.deepEqual(parse(''), { kind: 'skip', reason: 'blank' });
    assert.deepEqual(parse('garbage'), { kind: 'error', reason: 'bad_header' });
    assert.deepEqual(parse('Dec 10 06:55:46 vm sshd[1]: something new in OpenSSH 11'), { kind: 'error', reason: 'unrecognized_sshd_message' });
  });

  it('rolls the year over from December to January', () => {
    const p = createSshAuthParser({ year: 2026 });
    const dec = event(p.parse('Dec 31 23:59:59 h sshd[1]: Invalid user a from 10.0.0.1'));
    const jan = event(p.parse('Jan  1 00:00:01 h sshd[1]: Invalid user a from 10.0.0.1'));
    assert.equal(dec.ts.toISOString(), '2026-12-31T23:59:59.000Z');
    assert.equal(jan.ts.toISOString(), '2027-01-01T00:00:01.000Z');
  });

  it('converts local syslog time using the configured time zone, including DST', () => {
    const winter = event(parse('Jan 15 12:00:00 h sshd[1]: Invalid user a from 10.0.0.1', { year: 2026, timeZone: 'Europe/London' }));
    const summer = event(parse('Jul 15 12:00:00 h sshd[1]: Invalid user a from 10.0.0.1', { year: 2026, timeZone: 'Europe/London' }));
    assert.equal(winter.ts.toISOString(), '2026-01-15T12:00:00.000Z');
    assert.equal(summer.ts.toISOString(), '2026-07-15T11:00:00.000Z');
  });
});
