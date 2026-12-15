import type { EventType, NormalizedEvent, Outcome } from '../events/schema.ts';
import { findIp, findPort, isIpAddress } from './net.ts';
import { localToUtc, MONTHS, SyslogYearResolver } from './time.ts';
import type { LineParser, ParseResult } from './types.ts';

export const SSH_PARSER_VERSION = 1;

export interface SshParserOptions {
  /** Year for the first BSD-syslog line (that format has no year). Default: the current UTC year. */
  year?: number;
  /** IANA zone the log was written in (BSD syslog has no offset). Default: UTC. */
  timeZone?: string;
}

/** "Dec 10 06:55:46 LabSZ sshd[24200]: message" */
const BSD_HEADER = /^([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\S+) ([\w./-]+)(?:\[(\d+)\])?: ?(.*)$/;
/** "2026-12-15T09:40:00.123456+00:00 host sshd[123]: message" (rsyslog high-precision, journald exports) */
const ISO_HEADER = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2}) (\S+) ([\w./-]+)(?:\[(\d+)\])?: ?(.*)$/;
/** OpenSSH 9.8+ logs per-connection work from sshd-session (and sshd-auth in later versions). */
const SSHD_PROGRAM = /^sshd(?:-session|-auth)?$/;
const REPEATED = /^message repeated (\d+) times: \[ ?(.*?) ?\]$/;

interface Header {
  ts: Date;
  host: string;
  program: string;
  pid: number | null;
  message: string;
}

interface Extracted {
  eventType: EventType;
  outcome?: Outcome | null;
  username?: string | null;
  srcIp?: string | null;
  srcPort?: number | null;
  attributes?: Record<string, unknown>;
}

interface Rule {
  name: string;
  re: RegExp;
  build: (m: RegExpExecArray, msg: string) => Extracted | 'skip';
}

/** Parse "logname= uid=0 euid=0 tty=ssh ruser= rhost=1.2.3.4  user=root". */
function pamKv(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of text.matchAll(/(\w+)=(\S*)/g)) out[m[1]!] = m[2]!;
  return out;
}

function pamEvent(kv: Record<string, string>, extra: Record<string, unknown> = {}): Extracted {
  const rhost = kv['rhost'] ?? '';
  return {
    eventType: 'auth.pam_failure',
    outcome: 'failure',
    username: kv['user'] || null,
    srcIp: isIpAddress(rhost) ? rhost : null,
    attributes: rhost && !isIpAddress(rhost) ? { ...extra, rhost } : extra,
  };
}

function disconnectUser(msg: string): string | null {
  const m = /\b(?:invalid|authenticating) user (\S+)/.exec(msg) ?? /failures for (?:invalid user )?(\S+)/.exec(msg);
  return m ? m[1]! : null;
}

/** First match wins, so the order matters. */
const RULES: Rule[] = [
  {
    // "Failed password for invalid user admin from 1.2.3.4 port 5022 ssh2"
    // The greedy (.*) takes the last " from ", because attackers put " from " inside usernames.
    name: 'failed',
    re: /^Failed (\S+) for (invalid user )?(.*) from (\S+) port (\d+)/,
    build: (m) => ({
      eventType: 'auth.login',
      outcome: 'failure',
      username: m[3]!,
      srcIp: m[4]!,
      srcPort: Number(m[5]),
      attributes: { method: m[1]!, invalid_user: m[2] !== undefined },
    }),
  },
  {
    // "Accepted publickey for fred from 1.2.3.4 port 2222 ssh2: ED25519 SHA256:..."
    name: 'accepted',
    re: /^Accepted (\S+) for (.*) from (\S+) port (\d+)/,
    build: (m) => ({
      eventType: 'auth.login',
      outcome: 'success',
      username: m[2]!,
      srcIp: m[3]!,
      srcPort: Number(m[4]),
      attributes: { method: m[1]! },
    }),
  },
  {
    // "Invalid user webmaster from 173.234.31.186" / "... port 4242"
    name: 'invalid_user',
    re: /^Invalid user (.*) from (\S+?)(?: port (\d+))?$/,
    build: (m) => ({
      eventType: 'auth.invalid_user',
      outcome: 'failure',
      username: m[1]!,
      srcIp: m[2]!,
      srcPort: m[3] ? Number(m[3]) : null,
    }),
  },
  {
    name: 'max_attempts',
    re: /^(?:error: )?maximum authentication attempts exceeded for (invalid user )?(.*) from (\S+) port (\d+)/,
    build: (m) => ({
      eventType: 'auth.max_attempts',
      outcome: 'failure',
      username: m[2]!,
      srcIp: m[3]!,
      srcPort: Number(m[4]),
      attributes: { invalid_user: m[1] !== undefined },
    }),
  },
  {
    name: 'pam_failure',
    re: /^pam_unix\(sshd:auth\): authentication failure;(.*)$/,
    build: (m) => pamEvent(pamKv(m[1]!)),
  },
  {
    // A summary line: the individual failures were already logged as "Failed ..." lines.
    name: 'pam_more_failures',
    re: /^PAM (\d+) more authentication failures?;(.*)$/,
    build: (m) => pamEvent(pamKv(m[2]!), { additional_failures: Number(m[1]) }),
  },
  {
    name: 'reverse_mapping',
    re: /^(?:reverse mapping checking getaddrinfo for \S+ \[(\S+)\] failed|Address (\S+) maps to \S+, but this does not map back)/,
    build: (m) => ({ eventType: 'net.reverse_mapping_failed', srcIp: m[1] ?? m[2]! }),
  },
  {
    name: 'probe',
    re: /^(?:fatal: |error: )?(?:Did not receive identification string|Bad protocol version identification|banner exchange|kex_exchange_identification|Unable to negotiate|ssh_dispatch_run_fatal|Protocol major versions differ)/,
    build: (_m, msg) => ({
      eventType: 'net.probe',
      srcIp: findIp(msg),
      srcPort: findPort(msg),
      attributes: { detail: msg },
    }),
  },
  {
    name: 'disconnect',
    re: /^(?:error: )?(?:Received disconnect|Disconnected|Connection closed|Connection reset|Disconnecting)\b/,
    build: (_m, msg) => ({
      eventType: 'session.disconnect',
      username: disconnectUser(msg),
      srcIp: findIp(msg),
      srcPort: findPort(msg),
      attributes: {
        preauth: msg.includes('[preauth]'),
        too_many_failures: msg.includes('Too many authentication failures'),
      },
    }),
  },
  {
    // Well-formed sshd lines that are not security-relevant here.
    name: 'ignored',
    re: /^(?:pam_unix\(sshd:(?:session|account)\)|pam_unix\(sshd:auth\): check pass|PAM service\(sshd\) ignoring max retries|input_userauth_request|Server listening|Received signal|Starting session|Close session|Postponed|User child|Transferred|subsystem request|Exiting on signal|Timeout before authentication|Connection from|pam_systemd|Accepted key|Server version|Changed root|syslogin_perform_logout|Nasty PTR record|Corrupted MAC|userauth_pubkey|drop connection|beginning MaxStartups|exited MaxStartups|Read error|fatal: |error: )/,
    build: () => 'skip',
  },
];

export function createSshAuthParser(options: SshParserOptions = {}): LineParser {
  const timeZone = options.timeZone ?? 'UTC';
  const years = new SyslogYearResolver(options.year ?? new Date().getUTCFullYear());

  function parseHeader(line: string): Header | null {
    const bsd = BSD_HEADER.exec(line);
    if (bsd) {
      const month = MONTHS[bsd[1]!];
      if (month === undefined) return null;
      const year = years.resolve(month);
      const ts = localToUtc(year, month, Number(bsd[2]), Number(bsd[3]), Number(bsd[4]), Number(bsd[5]), 0, timeZone);
      return { ts, host: bsd[6]!, program: bsd[7]!, pid: bsd[8] ? Number(bsd[8]) : null, message: bsd[9]! };
    }
    const iso = ISO_HEADER.exec(line);
    if (iso) {
      // Date.parse is only guaranteed to handle 3 fractional digits.
      const fraction = iso[2] ? iso[2].slice(0, 4).padEnd(4, '0') : '';
      const ts = new Date(`${iso[1]}${fraction}${iso[3]}`);
      if (Number.isNaN(ts.getTime())) return null;
      return { ts, host: iso[4]!, program: iso[5]!, pid: iso[6] ? Number(iso[6]) : null, message: iso[7]! };
    }
    return null;
  }

  return {
    source: 'ssh',
    parse(line: string): ParseResult {
      if (line.trim() === '') return { kind: 'skip', reason: 'blank' };
      const header = parseHeader(line);
      if (!header) return { kind: 'error', reason: 'bad_header' };
      if (!SSHD_PROGRAM.test(header.program)) return { kind: 'skip', reason: 'not_sshd' };

      let message = header.message.trim();
      let count = 1;
      const repeated = REPEATED.exec(message);
      if (repeated) {
        count = Number(repeated[1]);
        message = repeated[2]!;
      }

      for (const rule of RULES) {
        const m = rule.re.exec(message);
        if (!m) continue;
        const x = rule.build(m, message);
        if (x === 'skip') return { kind: 'skip', reason: 'irrelevant_sshd_message' };

        const attributes: Record<string, unknown> = { rule: rule.name, ...x.attributes };
        if (header.pid !== null) attributes['pid'] = header.pid;
        if (header.program !== 'sshd') attributes['program'] = header.program;

        // The source field is not always an IP (for example, a hostname when UseDNS is on). Keep it, but not in srcIp.
        let srcIp = x.srcIp ?? null;
        if (srcIp !== null && !isIpAddress(srcIp)) {
          attributes['src_host'] = srcIp;
          srcIp = null;
        }

        const event: NormalizedEvent = {
          ts: header.ts,
          source: 'ssh',
          eventType: x.eventType,
          outcome: x.outcome ?? null,
          srcIp,
          srcPort: x.srcPort ?? null,
          username: x.username || null,
          host: header.host,
          count,
          http: null,
          attributes,
          raw: line,
          parserVersion: SSH_PARSER_VERSION,
        };
        return { kind: 'event', event };
      }
      return { kind: 'error', reason: 'unrecognized_sshd_message' };
    },
  };
}
