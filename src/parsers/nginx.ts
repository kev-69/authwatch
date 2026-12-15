import type { NormalizedEvent } from '../events/schema.ts';
import { isIpAddress } from './net.ts';
import { MONTHS } from './time.ts';
import type { LineParser, ParseResult } from './types.ts';

export const NGINX_PARSER_VERSION = 1;

// nginx escapes '"' inside variables as \x22, so a quoted field is: no bare quotes, backslash escapes allowed.
const Q = String.raw`"((?:[^"\\]|\\.)*)"`;

/**
 * combined: $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
 * Also accepts "common" (no referrer or user agent), and keeps any extra fields at the end (custom log_format).
 */
const ACCESS_LINE = new RegExp(String.raw`^(\S+) \S+ (\S+) \[([^\]]+)\] ${Q} (\d{3}) (\d+|-)(?: ${Q} ${Q})?(?: (.*))?$`);
const TIME_LOCAL = /^(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/;
const REQUEST = /^([A-Z]+) (\S+)(?: (HTTP\/\d(?:\.\d)?))?$/;

function parseTimeLocal(value: string): Date | null {
  const m = TIME_LOCAL.exec(value);
  if (!m) return null;
  const month = MONTHS[m[2]!];
  if (month === undefined) return null;
  const offsetMin = (m[7] === '-' ? -1 : 1) * (Number(m[8]) * 60 + Number(m[9]));
  const local = Date.UTC(Number(m[3]), month, Number(m[1]), Number(m[4]), Number(m[5]), Number(m[6]));
  return new Date(local - offsetMin * 60_000);
}

const dashToNull = (v: string | undefined): string | null => (v === undefined || v === '-' || v === '' ? null : v);

export function createNginxParser(): LineParser {
  return {
    source: 'nginx',
    parse(line: string): ParseResult {
      if (line.trim() === '') return { kind: 'skip', reason: 'blank' };
      const m = ACCESS_LINE.exec(line);
      if (!m) return { kind: 'error', reason: 'not_combined_format' };

      const ts = parseTimeLocal(m[3]!);
      if (!ts) return { kind: 'error', reason: 'bad_timestamp' };

      const attributes: Record<string, unknown> = {};
      const remoteAddr = m[1]!;
      const srcIp = isIpAddress(remoteAddr) ? remoteAddr : null;
      if (!srcIp) attributes['remote_addr'] = remoteAddr;

      // Scanners send TLS handshakes or junk to plain-HTTP ports: "\x16\x03\x01..." or "-". Keep them as signals.
      const requestText = m[4]!;
      const req = REQUEST.exec(requestText);
      if (!req) {
        attributes['malformed_request'] = true;
        attributes['request'] = requestText;
      }
      if (m[9]) attributes['extra'] = m[9];

      const event: NormalizedEvent = {
        ts,
        source: 'nginx',
        eventType: 'http.request',
        outcome: null,
        srcIp,
        srcPort: null,
        username: dashToNull(m[2]),
        host: null,
        count: 1,
        http: {
          method: req ? req[1]! : null,
          path: req ? req[2]! : null,
          protocol: req?.[3] ?? null,
          status: Number(m[5]),
          bytes: m[6] === '-' ? null : Number(m[6]),
          referrer: dashToNull(m[7]),
          userAgent: dashToNull(m[8]),
        },
        attributes,
        raw: line,
        parserVersion: NGINX_PARSER_VERSION,
      };
      return { kind: 'event', event };
    },
  };
}
