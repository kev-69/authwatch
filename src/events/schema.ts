/**
 * The normalized event schema. Every parser maps its source format onto this
 * shape; detectors and storage only ever see NormalizedEvent.
 *
 * Keep this in sync with migrations/001_events.sql.
 */

export type Source = 'ssh' | 'nginx' | 'waf';

export type EventType =
  /** A single authentication attempt with a definite outcome ("Failed password", "Accepted publickey"). */
  | 'auth.login'
  /** sshd saw a username that does not exist on the host. */
  | 'auth.invalid_user'
  /** PAM-level failure. Usually duplicates an auth.login failure: do not count both. */
  | 'auth.pam_failure'
  /** sshd hit MaxAuthTries for a connection. */
  | 'auth.max_attempts'
  /** Connection closed or disconnected, often pre-authentication. */
  | 'session.disconnect'
  /** Scanner-style noise: no identification string, bad banner, failed key exchange. */
  | 'net.probe'
  /** Reverse DNS for the client does not match ("POSSIBLE BREAK-IN ATTEMPT"). */
  | 'net.reverse_mapping_failed'
  | 'http.request';

export type Outcome = 'success' | 'failure';

export interface HttpFields {
  method: string | null;
  /** Request target as sent, including any query string. */
  path: string | null;
  protocol: string | null;
  status: number;
  bytes: number | null;
  referrer: string | null;
  userAgent: string | null;
}

export interface NormalizedEvent {
  /** When the event happened according to the log line, in UTC. Not ingestion time. */
  ts: Date;
  source: Source;
  eventType: EventType;
  outcome: Outcome | null;
  srcIp: string | null;
  srcPort: number | null;
  username: string | null;
  /** The host that wrote the log line. */
  host: string | null;
  /**
   * How many occurrences this event stands for. syslog collapses duplicates into
   * "message repeated N times: [...]"; ignoring that undercounts brute force.
   */
  count: number;
  http: HttpFields | null;
  /** Source-specific extras that do not deserve their own column (yet). */
  attributes: Record<string, unknown>;
  /** The original line, kept for investigation and for re-parsing after parser fixes. */
  raw: string;
  parserVersion: number;
}
