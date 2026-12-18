/** Notification channels: stdout (NDJSON), webhook (signed JSON or Slack text) and email (SMTP). */
import { createHmac, timingSafeEqual } from 'node:crypto';
import nodemailer, { type Transporter } from 'nodemailer';
import type { AlertMessage, Channel, Message, RetryOptions } from './dispatch.ts';
import { DeliveryError, describe, RETRY_DEFAULTS, severityOf, withRetry } from './dispatch.ts';

/** The JSON body sent to webhooks and printed on stdout. Snake case, like the database. */
export function toPayload(message: Message): Record<string, unknown> {
  if (message.kind === 'digest') {
    return {
      id: message.deliveryId,
      type: 'digest',
      text: describe(message),
      count: message.count,
      by_severity: message.bySeverity,
      by_rule: message.byRule,
      from: message.from.toISOString(),
      to: message.to.toISOString(),
    };
  }
  if (message.kind === 'group') {
    return {
      id: message.deliveryId,
      type: 'group',
      key: message.key,
      severity: severityOf(message),
      text: describe(message),
      alerts: message.alerts.map((m) => ({ id: m.deliveryId, reason: m.reason, text: describe(m), alert: alertBody(m) })),
    };
  }
  return { id: message.deliveryId, type: 'alert', reason: message.reason, text: describe(message), alert: alertBody(message) };
}

function alertBody(message: AlertMessage): Record<string, unknown> {
  const a = message.alert;
  return {
    id: a.id,
    rule: a.rule,
    entity: a.entity,
    severity: a.severity,
    first_seen: a.firstSeen.toISOString(),
    last_seen: a.lastSeen.toISOString(),
    detections: a.detections,
    notifications: a.notifications,
    suppressed_since_last: message.suppressedBefore,
    src_ip: a.srcIp,
    username: a.username,
    summary: a.summary,
    details: a.details,
  };
}

export function stdoutChannel(write: (line: string) => Promise<void>): Channel {
  return {
    name: 'stdout',
    async send(message) {
      await write(`${JSON.stringify(toPayload(message))}\n`);
      return { attempts: 1 };
    },
  };
}

// ---------------------------------------------------------------- webhook

export const SIGNATURE_HEADER = 'x-authwatch-signature';

/**
 * Stripe-style signature: "t=<unix seconds>,v1=<hex HMAC-SHA256 of `${t}.${body}`>".
 * Signing the timestamp with the body lets the receiver reject replays of old requests.
 */
export function signWebhook(secret: string, body: string, unixSec: number): string {
  const mac = createHmac('sha256', secret).update(`${unixSec}.${body}`).digest('hex');
  return `t=${unixSec},v1=${mac}`;
}

export function verifyWebhook(secret: string, header: string | undefined, body: string, opts: { toleranceSec?: number; nowSec?: number } = {}): boolean {
  if (!header) return false;
  const parts = Object.fromEntries(header.split(',').map((p) => p.split('=', 2) as [string, string]));
  const t = Number(parts.t);
  if (!Number.isInteger(t) || !parts.v1) return false;
  const now = opts.nowSec ?? Math.floor(Date.now() / 1000);
  if (Math.abs(now - t) > (opts.toleranceSec ?? 300)) return false;
  const expected = Buffer.from(signWebhook(secret, body, t).split('v1=')[1]!, 'hex');
  const given = Buffer.from(parts.v1, 'hex');
  // Constant-time comparison: a plain === leaks how many leading characters matched.
  return given.length === expected.length && timingSafeEqual(given, expected);
}

export interface WebhookOptions {
  url: string;
  /** HMAC secret. Without one, requests are unsigned. */
  secret?: string | undefined;
  /** json: the full payload; slack: {"text": ...} for Slack, Mattermost and Teams-style incoming webhooks. */
  format?: 'json' | 'slack';
  timeoutMs?: number;
  retry?: Partial<RetryOptions>;
  fetch?: typeof fetch;
}

/** Retry-After is seconds or an HTTP date. Capped so a hostile server cannot park us for hours. */
function retryAfterMs(header: string | null, capMs: number): number | null {
  if (!header) return null;
  const sec = Number(header);
  const ms = Number.isFinite(sec) ? sec * 1000 : Date.parse(header) - Date.now();
  return Number.isFinite(ms) ? Math.min(Math.max(0, ms), capMs) : null;
}

export function webhookChannel(opts: WebhookOptions): Channel {
  const doFetch = opts.fetch ?? fetch;
  const retry = { ...RETRY_DEFAULTS, ...opts.retry };
  const timeoutMs = opts.timeoutMs ?? 5000;
  return {
    name: 'webhook',
    async send(message) {
      const body = JSON.stringify(opts.format === 'slack' ? { text: describe(message) } : toPayload(message));
      const { attempts } = await withRetry(async () => {
        const headers: Record<string, string> = {
          'content-type': 'application/json',
          'user-agent': 'authwatch',
          // Same id on every retry: the receiver can drop a duplicate if a response was lost.
          'x-authwatch-delivery': message.deliveryId,
        };
        // Signed per attempt so the timestamp stays fresh across retries.
        if (opts.secret) headers[SIGNATURE_HEADER] = signWebhook(opts.secret, body, Math.floor(Date.now() / 1000));
        let res: Response;
        try {
          res = await doFetch(opts.url, { method: 'POST', headers, body, signal: AbortSignal.timeout(timeoutMs) });
        } catch (err) {
          const e = err as Error;
          throw new DeliveryError(e.name === 'TimeoutError' ? `timed out after ${timeoutMs} ms` : e.message, true);
        }
        await res.body?.cancel();
        if (res.ok) return;
        const retryable = res.status === 408 || res.status === 425 || res.status === 429 || res.status >= 500;
        throw new DeliveryError(`HTTP ${res.status}`, retryable, retryAfterMs(res.headers.get('retry-after'), 60_000));
      }, retry);
      return { attempts };
    },
  };
}

// ---------------------------------------------------------------- email

export interface EmailOptions {
  /** SMTP URL, e.g. smtp://localhost:1025 (Mailpit) or smtps://user:pass@smtp.example.com. */
  smtpUrl?: string;
  /** Or a ready nodemailer transport (tests use jsonTransport). */
  transport?: Transporter;
  from: string;
  to: string[];
  retry?: Partial<RetryOptions>;
}

export function emailChannel(opts: EmailOptions): Channel {
  if (!opts.transport && !opts.smtpUrl) throw new Error('email channel needs smtpUrl or transport');
  const transport = opts.transport ?? nodemailer.createTransport(opts.smtpUrl!);
  const retry = { ...RETRY_DEFAULTS, ...opts.retry };
  return {
    name: 'email',
    async send(message) {
      const subject =
        message.kind === 'digest' ? `[authwatch] ${message.count} alerts held back by the rate limit` :
        message.kind === 'group' ? `[authwatch] ${severityOf(message).toUpperCase()} ${message.key}: ${message.alerts.length} alerts` :
        `[authwatch] ${message.alert.severity.toUpperCase()} ${message.alert.rule} ${message.alert.entity}${message.reason === 'opened' ? '' : ` (${message.reason})`}`;
      const lines = message.kind === 'group' ? [describe(message), ...message.alerts.map((m) => `  - ${describe(m)}`)] : [describe(message)];
      const text = [...lines, '', JSON.stringify(toPayload(message), null, 2)].join('\n');
      // Reminders and escalations reference the first notification, so mail clients thread them.
      const thread = message.kind === 'alert' && message.alert.id !== null ? `<alert-${message.alert.id}@authwatch>` : undefined;
      const { attempts } = await withRetry(async () => {
        try {
          await transport.sendMail({
            from: opts.from,
            to: opts.to,
            subject,
            text,
            messageId: message.kind === 'alert' && message.reason === 'opened' && thread ? thread : `<${message.deliveryId}@authwatch>`,
            ...(thread && message.kind === 'alert' && message.reason !== 'opened' && { inReplyTo: thread, references: [thread] }),
          });
        } catch (err) {
          // SMTP 4xx = try again later, 5xx = permanent (bad address, rejected). No code = connection problem.
          const code = (err as { responseCode?: number }).responseCode;
          throw new DeliveryError((err as Error).message, code === undefined || code < 500);
        }
      }, retry);
      return { attempts };
    },
    async close() {
      transport.close();
    },
  };
}
