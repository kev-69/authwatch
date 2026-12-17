import type { NormalizedEvent } from '../events/schema.ts';

export type Severity = 'low' | 'medium' | 'high' | 'critical';

/**
 * Raw detector output: "this rule matched at this moment". Detections are not alerts yet.
 * The alerting stage (week 5) groups detections by (rule, entity), applies cooldowns and decides what to send.
 */
export interface Detection {
  rule: string;
  /** Event time of the event that triggered the detection. */
  ts: Date;
  severity: Severity;
  /** Stable identity of what the detection is about, for example "ip=1.2.3.4 user=root". Dedupe key with rule. */
  entity: string;
  srcIp: string | null;
  username: string | null;
  summary: string;
  details: Record<string, unknown>;
}

/** Detectors are synchronous and use event time only, so replays always give the same output. */
export interface Detector {
  readonly name: string;
  observe(event: NormalizedEvent): Detection[];
  /** Number of keys of state held, exported as a metric to watch memory. */
  stateSize(): number;
  /** Called once at the end of the input: windowed detectors report their last, unfinished window. */
  flush?(): Detection[];
}
