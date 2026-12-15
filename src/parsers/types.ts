import type { NormalizedEvent, Source } from '../events/schema.ts';

/**
 * - event: the line produced a normalized event.
 * - skip:  the line is well-formed but irrelevant (cron entries, session bookkeeping).
 * - error: the line could not be understood. Counted and reported, never silently dropped.
 */
export type ParseResult =
  | { kind: 'event'; event: NormalizedEvent }
  | { kind: 'skip'; reason: string }
  | { kind: 'error'; reason: string };

/** Parsers can hold state (for example, inferring the year in syslog), so use one instance per input stream. */
export interface LineParser {
  readonly source: Source;
  parse(line: string): ParseResult;
}
