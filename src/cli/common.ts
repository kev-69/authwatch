import { createParser, isSource, SOURCES } from '../parsers/index.ts';
import { assertTimeZone } from '../parsers/time.ts';
import type { LineParser } from '../parsers/types.ts';

/** parseArgs option specs shared by every command that reads logs. */
export const PARSER_ARG_OPTIONS = {
  source: { type: 'string', short: 's' },
  year: { type: 'string' },
  tz: { type: 'string', default: 'UTC' },
} as const;

export const PARSER_ARG_USAGE = `--source <${SOURCES.join('|')}> [--year YYYY] [--tz Zone]`;

export function makeFail(usage: string): (message: string) => never {
  return (message: string): never => {
    process.stderr.write(`${message}\n${usage}\n`);
    process.exit(2);
  };
}

export function parserFromArgs(
  values: { source?: string | undefined; year?: string | undefined; tz?: string | undefined },
  fail: (message: string) => never,
): LineParser {
  if (!values.source || !isSource(values.source)) fail(`--source must be one of: ${SOURCES.join(', ')}`);
  const year = values.year === undefined ? undefined : Number(values.year);
  if (year !== undefined && !Number.isInteger(year)) fail('--year must be an integer');
  const timeZone = values.tz ?? 'UTC';
  try {
    assertTimeZone(timeZone);
  } catch {
    fail(`unknown time zone: ${timeZone}`);
  }
  try {
    return createParser(values.source, { timeZone, ...(year !== undefined && { year }) });
  } catch (err) {
    fail((err as Error).message);
  }
}

export function positiveNumber(value: string | undefined, name: string, fail: (m: string) => never): number {
  const n = Number(value);
  if (!(n > 0) || !Number.isFinite(n)) fail(`${name} must be a positive number`);
  return n;
}

/** Write to stdout respecting backpressure; exit quietly if the reader goes away (`| head`). */
export async function writeStdout(chunk: string): Promise<void> {
  if (!process.stdout.write(chunk)) {
    await new Promise<void>((resolve) => process.stdout.once('drain', resolve));
  }
}
process.stdout.on('error', (err: NodeJS.ErrnoException) => {
  if (err.code === 'EPIPE') process.exit(0);
  throw err;
});
