/**
 * Replay a log file through a parser.
 *
 *   node src/cli/replay.ts --source ssh data/OpenSSH_2k.log
 *   node src/cli/replay.ts --source ssh --year 2015 --tz Africa/Accra auth.log --output summary
 *   cat access.log | node src/cli/replay.ts --source nginx -
 *
 * Events go to stdout as NDJSON. The coverage report goes to stderr, so `> events.ndjson` captures only events.
 */
import { parseArgs } from 'node:util';
import { readLines } from '../ingest/reader.ts';
import { createParser, isSource, SOURCES } from '../parsers/index.ts';
import { assertTimeZone } from '../parsers/time.ts';

const USAGE = `usage: replay --source <${SOURCES.join('|')}> [--year YYYY] [--tz Zone] [--output ndjson|summary] [--show-errors N] <file|->`;

function fail(message: string): never {
  process.stderr.write(`${message}\n${USAGE}\n`);
  process.exit(2);
}

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    source: { type: 'string', short: 's' },
    year: { type: 'string' },
    tz: { type: 'string', default: 'UTC' },
    output: { type: 'string', default: 'ndjson' },
    'show-errors': { type: 'string', default: '10' },
    help: { type: 'boolean', short: 'h' },
  },
});

if (values.help) {
  process.stdout.write(`${USAGE}\n`);
  process.exit(0);
}
const file = positionals[0];
if (!file) fail('missing input file');
if (!values.source || !isSource(values.source)) fail(`--source must be one of: ${SOURCES.join(', ')}`);
if (values.output !== 'ndjson' && values.output !== 'summary') fail('--output must be ndjson or summary');
const year = values.year === undefined ? undefined : Number(values.year);
if (year !== undefined && !Number.isInteger(year)) fail('--year must be an integer');
const showErrors = Number(values['show-errors']);
try {
  assertTimeZone(values.tz);
} catch {
  fail(`unknown time zone: ${values.tz}`);
}

let parser: ReturnType<typeof createParser>;
try {
  parser = createParser(values.source, { timeZone: values.tz, ...(year !== undefined && { year }) });
} catch (err) {
  fail((err as Error).message);
}
const emit = values.output === 'ndjson';

const stats = {
  lines: 0,
  events: 0,
  byType: new Map<string, number>(),
  skipped: new Map<string, number>(),
  errors: new Map<string, number>(),
  errorSamples: [] as { line: number; reason: string; text: string }[],
  firstTs: null as Date | null,
  lastTs: null as Date | null,
  outOfOrder: 0,
};
const bump = (map: Map<string, number>, key: string, by = 1): void => {
  map.set(key, (map.get(key) ?? 0) + by);
};

// Write to stdout respecting backpressure, so piping into `head` or a slow consumer does not buffer everything.
async function write(chunk: string): Promise<void> {
  if (!process.stdout.write(chunk)) {
    await new Promise<void>((resolve) => process.stdout.once('drain', resolve));
  }
}
process.stdout.on('error', (err: NodeJS.ErrnoException) => {
  if (err.code === 'EPIPE') process.exit(0);
  throw err;
});

const started = performance.now();
for await (const line of readLines(file)) {
  stats.lines += 1;
  const result = parser.parse(line);
  if (result.kind === 'skip') {
    bump(stats.skipped, result.reason);
    continue;
  }
  if (result.kind === 'error') {
    bump(stats.errors, result.reason);
    if (stats.errorSamples.length < showErrors) {
      stats.errorSamples.push({ line: stats.lines, reason: result.reason, text: line.slice(0, 200) });
    }
    continue;
  }
  const { event } = result;
  stats.events += 1;
  bump(stats.byType, event.outcome ? `${event.eventType}:${event.outcome}` : event.eventType, event.count);
  if (stats.lastTs && event.ts < stats.lastTs) stats.outOfOrder += 1;
  if (!stats.firstTs || event.ts < stats.firstTs) stats.firstTs = event.ts;
  if (!stats.lastTs || event.ts > stats.lastTs) stats.lastTs = event.ts;
  if (emit) await write(`${JSON.stringify(event)}\n`);
}
const elapsedMs = performance.now() - started;

const pct = (n: number): string => (stats.lines ? ((100 * n) / stats.lines).toFixed(1) : '0.0');
const errorTotal = [...stats.errors.values()].reduce((a, b) => a + b, 0);
const skipTotal = [...stats.skipped.values()].reduce((a, b) => a + b, 0);
const table = (map: Map<string, number>): string =>
  [...map.entries()].sort((a, b) => b[1] - a[1]).map(([k, v]) => `    ${String(v).padStart(8)}  ${k}`).join('\n') || '    (none)';

process.stderr.write(
  [
    '',
    `source=${values.source} file=${file} lines=${stats.lines} in ${elapsedMs.toFixed(0)} ms (${Math.round(stats.lines / (elapsedMs / 1000 || 1))} lines/s)`,
    `  events   ${stats.events} (${pct(stats.events)}%)`,
    `  skipped  ${skipTotal} (${pct(skipTotal)}%)`,
    `  errors   ${errorTotal} (${pct(errorTotal)}%)`,
    `  time range ${stats.firstTs?.toISOString() ?? '-'} .. ${stats.lastTs?.toISOString() ?? '-'}, out-of-order events: ${stats.outOfOrder}`,
    '  events by type (weighted by repeat count):',
    table(stats.byType),
    '  skipped by reason:',
    table(stats.skipped),
    '  errors by reason:',
    table(stats.errors),
    ...(stats.errorSamples.length
      ? ['  first unparsed lines:', ...stats.errorSamples.map((s) => `    #${s.line} [${s.reason}] ${s.text}`)]
      : []),
    '',
  ].join('\n'),
);
