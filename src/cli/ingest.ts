/**
 * Ingest a log file: parse, run detectors, store events and detections in Postgres.
 *
 *   npm run ingest -- --source ssh --year 2015 data/loghub/OpenSSH_2k.log
 *   npm run ingest -- --source ssh --dry-run --bf-threshold 10 --bf-window 300 auth.log
 *   npm run ingest -- --source nginx --dry-run --hh-mode cms --hh-min 300 access.log
 *
 * Detections go to stdout as NDJSON; the run summary goes to stderr.
 * --dry-run skips the database, which makes threshold tuning fast.
 */
import { parseArgs } from 'node:util';
import { createBruteForceDetector } from '../detectors/brute-force.ts';
import { createHeavyHittersDetector } from '../detectors/heavy-hitters.ts';
import { createPasswordSprayDetector } from '../detectors/password-spraying.ts';
import { runPipeline } from '../ingest/pipeline.ts';
import { readLines } from '../ingest/reader.ts';
import { connectionStringFromEnv, createPool, DetectionWriter, EventWriter } from '../storage/postgres.ts';
import { makeFail, PARSER_ARG_OPTIONS, PARSER_ARG_USAGE, parserFromArgs, positiveNumber, writeStdout } from './common.ts';

const USAGE = `usage: ingest ${PARSER_ARG_USAGE} [--dry-run] [--batch-size N] [--quiet]
         [--bf-threshold N] [--bf-window SEC] [--http-login-path REGEX]
         [--spray-threshold N] [--spray-window SEC] [--distinct exact|hll] [--hll-precision P]
         [--hh-k N] [--hh-window SEC] [--hh-min N] [--hh-mode exact|cms]
         <file|->`;
const fail: (message: string) => never = makeFail(USAGE);

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    ...PARSER_ARG_OPTIONS,
    'dry-run': { type: 'boolean', default: false },
    'batch-size': { type: 'string', default: '5000' },
    'bf-threshold': { type: 'string', default: '5' },
    'bf-window': { type: 'string', default: '60' },
    'http-login-path': { type: 'string' },
    'spray-threshold': { type: 'string', default: '10' },
    'spray-window': { type: 'string', default: '600' },
    distinct: { type: 'string', default: 'exact' },
    'hll-precision': { type: 'string', default: '8' },
    'hh-k': { type: 'string', default: '10' },
    'hh-window': { type: 'string', default: '60' },
    'hh-min': { type: 'string', default: '600' },
    'hh-mode': { type: 'string', default: 'exact' },
    quiet: { type: 'boolean', short: 'q', default: false },
    help: { type: 'boolean', short: 'h' },
  },
});

if (values.help) {
  process.stdout.write(`${USAGE}\n`);
  process.exit(0);
}
const file = positionals[0];
if (!file) fail('missing input file');
const parser = parserFromArgs(values, fail);
const threshold = positiveNumber(values['bf-threshold'], '--bf-threshold', fail);
if (!Number.isInteger(threshold)) fail('--bf-threshold must be an integer');
const windowSec = positiveNumber(values['bf-window'], '--bf-window', fail);
const batchSize = positiveNumber(values['batch-size'], '--batch-size', fail);
let httpLoginPath: RegExp | null = null;
if (values['http-login-path']) {
  try {
    httpLoginPath = new RegExp(values['http-login-path']);
  } catch (err) {
    fail(`invalid --http-login-path: ${(err as Error).message}`);
  }
}

const int = (value: string | undefined, name: string): number => {
  const n = positiveNumber(value, name, fail);
  if (!Number.isInteger(n)) fail(`${name} must be an integer`);
  return n;
};
const distinct = values.distinct;
if (distinct !== 'exact' && distinct !== 'hll') fail('--distinct must be exact or hll');
const hhMode = values['hh-mode'];
if (hhMode !== 'exact' && hhMode !== 'cms') fail('--hh-mode must be exact or cms');
const spray = {
  threshold: int(values['spray-threshold'], '--spray-threshold'),
  windowSec: positiveNumber(values['spray-window'], '--spray-window', fail),
  distinct,
  hllPrecision: int(values['hll-precision'], '--hll-precision'),
} as const;
const hh = {
  k: int(values['hh-k'], '--hh-k'),
  windowSec: positiveNumber(values['hh-window'], '--hh-window', fail),
  minCount: int(values['hh-min'], '--hh-min'),
  mode: hhMode,
} as const;

let detectors;
try {
  detectors = [
    createBruteForceDetector({ threshold, windowSec, httpLoginPath }),
    createPasswordSprayDetector(spray),
    createHeavyHittersDetector(hh),
  ];
} catch (err) {
  fail((err as Error).message);
}

const pool = values['dry-run'] ? null : createPool(connectionStringFromEnv());
const events = pool ? new EventWriter(pool, { batchSize }) : null;
const detections = pool ? new DetectionWriter(pool) : null;

const started = performance.now();
try {
  const stats = await runPipeline({
    lines: readLines(file),
    parser,
    detectors,
    ...(events && { onEvent: (e) => events.write(e) }),
    onDetection: async (d) => {
      if (detections) await detections.write(d);
      if (!values.quiet) await writeStdout(`${JSON.stringify(d)}\n`);
    },
  });
  await events?.flush();
  const elapsed = (performance.now() - started) / 1000;

  const byRule = [...stats.detectionsByRule].map(([rule, n]) => `${rule}=${n}`).join(' ') || 'none';
  const state = [...stats.detectorState].map(([name, n]) => `${name}=${n} keys`).join(' ');
  process.stderr.write(
    [
      '',
      `${file}: ${stats.lines} lines, ${stats.events} events, ${stats.skipped} skipped, ${stats.errors} parse errors in ${elapsed.toFixed(2)}s (${Math.round(stats.lines / (elapsed || 1))} lines/s)`,
      `  time range   ${stats.firstTs?.toISOString() ?? '-'} .. ${stats.lastTs?.toISOString() ?? '-'}`,
      `  detections   ${stats.detections} (${byRule})`,
      `  brute force  ${threshold} failures / ${windowSec}s${httpLoginPath ? `, http login path ${httpLoginPath}` : ''}`,
      `  spraying     ${spray.threshold} distinct users / ${spray.windowSec}s, counted ${spray.distinct === 'hll' ? `with HyperLogLog p=${spray.hllPrecision}` : 'exactly'}`,
      `  top talkers  top ${hh.k} per ${hh.windowSec}s with >= ${hh.minCount} events, counted ${hh.mode === 'cms' ? 'with Count-Min Sketch' : 'exactly'}`,
      `  state        ${state}`,
      events && detections
        ? `  stored       ${events.written} events in ${events.batches} COPY batches, ${detections.written} detections`
        : '  stored       nothing (--dry-run)',
      '',
    ].join('\n'),
  );
} finally {
  await pool?.end();
}
