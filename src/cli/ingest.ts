/**
 * Ingest a log file: parse, run detectors, store events and detections in Postgres.
 *
 *   npm run ingest -- --source ssh --year 2015 data/loghub/OpenSSH_2k.log
 *   npm run ingest -- --source ssh --dry-run --bf-threshold 10 --bf-window 300 auth.log
 *   npm run ingest -- --source nginx --dry-run --hh-mode cms --hh-min 300 access.log
 *   npm run ingest -- --source ssh --dry-run --geoip data/geo/dbip-city-lite.mmdb auth.log
 *
 * Detections go to stdout as NDJSON; the run summary goes to stderr.
 * --dry-run skips the database, which makes threshold tuning fast.
 */
import { parseArgs } from 'node:util';
import { createBruteForceDetector } from '../detectors/brute-force.ts';
import { createEwmaDetector, EWMA_DEFAULTS } from '../detectors/ewma.ts';
import { createImpossibleTravelDetector, TRAVEL_DEFAULTS } from '../detectors/impossible-travel.ts';
import { createHeavyHittersDetector } from '../detectors/heavy-hitters.ts';
import { createPasswordSprayDetector } from '../detectors/password-spraying.ts';
import type { Detector } from '../detectors/types.ts';
import { type GeoLookup, openMmdb } from '../geo/geo.ts';
import { runPipeline } from '../ingest/pipeline.ts';
import { readLines } from '../ingest/reader.ts';
import { connectionStringFromEnv, createPool, DetectionWriter, EventWriter } from '../storage/postgres.ts';
import { makeFail, PARSER_ARG_OPTIONS, PARSER_ARG_USAGE, parserFromArgs, positiveNumber, writeStdout } from './common.ts';

const USAGE = `usage: ingest ${PARSER_ARG_USAGE} [--dry-run] [--batch-size N] [--quiet]
         [--bf-threshold N] [--bf-window SEC] [--http-login-path REGEX]
         [--spray-threshold N] [--spray-window SEC] [--distinct exact|hll] [--hll-precision P]
         [--hh-k N] [--hh-window SEC] [--hh-min N] [--hh-mode exact|cms]
         [--no-baseline] [--baseline-bucket SEC] [--baseline-z Z] [--baseline-alpha A]
         [--baseline-warmup N] [--baseline-min-delta N] [--no-drops]
         [--geoip FILE.mmdb] [--travel-kmh N] [--travel-min-km N]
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
    'no-baseline': { type: 'boolean', default: false },
    'baseline-bucket': { type: 'string', default: String(EWMA_DEFAULTS.bucketSec) },
    'baseline-z': { type: 'string', default: String(EWMA_DEFAULTS.zThreshold) },
    'baseline-alpha': { type: 'string', default: String(EWMA_DEFAULTS.alpha) },
    'baseline-warmup': { type: 'string', default: String(EWMA_DEFAULTS.warmupBuckets) },
    'baseline-min-delta': { type: 'string', default: String(EWMA_DEFAULTS.minDelta) },
    'no-drops': { type: 'boolean', default: false },
    geoip: { type: 'string' },
    'travel-kmh': { type: 'string', default: String(TRAVEL_DEFAULTS.maxKmh) },
    'travel-min-km': { type: 'string', default: String(TRAVEL_DEFAULTS.minDistanceKm) },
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

const alpha = positiveNumber(values['baseline-alpha'], '--baseline-alpha', fail);
if (alpha > 1) fail('--baseline-alpha must be in (0, 1]');
const baseline = values['no-baseline']
  ? null
  : {
      bucketSec: positiveNumber(values['baseline-bucket'], '--baseline-bucket', fail),
      zThreshold: positiveNumber(values['baseline-z'], '--baseline-z', fail),
      alpha,
      warmupBuckets: int(values['baseline-warmup'], '--baseline-warmup'),
      minDelta: positiveNumber(values['baseline-min-delta'], '--baseline-min-delta', fail),
      detectDrops: !values['no-drops'],
    };
const travel = {
  maxKmh: positiveNumber(values['travel-kmh'], '--travel-kmh', fail),
  minDistanceKm: positiveNumber(values['travel-min-km'], '--travel-min-km', fail),
};
let geo: GeoLookup | null = null;
if (values.geoip) {
  try {
    geo = await openMmdb(values.geoip);
  } catch (err) {
    fail(`cannot open --geoip ${values.geoip}: ${(err as Error).message}`);
  }
}

let detectors: Detector[] = [];
try {
  detectors = [
    createBruteForceDetector({ threshold, windowSec, httpLoginPath }),
    createPasswordSprayDetector(spray),
    createHeavyHittersDetector(hh),
    ...(baseline ? [createEwmaDetector(baseline)] : []),
    ...(geo ? [createImpossibleTravelDetector(geo, travel)] : []),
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
      baseline
        ? `  baseline     EWMA per ${baseline.bucketSec}s bucket, alpha ${baseline.alpha}, z >= ${baseline.zThreshold}, min delta ${baseline.minDelta}, warm-up ${baseline.warmupBuckets} buckets${baseline.detectDrops ? '' : ', drops off'}`
        : '  baseline     off (--no-baseline)',
      geo
        ? `  travel       > ${travel.maxKmh} km/h over >= ${travel.minDistanceKm} km, GeoIP ${values.geoip}`
        : '  travel       off (pass --geoip FILE.mmdb to enable)',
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
