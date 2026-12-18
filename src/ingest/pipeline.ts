import type { Detection, Detector } from '../detectors/types.ts';
import type { NormalizedEvent } from '../events/schema.ts';
import type { LineParser } from '../parsers/types.ts';

export interface PipelineOptions {
  lines: AsyncIterable<string>;
  parser: LineParser;
  detectors: readonly Detector[];
  /** Called for every line with its parse result (metrics). Synchronous: it runs ~100k times a second. */
  onLine?: (result: 'event' | 'skip' | 'error') => void;
  /** Awaited per event, so a slow sink slows the reader down (backpressure). */
  onEvent?: (event: NormalizedEvent) => Promise<void> | void;
  onDetection?: (detection: Detection) => Promise<void> | void;
}

export interface PipelineStats {
  lines: number;
  events: number;
  skipped: number;
  errors: number;
  detections: number;
  detectionsByRule: Map<string, number>;
  /** Detector state at the end, for checking memory use. */
  detectorState: Map<string, number>;
  firstTs: Date | null;
  lastTs: Date | null;
}

/** lines -> parser -> detectors, with events and detections handed to the sinks. */
export async function runPipeline(opts: PipelineOptions): Promise<PipelineStats> {
  const stats: PipelineStats = {
    lines: 0,
    events: 0,
    skipped: 0,
    errors: 0,
    detections: 0,
    detectionsByRule: new Map(),
    detectorState: new Map(),
    firstTs: null,
    lastTs: null,
  };

  for await (const line of opts.lines) {
    stats.lines += 1;
    const result = opts.parser.parse(line);
    opts.onLine?.(result.kind);
    if (result.kind === 'skip') {
      stats.skipped += 1;
      continue;
    }
    if (result.kind === 'error') {
      stats.errors += 1;
      continue;
    }
    const { event } = result;
    stats.events += 1;
    if (!stats.firstTs || event.ts < stats.firstTs) stats.firstTs = event.ts;
    if (!stats.lastTs || event.ts > stats.lastTs) stats.lastTs = event.ts;

    if (opts.onEvent) await opts.onEvent(event);
    for (const detector of opts.detectors) {
      for (const detection of detector.observe(event)) {
        stats.detections += 1;
        stats.detectionsByRule.set(detection.rule, (stats.detectionsByRule.get(detection.rule) ?? 0) + 1);
        if (opts.onDetection) await opts.onDetection(detection);
      }
    }
  }

  for (const detector of opts.detectors) {
    for (const detection of detector.flush?.() ?? []) {
      stats.detections += 1;
      stats.detectionsByRule.set(detection.rule, (stats.detectionsByRule.get(detection.rule) ?? 0) + 1);
      if (opts.onDetection) await opts.onDetection(detection);
    }
    stats.detectorState.set(detector.name, detector.stateSize());
  }
  return stats;
}
