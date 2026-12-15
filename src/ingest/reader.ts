import { createReadStream } from 'node:fs';
import { createInterface } from 'node:readline';
import type { Readable } from 'node:stream';
import { createGunzip } from 'node:zlib';

/**
 * Stream a log file line by line. "-" reads stdin; ".gz" files (rotated auth.log.2.gz) are decompressed on the fly.
 * Reading with `for await` applies backpressure: the file is read no faster than the consumer processes lines.
 */
export async function* readLines(path: string): AsyncGenerator<string> {
  let input: Readable;
  if (path === '-') {
    input = process.stdin;
  } else {
    const file = createReadStream(path);
    if (path.endsWith('.gz')) {
      const gunzip = createGunzip();
      // pipe() does not forward errors, so a missing file would otherwise hang instead of throwing.
      file.on('error', (err) => gunzip.destroy(err));
      input = file.pipe(gunzip);
    } else {
      input = file;
    }
  }
  input.setEncoding('utf8');
  const rl = createInterface({ input, crlfDelay: Infinity });
  for await (const line of rl) yield line;
}
