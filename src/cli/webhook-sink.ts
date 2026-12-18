/**
 * A local webhook receiver for trying out alert delivery. Prints each delivery and whether its
 * signature verifies, and drops duplicate delivery ids the way a real receiver should.
 *
 *   AUTHWATCH_WEBHOOK_SECRET=dev npm run webhook:sink -- --port 8787 [--fail-rate 0.3]
 *
 * --fail-rate answers that share of requests with 503, to watch retries and backoff work.
 */
import { createServer } from 'node:http';
import { parseArgs } from 'node:util';
import { SIGNATURE_HEADER, verifyWebhook } from '../alerts/channels.ts';

const { values } = parseArgs({
  options: {
    port: { type: 'string', default: '8787' },
    'fail-rate': { type: 'string', default: '0' },
  },
});
const port = Number(values.port);
const failRate = Number(values['fail-rate']);
const secret = process.env['AUTHWATCH_WEBHOOK_SECRET'];
const seen = new Set<string>();

createServer((req, res) => {
  let body = '';
  req.setEncoding('utf8');
  req.on('data', (chunk) => (body += chunk));
  req.on('end', () => {
    const delivery = String(req.headers['x-authwatch-delivery'] ?? '-');
    if (Math.random() < failRate) {
      process.stdout.write(`503  ${delivery} (simulated failure)\n`);
      res.writeHead(503).end();
      return;
    }
    const signature = secret ? (verifyWebhook(secret, req.headers[SIGNATURE_HEADER] as string | undefined, body) ? 'valid' : 'INVALID') : 'not checked';
    if (signature === 'INVALID') {
      process.stdout.write(`401  ${delivery} bad signature\n`);
      res.writeHead(401).end();
      return;
    }
    const duplicate = seen.has(delivery);
    seen.add(delivery);
    let text = '';
    try {
      text = JSON.parse(body).text ?? '';
    } catch {
      // not JSON
    }
    process.stdout.write(`${duplicate ? 'dup' : '200'}  ${delivery} signature ${signature}: ${text}\n`);
    res.writeHead(200).end();
  });
}).listen(port, '127.0.0.1', () => process.stderr.write(`webhook sink on http://127.0.0.1:${port}/ (secret ${secret ? 'set' : 'not set'})\n`));
