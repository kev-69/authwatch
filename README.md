# authwatch

Log analyzer and anomaly detector. It ingests SSH auth and web logs, detects brute force, password spraying and traffic anomalies, and raises deduplicated alerts.

## Requirements

- Node.js 24 or later. Node runs the TypeScript sources directly, so there is no build step; `tsc` is used only for type checking.
- Docker, for Postgres.

## Quick start

```sh
npm install
npm test
npm run typecheck

# Replay a log file: events go to stdout as NDJSON, the coverage report goes to stderr
npm run replay -- --source ssh --year 2015 data/loghub/OpenSSH_2k.log > events.ndjson
npm run replay -- --source ssh --output summary /var/log/auth.log
npm run replay -- --source nginx --output summary access.log.gz

# Database
cp .env.example .env
npm run db:up        # Postgres 17 on 127.0.0.1:5432
npm run db:migrate

# Ingest: parse, detect, alert, store. Alert notifications go to stdout, the run summary to stderr
npm run ingest -- --source ssh --year 2015 data/loghub/OpenSSH_2k.log
npm run ingest -- --source ssh --dry-run --bf-threshold 10 --bf-window 300 auth.log   # tune without a database
npm run ingest -- --source ssh --dry-run --geoip data/geo/dbip-city-lite.mmdb auth.log  # adds impossible travel

# Alert delivery: a signed webhook and email (Mailpit catches mail locally at http://localhost:8025)
npm run mail:up
AUTHWATCH_WEBHOOK_SECRET=dev npm run webhook:sink -- --port 8787 --fail-rate 0.3   # in another terminal
AUTHWATCH_WEBHOOK_SECRET=dev SMTP_URL=smtp://localhost:1025 npm run ingest -- --source ssh --year 2015 \
  --webhook http://127.0.0.1:8787/hook --email-to soc@lab.local data/loghub/OpenSSH_2k.log

# Live: follow a log and expose Prometheus metrics
tail -F /var/log/auth.log | npm run ingest -- --source ssh --metrics-port 9464 -

# Benchmarks: exact structures vs sketches (memory, speed, accuracy)
npm run bench:distinct
npm run bench:hh
npm run bench:baseline   # EWMA ablation: false positives and incidents caught per safeguard

# Investigate an IP: activity summary, accounts tried, detections, timeline
npm run timeline -- --ip 183.62.140.253 --from 2015-12-10T10:00Z --to 2015-12-10T12:00Z --limit 50
```

Sample data: `curl -L -o data/loghub/OpenSSH_2k.log https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log` (`data/` is gitignored).

GeoIP database for impossible travel (any MaxMind-format City `.mmdb`):

- DB-IP City Lite, no account needed, CC BY 4.0: `curl -L -o data/geo/dbip-city-lite.mmdb.gz https://download.db-ip.com/free/dbip-city-lite-YYYY-MM.mmdb.gz && gunzip data/geo/dbip-city-lite.mmdb.gz`
- MaxMind GeoLite2-City, needs a free account and licence key; its records include an accuracy radius, which the detector uses.

### Options

`replay`, `ingest` and `timeline` all accept `--help`. The parser flags are shared:

| Flag | Meaning |
|---|---|
| `--source ssh\|nginx\|waf` | Which parser to use |
| `--year YYYY` | Year of the first line of a BSD-syslog file, which has no year. Default: the current year. Dec → Jan rolls over automatically. |
| `--tz Zone` | IANA zone the syslog file was written in, such as `Africa/Accra`. Default: `UTC`. |
| `--output ndjson\|summary` | replay: `summary` suppresses the events and prints only the report |
| `--show-errors N` | replay: how many unparsed lines to print as samples (default 10) |
| `--bf-threshold N`, `--bf-window SEC` | ingest: brute-force threshold, default 5 failures in 60s |
| `--http-login-path REGEX` | ingest: also count POSTs to matching paths that return 401/403 as failed logins |
| `--spray-threshold N`, `--spray-window SEC` | ingest: password spraying, default 10 distinct usernames in 600s |
| `--distinct exact\|hll`, `--hll-precision P` | ingest: count distinct usernames exactly (default) or with HyperLogLog |
| `--hh-k N`, `--hh-window SEC`, `--hh-min N` | ingest: heavy hitters, default top 10 per 60s with at least 600 events |
| `--hh-mode exact\|cms` | ingest: count per-IP events exactly (default) or with a Count-Min Sketch |
| `--no-baseline` | ingest: turn off the EWMA traffic baseline |
| `--baseline-bucket SEC`, `--baseline-z Z` | ingest: baseline bucket width and z-score threshold, default 60s and 4 |
| `--baseline-alpha A`, `--baseline-warmup N` | ingest: EWMA smoothing factor (default 0.1) and warm-up buckets (default 30) |
| `--baseline-min-delta N`, `--no-drops` | ingest: smallest absolute change worth reporting (default 20); don't report traffic drops |
| `--geoip FILE.mmdb` | ingest: enable impossible travel with this GeoIP City database |
| `--travel-kmh N`, `--travel-min-km N` | ingest: impossible travel speed and minimum distance, default 1000 km/h and 500 km |
| `--output alerts\|detections` | ingest: print alert notifications (default) or raw detections on stdout |
| `--cooldown high=15m,...` | ingest: minimum time between notifications of one alert, per severity. Default critical 5m, high 15m, medium 1h, low 4h |
| `--resolve-after DURATION` | ingest: an alert with no detections for this long resolves; the next one opens a new alert. Default 1h |
| `--group-wait D`, `--group-interval D` | ingest: batch notifications per source IP: hold the first for 30s, then send at most every 5m. `0` and `0` turn grouping off |
| `--webhook URL`, `--webhook-format json\|slack` | ingest: POST notifications; signed with `AUTHWATCH_WEBHOOK_SECRET` when set |
| `--email-to ADDR,...` | ingest: email notifications through `SMTP_URL`, from `ALERT_EMAIL_FROM` |
| `--webhook-min-severity S`, `--email-min-severity S` | ingest: lowest severity sent to each channel, default medium and high |
| `--rate-limit N` | ingest: notifications per minute per channel before the rest are rolled into a digest (default 30, 0 = off). Critical alerts are never held |
| `--metrics-port PORT`, `--metrics-file FILE` | ingest: serve Prometheus metrics on `/metrics`, or write them to a file at the end of a batch run |
| `--dry-run` | ingest: run detectors without writing to the database |

## Layout

```
src/events/schema.ts            normalized event schema (one shape for every source)
src/parsers/ssh-auth.ts         OpenSSH auth.log: BSD syslog and ISO timestamps, sshd and sshd-session
src/parsers/nginx.ts            nginx combined/common access log
src/parsers/time.ts             time zone conversion, syslog year inference
src/ingest/reader.ts            streaming line reader (file, .gz, stdin) with backpressure
src/ingest/pipeline.ts          lines -> parser -> detectors -> sinks
src/algorithms/sliding-window.ts  keyed event-time sliding window counter
src/algorithms/distinct-window.ts distinct counts per key over a window: exact Map or bucketed HyperLogLog
src/algorithms/hyperloglog.ts   HyperLogLog
src/algorithms/count-min-sketch.ts Count-Min Sketch with conservative update
src/algorithms/min-heap.ts      indexed min-heap and exact top-K
src/detectors/brute-force.ts    brute force and success-after-brute-force
src/detectors/password-spraying.ts password spraying and success-after-spraying
src/detectors/heavy-hitters.ts  top-K talkers per tumbling window
src/detectors/ewma.ts           EWMA/Holt traffic baseline with z-scores (spikes and drops)
src/detectors/impossible-travel.ts logins from places too far apart for the time between them
src/geo/geo.ts                  GeoIP (.mmdb) lookup, haversine distance, non-routable ranges
src/alerts/cooldown.ts          alert policy: open, escalate, remind or suppress (pure, event time)
src/alerts/dedupe.ts            alert manager: fingerprints, open alerts in memory, store lookups
src/alerts/group.ts             notification grouping by source IP (group wait / group interval)
src/alerts/dispatch.ts          routing by severity, rate limit + digest, delivery queue, retry with backoff
src/alerts/channels.ts          stdout, webhook (HMAC-signed, Slack format) and email (SMTP) channels
src/metrics/registry.ts         Prometheus metrics: /metrics server or textfile output
src/storage/alerts.ts           alerts and notification log in Postgres
src/cli/webhook-sink.ts         local webhook receiver that verifies signatures, for trying delivery
src/storage/postgres.ts         migrations, COPY event writer, detection writer
src/storage/queries.ts          IP investigation queries
src/cli/                        replay, ingest, timeline commands
migrations/                     daily-partitioned events, detections, alerts and notifications
bench/                          benchmarks and deterministic synthetic data
```

## Design notes

- **Each parser returns one of three results.** `event` means the line was parsed. `skip` means the line is valid but irrelevant. `error` means the line couldn't be understood. Errors are counted and sampled, never dropped silently, so parser coverage can be measured.
- **Event time, not processing time.** `ts` comes from the log line. Detectors will use the event time too, so replaying a file always produces the same alerts. That makes tests and threshold tuning repeatable.
- **`count`.** syslog collapses duplicates into `message repeated N times: [...]`. A parser that ignores this undercounts brute-force attempts.
- **Overlapping SSH events.** One bad password usually produces `Failed password`, a `pam_unix ... authentication failure` and often an `Invalid user` line. Brute-force detection should count only `auth.login` with outcome `failure`.
- **Brute force fires once per burst.** The key is (IP, user). A detection fires when failures in the window reach the threshold, then stays quiet until the count drops back below it. In the LogHub sample, one IP makes 286 attempts and produces a single detection. A login that succeeds while its key is over the threshold raises `brute_force_success` (critical).
- **Password spraying counts distinct usernames per IP.** Spraying tries one or two passwords on many accounts to stay under lockout limits, so per-account counts stay low. On the LogHub sample it flags 3 IPs, and exact and HyperLogLog counting agree.
- **Exact by default, sketches where they pay off (measured).** With about 20 usernames per IP, the exact Map uses 3x less memory than HyperLogLog and is 4x faster. With 20,000 distinct paths per IP, HyperLogLog uses about 260x less memory (87.5 MiB vs 335 KiB). The crossover is roughly 60 to 100 distinct items per key. Run `npm run bench:distinct`.
- **Count-Min Sketch rows use independent hashes.** The common "h1 + i x h2" shortcut made items collide in every row at once on narrow tables. In the benchmark, small IPs inherited a top talker's count, and the top-10 error was 172,520 against a 20,000 bound. Independent seeded hashes fixed it; a regression test guards it.
- **Traffic baselines: every safeguard was measured.** `npm run bench:baseline` replays three days of synthetic diurnal traffic with five labelled incidents. A textbook EWMA with z >= 3 gives 39 false positives and misses the outage. With a sigma floor of sqrt(expected), gap filling, a frozen baseline during anomalies, drops that must last 3 minutes, a Holt trend term and z >= 4, it gives 3 false positives and catches all five. The freeze on its own made things worse (21 -> 27); the trend term and drop persistence fixed that.
- **Impossible travel is conservative.** It compares consecutive successful logins per user and subtracts both locations' accuracy radii before computing speed. It ignores trips under 500 km and private, CGNAT and other non-routable addresses. VPNs and mobile carriers make GeoIP wrong often enough that this is a signal to review, not proof.
- **Detections are not alerts.** A detection is a raw rule match. Detections with the same fingerprint (rule + entity) fold into one alert. An alert notifies when it opens, at once when its severity rises, and otherwise at most once per cooldown, with a count of the repeats held back. In the tests, a source producing one detection every 10 seconds for 48 minutes sends 4 notifications instead of 286.
- **Alerts use event time; rate limits use wall-clock time.** The alert policy runs on log timestamps, so a replay always makes the same decisions. A detection joins only an alert whose time span covers it: replaying a file into the same database sends nothing. The rate limit protects the receiver, so it runs on the wall clock. Replaying 4 hours of logs takes 50 ms, so a backfill collapses into a few notifications and a digest instead of paging for each one.
- **Notifications are grouped by source IP.** Brute force, spraying and a traffic spike from one attacker are three alerts but one incident. Like Prometheus Alertmanager, the first notification of a group waits 30 seconds for related alerts, and later ones go out at most every 5 minutes. Critical alerts skip the wait.
- **Delivery is at least once, and safe to repeat.** Webhooks retry timeouts, 429 and 5xx with exponential backoff and full jitter, and honour `Retry-After`. Each notification carries an `x-authwatch-delivery` id that stays the same across retries, so a receiver can drop duplicates. Requests are signed (`t=<unix>,v1=<HMAC-SHA256 of t.body>`) so the receiver can reject forged or replayed calls. Failures are logged in `alert_notifications`, never thrown into the pipeline.
- **Metric labels are bounded.** Labels are source, rule, severity, channel and outcome, never an IP or username. Each label value is a separate time series, so an attacker rotating IPs would otherwise blow up Prometheus. Lag is exported as `authwatch_last_event_timestamp_seconds`; compute it with `time() - authwatch_last_event_timestamp_seconds`.
- **Ingest is not idempotent.** Ingesting the same file twice stores its events twice. Reset with `npm run db:down -- -v`.
- **No default partition.** If a default partition holds rows for a day, creating that day's partition later fails. The ingester calls `ensure_event_partitions(from, to)` before inserting each batch.

## Roadmap

- [x] Week 1: event schema, SSH and nginx parsers, replay CLI, migrations
- [x] Week 2: batched writes to Postgres (COPY), IP timeline query, brute-force detector (sliding window per IP and user)
- [x] Week 3: password spraying (Set, then HyperLogLog), heavy hitters (min-heap, then Count-Min Sketch)
- [x] Week 4: EWMA/z-score baselines (spikes and drops per source), impossible travel (GeoIP + haversine)
- [x] Week 5: alerting with dedupe, cooldown, severity escalation, grouping, webhook and email delivery; Prometheus metrics
- [ ] Week 6: synthetic attack generator, threshold tuning, false-positive rates
- [ ] WAF JSON parser in src/parsers/waf-json.ts (needs a sample of the format)
