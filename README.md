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
```

Sample data: `curl -L -o data/loghub/OpenSSH_2k.log https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log` (`data/` is gitignored).

### Replay options

| Flag | Meaning |
|---|---|
| `--source ssh\|nginx\|waf` | Which parser to use |
| `--year YYYY` | Year of the first line of a BSD-syslog file, which has no year. Default: the current year. Dec → Jan rolls over automatically. |
| `--tz Zone` | IANA zone the syslog file was written in, such as `Africa/Accra`. Default: `UTC`. |
| `--output ndjson\|summary` | `summary` suppresses the events and prints only the report |
| `--show-errors N` | How many unparsed lines to print as samples (default 10) |

## Layout

```
src/events/schema.ts     normalized event schema (one shape for every source)
src/parsers/ssh-auth.ts  OpenSSH auth.log: BSD syslog and ISO timestamps, sshd and sshd-session
src/parsers/nginx.ts     nginx combined/common access log
src/parsers/time.ts      time zone conversion, syslog year inference
src/ingest/reader.ts     streaming line reader (file, .gz, stdin) with backpressure
src/cli/replay.ts        replay a file through a parser, with a coverage report
src/storage/migrate.ts   forward-only SQL migration runner
migrations/              schema: daily range-partitioned `events` table
```

## Design notes

- **Each parser returns one of three results.** `event` means the line was parsed. `skip` means the line is valid but irrelevant. `error` means the line couldn't be understood. Errors are counted and sampled, never dropped silently, so parser coverage can be measured.
- **Event time, not processing time.** `ts` comes from the log line. Detectors will use the event time too, so replaying a file always produces the same alerts. That makes tests and threshold tuning repeatable.
- **`count`.** syslog collapses duplicates into `message repeated N times: [...]`. A parser that ignores this undercounts brute-force attempts.
- **Overlapping SSH events.** One bad password usually produces `Failed password`, a `pam_unix ... authentication failure` and often an `Invalid user` line. Brute-force detection should count only `auth.login` with outcome `failure`.
- **No default partition.** If a default partition holds rows for a day, creating that day's partition later fails. The ingester calls `ensure_event_partitions(from, to)` before inserting each batch.

## Roadmap

- [x] Week 1: event schema, SSH and nginx parsers, replay CLI, migrations
- [ ] Week 2: batched writes to Postgres (COPY), IP timeline query, brute-force detector (sliding window per IP and user)
- [ ] Week 3: password spraying (Set, then HyperLogLog), heavy hitters (min-heap, then Count-Min Sketch)
- [ ] Week 4: EWMA/z-score baselines, impossible travel
- [ ] Week 5: alerting with dedupe, cooldown, severity, webhook and email; Prometheus metrics
- [ ] Week 6: synthetic attack generator, threshold tuning, false-positive rates
- [ ] WAF JSON parser in src/parsers/waf-json.ts (needs a sample of the format)
