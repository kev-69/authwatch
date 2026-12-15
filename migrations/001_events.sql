-- Normalized events, partitioned by day on event time (ts).
-- Mirrors NormalizedEvent in src/events.ts.

CREATE TABLE events (
    id             bigint GENERATED ALWAYS AS IDENTITY,
    ts             timestamptz NOT NULL,                 -- when it happened (from the log line)
    ingested_at    timestamptz NOT NULL DEFAULT now(),   -- when we stored it; ts vs ingested_at = pipeline lag
    source         text        NOT NULL CHECK (source IN ('ssh', 'nginx', 'waf')),
    event_type     text        NOT NULL,
    outcome        text        CHECK (outcome IN ('success', 'failure')),
    src_ip         inet,
    src_port       integer     CHECK (src_port BETWEEN 0 AND 65535),
    username       text,
    host           text,
    repeat_count   integer     NOT NULL DEFAULT 1 CHECK (repeat_count >= 1),
    http_method    text,
    http_path      text,
    http_protocol  text,
    http_status    smallint,
    http_bytes     bigint,
    http_referrer  text,
    http_user_agent text,
    attributes     jsonb       NOT NULL DEFAULT '{}'::jsonb,
    raw            text        NOT NULL,
    parser_version smallint    NOT NULL,
    -- On a partitioned table every unique constraint must include the partition key.
    PRIMARY KEY (id, ts)
) PARTITION BY RANGE (ts);

-- Indexes declared on the parent are created on every partition, including future ones.
CREATE INDEX events_ts_brin       ON events USING brin (ts);   -- tiny; works because ts is roughly insert-ordered
CREATE INDEX events_src_ip_ts     ON events (src_ip, ts);      -- "timeline for an IP"
CREATE INDEX events_username_ts   ON events (username, ts) WHERE username IS NOT NULL;
CREATE INDEX events_type_ts       ON events (event_type, ts);

-- Create the daily partitions covering [p_from, p_to]. Safe to call repeatedly.
--
-- There is deliberately no DEFAULT partition. Once a default partition holds rows for a day,
-- creating that day's partition fails, so the ingester calls this function for each batch's
-- date range before inserting.
CREATE FUNCTION ensure_event_partitions(p_from date, p_to date) RETURNS integer
LANGUAGE plpgsql AS $$
DECLARE
    d       date := p_from;
    created integer := 0;
    part    text;
BEGIN
    WHILE d <= p_to LOOP
        part := format('events_%s', to_char(d, 'YYYYMMDD'));
        IF to_regclass(part) IS NULL THEN
            EXECUTE format(
                'CREATE TABLE %I PARTITION OF events FOR VALUES FROM (%L) TO (%L)',
                -- Explicit +00 so the bounds are UTC midnights whatever the session TimeZone is.
                part, d::text || ' 00:00:00+00', (d + 1)::text || ' 00:00:00+00'
            );
            created := created + 1;
        END IF;
        d := d + 1;
    END LOOP;
    RETURN created;
END;
$$;

SELECT ensure_event_partitions(current_date - 1, current_date + 7);
