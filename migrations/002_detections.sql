-- Raw detector output: one row each time a rule matches.
-- Not partitioned: volume is orders of magnitude below events.
-- Alerting (deduplication, cooldown, notifications) will be a separate table built on top of this one.

CREATE TABLE detections (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ts          timestamptz NOT NULL,                  -- event time of the triggering event
    detected_at timestamptz NOT NULL DEFAULT now(),    -- wall-clock time the detector ran
    rule        text        NOT NULL,
    severity    text        NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    entity      text        NOT NULL,                  -- what it is about, e.g. 'ip=1.2.3.4 user=root'
    src_ip      inet,
    username    text,
    summary     text        NOT NULL,
    details     jsonb       NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX detections_src_ip_ts      ON detections (src_ip, ts);
CREATE INDEX detections_rule_entity_ts ON detections (rule, entity, ts);
CREATE INDEX detections_ts             ON detections (ts);
