-- Alerts: detections folded together by fingerprint (rule + entity), with cooldown state.
-- One row per incident. A detection after the resolve period opens a new row.
-- "Open" is not stored: it is last_seen + the resolve period, which is policy and may change.

CREATE TABLE alerts (
    id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fingerprint       text        NOT NULL,              -- rule|entity
    rule              text        NOT NULL,
    entity            text        NOT NULL,
    severity          text        NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    first_seen        timestamptz NOT NULL,              -- event time
    last_seen         timestamptz NOT NULL,              -- event time
    detections        integer     NOT NULL,
    notifications     integer     NOT NULL,
    notified_severity text        CHECK (notified_severity IN ('low', 'medium', 'high', 'critical')),
    last_notified_at  timestamptz,                       -- event time of the last notification
    suppressed        integer     NOT NULL DEFAULT 0,    -- repeats since the last notification
    src_ip            inet,
    username          text,
    summary           text        NOT NULL,              -- latest detection
    details           jsonb       NOT NULL DEFAULT '{}'::jsonb,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX alerts_fingerprint_last_seen ON alerts (fingerprint, last_seen DESC);
CREATE INDEX alerts_last_seen             ON alerts (last_seen);
CREATE INDEX alerts_src_ip_last_seen      ON alerts (src_ip, last_seen);

ALTER TABLE detections ADD COLUMN alert_id bigint REFERENCES alerts (id);
CREATE INDEX detections_alert_id ON detections (alert_id);

-- Every delivery attempt outcome, including rate-limited ones: the audit trail of who was told what.
CREATE TABLE alert_notifications (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id    bigint      REFERENCES alerts (id),      -- null for digests; a group writes one row per member
    delivery_id text        NOT NULL,                    -- idempotency key sent to the receiver
    channel     text        NOT NULL,
    kind        text        NOT NULL CHECK (kind IN ('alert', 'group', 'digest')),
    reason      text        CHECK (reason IN ('opened', 'escalated', 'reminder')),
    outcome     text        NOT NULL CHECK (outcome IN ('sent', 'failed', 'rate_limited')),
    attempts    integer     NOT NULL,
    duration_ms double precision NOT NULL,
    error       text,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX alert_notifications_alert_id ON alert_notifications (alert_id);
CREATE INDEX alert_notifications_created_at ON alert_notifications (created_at);
