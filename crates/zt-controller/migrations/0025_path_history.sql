-- How device pairs were connected, sampled every few minutes and added up
-- per hour. `relay` also counts samples in which the two sides disagreed.
-- `rtt_sum` over `rtt_count` is the average round trip in microseconds.
CREATE TABLE path_history (
    a uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    b uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    hour bigint NOT NULL,
    direct integer NOT NULL DEFAULT 0,
    relay integer NOT NULL DEFAULT 0,
    rtt_sum bigint NOT NULL DEFAULT 0,
    rtt_count integer NOT NULL DEFAULT 0,
    PRIMARY KEY (a, b, hour),
    CHECK (a < b)
);
CREATE INDEX path_history_hour ON path_history(hour);
CREATE INDEX path_history_b ON path_history(b);

-- The same over all pairs, kept even where single pairs are not.
CREATE TABLE path_history_total (
    hour bigint PRIMARY KEY,
    direct bigint NOT NULL DEFAULT 0,
    relay bigint NOT NULL DEFAULT 0,
    rtt_sum bigint NOT NULL DEFAULT 0,
    rtt_count bigint NOT NULL DEFAULT 0
);
