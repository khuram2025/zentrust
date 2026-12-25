-- A target behind a route that its gateway checks. While the target does not
-- answer, another gateway of the same route is preferred. NULL: no check.
ALTER TABLE route_settings
    ADD COLUMN check_target text,
    ADD COLUMN check_port integer CHECK (check_port BETWEEN 1 AND 65535),
    ADD CONSTRAINT route_settings_check CHECK (check_port IS NULL OR check_target IS NOT NULL);

-- Routes that need no approval: a device with this tag may offer any subnet
-- inside the prefix. 0.0.0.0/0 stands for the internet exit alone, never for
-- every subnet.
CREATE TABLE route_auto_approvals (
    id uuid PRIMARY KEY,
    tag text NOT NULL,
    prefix text NOT NULL,
    created_at bigint NOT NULL,
    UNIQUE (tag, prefix)
);
