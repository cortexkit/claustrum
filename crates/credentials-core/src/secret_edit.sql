ALTER TABLE agent_secrets ADD COLUMN revision INTEGER NOT NULL DEFAULT 1
    CHECK (typeof(revision) = 'integer' AND revision >= 1);
ALTER TABLE agent_secrets ADD COLUMN lineage TEXT;
ALTER TABLE agent_secrets ADD COLUMN unproven INTEGER NOT NULL DEFAULT 0 CHECK (unproven IN (0, 1));
ALTER TABLE agent_secrets ADD COLUMN held_item TEXT;
ALTER TABLE agent_secrets ADD COLUMN held_version INTEGER
    CHECK ((held_item IS NULL AND held_version IS NULL)
        OR (held_item IS NOT NULL AND typeof(held_version) = 'integer' AND held_version >= 1));

CREATE TABLE agent_secret_rules (
    incarnation TEXT NOT NULL REFERENCES agent_secrets(incarnation) ON DELETE CASCADE,
    local_id TEXT NOT NULL PRIMARY KEY,
    rule TEXT NOT NULL,
    sync_id TEXT,
    UNIQUE (incarnation, rule)
);

ALTER TABLE secret_grants ADD COLUMN covered TEXT;
ALTER TABLE secret_flow_grants ADD COLUMN covered TEXT;
ALTER TABLE retired_secret_grants ADD COLUMN covered TEXT;
ALTER TABLE retired_secret_flow_grants ADD COLUMN covered TEXT;
ALTER TABLE secret_pending_requests ADD COLUMN covered TEXT;
ALTER TABLE secret_agent_cards ADD COLUMN covered TEXT;
ALTER TABLE secret_prepared_records ADD COLUMN covered TEXT;
ALTER TABLE secret_switch_run_records ADD COLUMN covered TEXT;
ALTER TABLE fleet_join_keep ADD COLUMN covered TEXT;

-- Keep the reduced set even when recovery discards the accepted record.
CREATE TABLE fleet_secret_covered (
    grant_id TEXT NOT NULL,
    row_key TEXT NOT NULL,
    incarnation TEXT NOT NULL,
    covered TEXT NOT NULL,
    PRIMARY KEY (grant_id, row_key)
);
CREATE INDEX fleet_secret_covered_incarnation ON fleet_secret_covered (incarnation);

-- The keyed backfill inserts this row only after all of its writes succeed.
CREATE TABLE secret_edit_initialization (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1)
);
