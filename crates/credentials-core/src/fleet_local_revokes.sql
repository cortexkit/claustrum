CREATE TABLE fleet_local_revoke_intents (
    record_id TEXT NOT NULL PRIMARY KEY,
    grant_id TEXT NOT NULL,
    row_key TEXT NOT NULL,
    fleet_id TEXT NOT NULL,
    machine_id TEXT,
    issued_at_ms INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('unbuilt', 'unsent', 'accepted', 'signed', 'refused')),
    record BLOB,
    record_digest TEXT,
    CHECK ((record IS NULL) = (record_digest IS NULL)),
    CHECK (state != 'unbuilt' OR (machine_id IS NULL AND record IS NULL)),
    CHECK (state IN ('unbuilt', 'refused') OR machine_id IS NOT NULL),
    CHECK (state NOT IN ('unsent', 'accepted', 'signed') OR record IS NOT NULL)
);
CREATE UNIQUE INDEX fleet_local_revoke_intents_open_pair
    ON fleet_local_revoke_intents(grant_id, row_key)
    WHERE state != 'refused';
CREATE INDEX fleet_local_revoke_intents_fleet
    ON fleet_local_revoke_intents(fleet_id);
CREATE TABLE fleet_local_removals (
    grant_id TEXT NOT NULL,
    row_key TEXT NOT NULL,
    PRIMARY KEY (grant_id, row_key)
);
-- Unpaused rows retain their last caught-up revision; paused rows are the durable pause set.
CREATE TABLE fleet_paused_fleets (
    fleet_id TEXT NOT NULL PRIMARY KEY,
    paused INTEGER NOT NULL CHECK (paused IN (0, 1)),
    last_through TEXT CHECK (
        last_through IS NULL OR (
            typeof(last_through) = 'text' AND instr(last_through, char(0)) = 0
            AND last_through NOT GLOB '*[^0-9]*'
            AND (last_through = '0' OR last_through GLOB '[1-9]*')
        )
    )
);
CREATE TABLE fleet_own_key_history (
    machine_id TEXT NOT NULL,
    public_key BLOB NOT NULL,
    PRIMARY KEY (machine_id, public_key)
);
