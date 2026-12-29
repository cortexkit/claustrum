ALTER TABLE fleet_paused_fleets ADD COLUMN membership TEXT;
ALTER TABLE fleet_paused_fleets ADD COLUMN mark_number BLOB;
ALTER TABLE fleet_paused_fleets ADD COLUMN invalidation_cause TEXT;

-- A hold is global to the vault even when its book could not identify a fleet.
CREATE TABLE fleet_guard_state (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    hold TEXT,
    hold_fleet TEXT CHECK (hold_fleet IS NULL OR hold IS NOT NULL),
    mark_number BLOB NOT NULL
);

CREATE TABLE fleet_guard_question (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    request TEXT NOT NULL,
    fleet_id TEXT NOT NULL,
    membership TEXT
);

CREATE TABLE fleet_retained_signed_returns (
    retention_order INTEGER PRIMARY KEY,
    fleet_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    record_digest TEXT NOT NULL,
    container_hash TEXT NOT NULL,
    container BLOB NOT NULL,
    UNIQUE (fleet_id, record_id, record_digest)
);

ALTER TABLE fleet_local_revoke_intents ADD COLUMN refused INTEGER NOT NULL DEFAULT 0 CHECK (refused IN (0, 1));
ALTER TABLE fleet_local_revoke_intents ADD COLUMN latest_offer_result TEXT;
ALTER TABLE fleet_local_revoke_intents ADD COLUMN signed_container_hash TEXT;
UPDATE fleet_local_revoke_intents SET refused = 1 WHERE state = 'refused';
UPDATE fleet_local_revoke_intents SET latest_offer_result = 'accepted' WHERE state = 'accepted';

ALTER TABLE fleet_secret_off_target_removal_intents ADD COLUMN refused INTEGER NOT NULL DEFAULT 0 CHECK (refused IN (0, 1));
ALTER TABLE fleet_secret_off_target_removal_intents ADD COLUMN latest_offer_result TEXT;
ALTER TABLE fleet_secret_off_target_removal_intents ADD COLUMN signed_container_hash TEXT;
ALTER TABLE fleet_secret_off_target_removal_intents ADD COLUMN open_request TEXT;
-- An unfinished legacy intent represents one open request. Replies from before the
-- upgrade cannot arrive on the new watch, so the record id can serve as its initial request id.
UPDATE fleet_secret_off_target_removal_intents SET open_request = record_id WHERE completed_at_ms IS NULL;

-- Earlier receipts are history, not proof of a correlated catch-up. Do not retain a
-- deferred receipt that could be counted again when the next keys arrive.
UPDATE fleet_paused_fleets SET invalidation_cause = 'missing_catch_up';
DELETE FROM settings WHERE name = 'fleet.caught_up_kept_back';
