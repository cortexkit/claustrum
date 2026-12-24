-- A removal may end one action of a row, or the same row of several grants at once.
ALTER TABLE fleet_local_revoke_intents ADD COLUMN action_id TEXT;
-- The further grants whose row the same signed removal ends, as a JSON array of ids.
ALTER TABLE fleet_local_revoke_intents ADD COLUMN more_grants TEXT;
DROP INDEX fleet_local_revoke_intents_open_local_pair;
CREATE UNIQUE INDEX fleet_local_revoke_intents_open_local_pair
    ON fleet_local_revoke_intents (grant_id, row_key, COALESCE(action_id, ''))
    WHERE kind = 'local' AND state != 'refused';

-- Actions taken out of an accepted row on this computer until the signed removal arrives.
-- `fleet_local_removals` does the same for whole rows.
CREATE TABLE fleet_local_action_removals (
    grant_id TEXT NOT NULL,
    row_key TEXT NOT NULL,
    action_id TEXT NOT NULL,
    -- 1 when a removal event asked for it: then a recovery and a new computer id keep it.
    durable INTEGER NOT NULL CHECK (durable IN (0, 1)),
    PRIMARY KEY (grant_id, row_key, action_id)
);
CREATE TRIGGER bot_grants_local_action_remove_insert AFTER INSERT ON fleet_local_action_removals
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
CREATE TRIGGER bot_grants_local_action_remove_update AFTER UPDATE ON fleet_local_action_removals
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
CREATE TRIGGER bot_grants_local_action_remove_delete AFTER DELETE ON fleet_local_action_removals
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
