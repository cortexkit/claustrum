DROP TRIGGER secret_agent_card_destination_changed;

-- Website edits reduce stored rule reviews; changes to the subject still end the approval.
CREATE TRIGGER secret_agent_card_destination_changed AFTER UPDATE ON agent_secrets
WHEN OLD.incarnation IS NOT NEW.incarnation OR OLD.kind IS NOT NEW.kind
    OR OLD.location IS NOT NEW.location OR OLD.state IS NOT NEW.state
BEGIN
    UPDATE secret_agent_cards SET active = 0
        WHERE secret_name = OLD.name AND incarnation = OLD.incarnation AND active = 1;
    DELETE FROM secret_grants WHERE secret_name = OLD.name AND incarnation = OLD.incarnation
        AND settlement_destination IS NOT NULL;
END;

-- Give the replacement question a new identity without restarting the switch's wait
-- for the shared permission records to arrive.
ALTER TABLE secret_switch_runs ADD COLUMN card_key TEXT;

-- A replacement join card waits for the former question to be taken back.
ALTER TABLE fleet_join_cards ADD COLUMN replaces_card TEXT;

CREATE TABLE secret_switch_card_withdrawals (
    card_key TEXT NOT NULL PRIMARY KEY,
    card_id TEXT,
    request BLOB NOT NULL,
    deliver_until_ms INTEGER NOT NULL
);
