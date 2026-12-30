CREATE TABLE secret_edit_receipts (
    caller TEXT NOT NULL,
    edit_id TEXT NOT NULL,
    request_mac BLOB NOT NULL CHECK (typeof(request_mac) = 'blob' AND length(request_mac) = 32),
    incarnation TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (typeof(revision) = 'integer' AND revision >= 1),
    PRIMARY KEY (caller, edit_id)
);

-- A website edit reduces reviewed rule sets instead of invalidating the whole destination.
DROP TRIGGER secret_agent_card_destination_changed;
CREATE TRIGGER secret_agent_card_destination_changed AFTER UPDATE ON agent_secrets
WHEN OLD.incarnation IS NOT NEW.incarnation OR OLD.kind IS NOT NEW.kind
    OR OLD.location IS NOT NEW.location OR OLD.state IS NOT NEW.state
BEGIN
    UPDATE secret_agent_cards SET active = 0
        WHERE secret_name = OLD.name AND incarnation = OLD.incarnation AND active = 1;
    DELETE FROM secret_grants WHERE secret_name = OLD.name AND incarnation = OLD.incarnation
        AND settlement_destination IS NOT NULL;
END;
