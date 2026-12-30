CREATE TABLE agent_secrets_v104 (
    name TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('agent_api_key', 'site_login', 'local_program')),
    incarnation TEXT NOT NULL UNIQUE CHECK (length(incarnation) = 32),
    state TEXT NOT NULL CHECK (state IN ('active', 'corrupt')),
    host TEXT, path_prefix TEXT, location TEXT, origin TEXT,
    record_version INTEGER NOT NULL CHECK (record_version = 1),
    key_id TEXT NOT NULL, envelope BLOB NOT NULL, created_at_ms INTEGER NOT NULL, scope_json TEXT,
    this_computer_only INTEGER NOT NULL DEFAULT 0 CHECK (this_computer_only IN (0, 1)),
    CHECK ((kind = 'agent_api_key' AND origin IS NULL AND (
            (location IS NOT NULL AND location != '' AND (
                (host IS NOT NULL AND scope_json IS NULL) OR
                (host IS NULL AND path_prefix IS NULL AND scope_json IS NOT NULL))) OR
            (location IS NULL AND host IS NULL AND path_prefix IS NULL AND scope_json IS '{"rules":[]}')))
        OR (kind = 'site_login' AND host IS NULL AND path_prefix IS NULL AND location IS NULL
            AND ((origin IS NOT NULL AND scope_json IS NULL) OR (origin IS NULL AND scope_json IS NOT NULL)))
        OR (kind = 'local_program' AND host IS NULL AND path_prefix IS NULL AND location IS NULL AND origin IS NULL AND scope_json IS NOT NULL))
);

INSERT INTO agent_secrets_v104 SELECT * FROM agent_secrets;
DROP TABLE agent_secrets;
ALTER TABLE agent_secrets_v104 RENAME TO agent_secrets;

-- Rebuilding the table drops its triggers. Restore how edits close pending cards and revoke
-- local grants for the previous destination, and how deletions close pending cards.
CREATE TRIGGER secret_agent_card_destination_changed AFTER UPDATE ON agent_secrets
WHEN OLD.incarnation IS NOT NEW.incarnation OR OLD.kind IS NOT NEW.kind
    OR OLD.host IS NOT NEW.host OR OLD.path_prefix IS NOT NEW.path_prefix
    OR OLD.location IS NOT NEW.location OR OLD.origin IS NOT NEW.origin
    OR OLD.scope_json IS NOT NEW.scope_json OR OLD.state IS NOT NEW.state
BEGIN
    UPDATE secret_agent_cards SET active = 0
        WHERE secret_name = OLD.name AND incarnation = OLD.incarnation AND active = 1;
    DELETE FROM secret_grants WHERE secret_name = OLD.name AND incarnation = OLD.incarnation
        AND settlement_destination IS NOT NULL;
END;

CREATE TRIGGER secret_agent_card_subject_deleted AFTER DELETE ON agent_secrets
BEGIN
    UPDATE secret_agent_cards SET active = 0
        WHERE secret_name = OLD.name AND incarnation = OLD.incarnation AND active = 1;
END;
