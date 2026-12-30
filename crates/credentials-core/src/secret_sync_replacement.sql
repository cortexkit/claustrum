CREATE TABLE sync_secret_continuations (
    item_id TEXT PRIMARY KEY NOT NULL,
    incarnation TEXT NOT NULL REFERENCES agent_secrets(incarnation) ON DELETE CASCADE,
    lineage TEXT NOT NULL,
    by_owner TEXT NOT NULL,
    by_item TEXT NOT NULL
);
CREATE INDEX sync_secret_continuations_incarnation ON sync_secret_continuations (incarnation);

CREATE TABLE sync_secret_replacement_waits (
    incarnation TEXT PRIMARY KEY NOT NULL REFERENCES agent_secrets(incarnation) ON DELETE CASCADE,
    held_item TEXT NOT NULL,
    held_version INTEGER NOT NULL,
    former_fingerprint TEXT NOT NULL,
    former_stream TEXT NOT NULL,
    former_floor INTEGER NOT NULL,
    former_started_over INTEGER NOT NULL DEFAULT 0 CHECK (former_started_over IN (0, 1)),
    by_owner TEXT NOT NULL,
    by_item TEXT NOT NULL,
    by_fingerprint TEXT,
    by_stream TEXT,
    by_started_over INTEGER NOT NULL DEFAULT 0 CHECK (by_started_over IN (0, 1))
);

-- Neither notice belongs to a renewed row. A new lineage on the same row also
-- stops publishing the notices of its previous lineage.
CREATE TRIGGER secret_sync_replacement_renewed
BEFORE UPDATE OF incarnation, lineage ON agent_secrets
WHEN OLD.incarnation <> NEW.incarnation OR OLD.lineage IS NOT NEW.lineage
BEGIN
    DELETE FROM sync_secret_continuations WHERE incarnation=OLD.incarnation
        AND (OLD.incarnation <> NEW.incarnation OR lineage IS NOT NEW.lineage);
    DELETE FROM sync_secret_replacement_waits WHERE incarnation=OLD.incarnation
        AND OLD.incarnation <> NEW.incarnation;
END;
