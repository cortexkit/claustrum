-- The table held at most one key. Now a computer can have two, one for each purpose:
-- 'check' signs after "Verify it's you", 'tap' signs everyday permissions without it.
-- SQLite can't change a primary key, so the table is made anew. The row is copied as it is.
CREATE TABLE approver_key_by_purpose (
    purpose TEXT NOT NULL PRIMARY KEY CHECK (purpose IN ('check', 'tap')),
    -- The computer that made the key, also bound into the envelope: a copied store on
    -- another computer can't open it.
    machine_id TEXT NOT NULL,
    public_key BLOB NOT NULL CHECK (length(public_key) = 65),
    key_id TEXT NOT NULL,
    envelope BLOB NOT NULL
);
INSERT INTO approver_key_by_purpose (purpose, machine_id, public_key, key_id, envelope)
    SELECT 'check', machine_id, public_key, key_id, envelope FROM approver_key;
DROP TABLE approver_key;
ALTER TABLE approver_key_by_purpose RENAME TO approver_key;
