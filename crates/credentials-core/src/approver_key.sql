-- The approval key this vault keeps for a computer that can't keep one itself. It is no
-- credential, so no list, grant, handle, sync or transfer reads this table.
CREATE TABLE approver_key (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    -- The computer that made the key, also bound into the envelope: a copied store on
    -- another computer can't open it.
    machine_id TEXT NOT NULL,
    public_key BLOB NOT NULL CHECK (length(public_key) = 65),
    key_id TEXT NOT NULL,
    envelope BLOB NOT NULL
);

-- Destroyed keys that Connected Devices may still list. Only the fingerprint stays.
CREATE TABLE approver_key_withdrawals (
    fingerprint TEXT NOT NULL PRIMARY KEY CHECK (length(fingerprint) = 64)
);
