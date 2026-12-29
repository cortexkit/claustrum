-- The greatest observed at_ms is the effective transition. Keep the first state
-- as well as the current one so a keep never discards the original observation.
CREATE TABLE replacement_ledger (
    id TEXT NOT NULL PRIMARY KEY,
    at_ms INTEGER NOT NULL UNIQUE CHECK (at_ms > 0),
    original_state TEXT NOT NULL CHECK (original_state IN ('replaced', 'kept')),
    state TEXT NOT NULL CHECK (state IN ('replaced', 'kept'))
);

-- Neither a keep nor deleting a credential deletes its sign-in fence. One
-- identity can accumulate more than one token fingerprint across transitions.
CREATE TABLE replacement_sign_in_fence (
    sign_in_id TEXT NOT NULL PRIMARY KEY
);

CREATE TABLE replacement_token_fence (
    sign_in_id TEXT NOT NULL REFERENCES replacement_sign_in_fence (sign_in_id),
    fingerprint BLOB NOT NULL CHECK (length(fingerprint) = 32),
    PRIMARY KEY (sign_in_id, fingerprint)
);

CREATE INDEX replacement_token_fence_fingerprint ON replacement_token_fence (fingerprint);
