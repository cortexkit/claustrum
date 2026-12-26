-- A login that moves between two of a person's computers. Its renewal token works once, and
-- the provider ends the login when two vaults use it, so these rows say who may renew it.
-- A row never holds the login itself or anything else secret.
--
-- 'out' rows are written by the vault that gives a login away, 'in' rows by the one that
-- takes it. From 'leaving' on, the giving vault renews no more; from 'taken' on, the taking
-- vault does. Ended rows are never deleted, and they are tiny:
--   - an 'in' row makes a repeated delivery of the same move answer again without storing
--     anything, and refuses a delivery that arrives after its cancel;
--   - an ended 'out' row tells a sign-in made after the move from an old copy of this store
--     that was put back: the old copy doesn't have the row.
-- `version` is the record version that left. `past_homes` is JSON, one entry for each vault
-- that held the login before: `[{"member":..,"version":..,"move_id":..}]`.
CREATE TABLE login_moves (
    move_id            TEXT NOT NULL CHECK (length(move_id) = 32),
    direction          TEXT NOT NULL CHECK (direction IN ('out', 'in')),
    credential_id      TEXT NOT NULL,
    incarnation        TEXT NOT NULL,
    peer_member        TEXT NOT NULL,
    version            INTEGER NOT NULL,
    state              TEXT NOT NULL,
    past_homes         TEXT NOT NULL DEFAULT '[]',
    created_at_ms      INTEGER NOT NULL,
    ended_at_ms        INTEGER,
    last_attempt_at_ms INTEGER,
    last_code          TEXT,
    CHECK ((direction = 'out' AND state IN ('leaving', 'moved', 'cancelled', 'replaced'))
        OR (direction = 'in' AND state IN ('taken', 'cancelled'))),
    PRIMARY KEY (direction, peer_member, move_id)
);
CREATE UNIQUE INDEX login_moves_leaving ON login_moves(credential_id) WHERE state = 'leaving';
CREATE INDEX login_moves_credential ON login_moves(credential_id);
-- The renewal intent is written before the provider is called, so refusing it here keeps a
-- leaving login unrenewed even if a caller forgets to ask first. `StoreOpError::from` knows
-- the message.
CREATE TRIGGER refresh_intent_not_leaving_insert BEFORE INSERT ON refresh_intent
    WHEN EXISTS (SELECT 1 FROM login_moves
                 WHERE credential_id = NEW.credential_id AND state = 'leaving')
    BEGIN SELECT RAISE(ABORT, 'credential_moving'); END;
CREATE TRIGGER refresh_intent_not_leaving_update BEFORE UPDATE ON refresh_intent
    WHEN EXISTS (SELECT 1 FROM login_moves
                 WHERE credential_id = NEW.credential_id AND state = 'leaving')
    BEGIN SELECT RAISE(ABORT, 'credential_moving'); END;
