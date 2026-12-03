CREATE TABLE access_requests (
    request_id TEXT PRIMARY KEY NOT NULL,
    request_key TEXT NOT NULL UNIQUE,
    op_bytes BLOB NOT NULL CHECK (typeof(op_bytes) = 'blob'),
    op_sha256 TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('enroll', 'grant')),
    enrollment_request_id TEXT,
    principal_enrollment_id TEXT,
    statement_bytes BLOB CHECK (statement_bytes IS NULL OR typeof(statement_bytes) = 'blob'),
    statement_sha256 TEXT,
    state TEXT NOT NULL CHECK (state IN ('pending', 'approved', 'failed', 'refused', 'expired')),
    requester_actor TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    decided_at_ms INTEGER,
    envelope_sha256 TEXT,
    approver_fingerprint TEXT,
    reply_json TEXT,
    card_state TEXT NOT NULL CHECK (card_state IN ('unfiled', 'open', 'withdraw_owed', 'closed')),
    elicitation_id TEXT,
    -- Enrollment rows may be pruned while the request still needs to replay.
    CHECK (
        (kind = 'enroll' AND enrollment_request_id IS NOT NULL AND principal_enrollment_id IS NULL)
        OR (kind = 'grant' AND enrollment_request_id IS NULL)
    ),
    CHECK ((statement_bytes IS NULL) = (statement_sha256 IS NULL)),
    CHECK (
        (card_state = 'unfiled' AND elicitation_id IS NULL)
        OR (card_state IN ('open', 'withdraw_owed') AND elicitation_id IS NOT NULL)
        OR card_state = 'closed'
    )
) WITHOUT ROWID;

CREATE INDEX access_requests_expiry ON access_requests(expires_at_ms);
CREATE INDEX access_requests_statement ON access_requests(statement_sha256);

-- REPLACE is a delete plus an insert, not an update. Do not let it reset a decision or a card.
CREATE TRIGGER access_requests_no_replace BEFORE INSERT ON access_requests
WHEN EXISTS (SELECT 1 FROM access_requests WHERE request_id = NEW.request_id OR request_key = NEW.request_key)
BEGIN
    SELECT RAISE(ABORT, 'access request already exists');
END;

CREATE TRIGGER access_requests_update BEFORE UPDATE ON access_requests BEGIN
    SELECT RAISE(ABORT, 'access request identity is immutable')
    WHERE NEW.request_id IS NOT OLD.request_id OR NEW.request_key IS NOT OLD.request_key;

    SELECT RAISE(ABORT, 'access request state is terminal')
    WHERE NEW.state IS NOT OLD.state AND OLD.state <> 'pending';

    SELECT RAISE(ABORT, 'access request elicitation_id is write-once')
    WHERE OLD.elicitation_id IS NOT NULL AND NEW.elicitation_id IS NOT OLD.elicitation_id;

    -- A late filing reply can reopen withdrawal only by recording the first id.
    SELECT RAISE(ABORT, 'invalid access request card transition')
    WHERE NEW.card_state IS NOT OLD.card_state AND NOT (
        (OLD.card_state = 'unfiled' AND NEW.card_state IN ('open', 'withdraw_owed', 'closed'))
        OR (OLD.card_state = 'open' AND NEW.card_state IN ('withdraw_owed', 'closed'))
        OR (OLD.card_state = 'withdraw_owed' AND NEW.card_state = 'closed')
        OR (OLD.card_state = 'closed' AND NEW.card_state = 'withdraw_owed'
            AND OLD.elicitation_id IS NULL AND NEW.elicitation_id IS NOT NULL)
    );
END;

CREATE TABLE access_request_extra_cards (
    request_id TEXT NOT NULL REFERENCES access_requests(request_id) ON DELETE CASCADE,
    elicitation_id TEXT NOT NULL,
    card_state TEXT NOT NULL CHECK (card_state IN ('withdraw_owed', 'closed')),
    PRIMARY KEY (request_id, elicitation_id)
) WITHOUT ROWID;

-- A duplicate filing reply or answer must leave the recorded card unchanged, even with REPLACE.
CREATE TRIGGER access_request_extra_cards_no_replace BEFORE INSERT ON access_request_extra_cards
WHEN EXISTS (
    SELECT 1 FROM access_request_extra_cards
    WHERE request_id = NEW.request_id AND elicitation_id = NEW.elicitation_id
) BEGIN
    SELECT RAISE(IGNORE);
END;

CREATE TRIGGER access_request_extra_cards_update BEFORE UPDATE ON access_request_extra_cards BEGIN
    SELECT RAISE(ABORT, 'extra card identity is immutable')
    WHERE NEW.request_id IS NOT OLD.request_id OR NEW.elicitation_id IS NOT OLD.elicitation_id;

    SELECT RAISE(ABORT, 'invalid extra card transition')
    WHERE NEW.card_state IS NOT OLD.card_state
      AND NOT (OLD.card_state = 'withdraw_owed' AND NEW.card_state = 'closed');
END;

ALTER TABLE enrolled_consumers ADD COLUMN last_used_ms INTEGER;

INSERT INTO settings (name, value, updated_at_ms) VALUES ('access.answers_cursor', '0', 0);
