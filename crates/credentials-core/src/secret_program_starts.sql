-- A start is either open, spent, or unknown, never two of them. A filed request
-- owns its open binding even after the answer, until that answer is used or ends.
-- The call digest covers the name and target; the binding digest also covers
-- the value revision and the place's confirmation. Neither stores card text.
CREATE TABLE secret_program_open_starts (
    asking_owner TEXT NOT NULL,
    asking_kind TEXT NOT NULL,
    asking_ref TEXT NOT NULL,
    asking_epoch INTEGER NOT NULL,
    start_id TEXT NOT NULL CHECK (length(start_id) = 32 AND start_id NOT GLOB '*[^0-9a-f]*'),
    request_id TEXT NOT NULL UNIQUE REFERENCES secret_filed_requests(request_id) ON DELETE CASCADE,
    call_digest BLOB NOT NULL CHECK (length(call_digest) = 32),
    binding_digest BLOB NOT NULL CHECK (length(binding_digest) = 32),
    machine_id TEXT NOT NULL,
    place_id TEXT NOT NULL,
    confirmation_id TEXT NOT NULL,
    inspected_identity BLOB NOT NULL,
    approved_at_ms INTEGER,
    PRIMARY KEY (asking_owner, asking_kind, asking_ref, asking_epoch, start_id)
);

-- A spent start must survive cleanup of the request and its answer.
CREATE TABLE secret_program_spent_starts (
    asking_owner TEXT NOT NULL,
    asking_kind TEXT NOT NULL,
    asking_ref TEXT NOT NULL,
    asking_epoch INTEGER NOT NULL,
    start_id TEXT NOT NULL CHECK (length(start_id) = 32 AND start_id NOT GLOB '*[^0-9a-f]*'),
    forget_at_ms INTEGER NOT NULL,
    PRIMARY KEY (asking_owner, asking_kind, asking_ref, asking_epoch, start_id)
);
CREATE INDEX secret_program_spent_forget ON secret_program_spent_starts (forget_at_ms);

-- The card machinery owns declines, refusals and withdrawals. A positive answer
-- closes its card as well, but its binding stays until the claim is used or ends.
CREATE TRIGGER secret_program_start_card_closed AFTER UPDATE OF active ON secret_agent_cards
WHEN OLD.active = 1 AND NEW.active = 0
BEGIN
    DELETE FROM secret_program_open_starts WHERE request_id = OLD.request_id AND approved_at_ms IS NULL;
END;

CREATE TRIGGER secret_program_start_pending_consumed AFTER UPDATE OF consumed ON secret_pending_requests
WHEN OLD.consumed = 0 AND NEW.consumed = 1
BEGIN
    DELETE FROM secret_program_open_starts WHERE request_id = OLD.request_id AND approved_at_ms IS NULL;
END;

CREATE TRIGGER secret_program_start_pending_deleted AFTER DELETE ON secret_pending_requests
BEGIN
    DELETE FROM secret_program_open_starts WHERE request_id = OLD.request_id AND approved_at_ms IS NULL;
END;

-- A program card has no website destination. Keep it across edits that change
-- only websites, but still close it if the kind, incarnation or state changes.
DROP TRIGGER secret_agent_card_destination_changed;
CREATE TRIGGER secret_agent_card_destination_changed AFTER UPDATE ON agent_secrets
WHEN OLD.incarnation IS NOT NEW.incarnation OR OLD.kind IS NOT NEW.kind
    OR OLD.host IS NOT NEW.host OR OLD.path_prefix IS NOT NEW.path_prefix
    OR OLD.location IS NOT NEW.location OR OLD.origin IS NOT NEW.origin
    OR OLD.scope_json IS NOT NEW.scope_json OR OLD.state IS NOT NEW.state
BEGIN
    UPDATE secret_agent_cards SET active = 0
        WHERE secret_name = OLD.name AND incarnation = OLD.incarnation AND active = 1
          AND (OLD.incarnation IS NOT NEW.incarnation OR OLD.kind IS NOT NEW.kind OR OLD.state IS NOT NEW.state
               OR NOT EXISTS (SELECT 1 FROM secret_program_open_starts b
                               WHERE b.request_id = secret_agent_cards.request_id));
    DELETE FROM secret_grants WHERE secret_name = OLD.name AND incarnation = OLD.incarnation
        AND settlement_destination IS NOT NULL;
END;

CREATE TRIGGER secret_program_start_must_not_be_spent BEFORE INSERT ON secret_program_open_starts
WHEN EXISTS (SELECT 1 FROM secret_program_spent_starts
             WHERE asking_owner = NEW.asking_owner AND asking_kind = NEW.asking_kind
               AND asking_ref = NEW.asking_ref AND asking_epoch = NEW.asking_epoch
               AND start_id = NEW.start_id)
BEGIN
    SELECT RAISE(ABORT, 'program start is spent');
END;

CREATE TRIGGER secret_program_start_must_not_be_open BEFORE INSERT ON secret_program_spent_starts
WHEN EXISTS (SELECT 1 FROM secret_program_open_starts
             WHERE asking_owner = NEW.asking_owner AND asking_kind = NEW.asking_kind
               AND asking_ref = NEW.asking_ref AND asking_epoch = NEW.asking_epoch
               AND start_id = NEW.start_id)
BEGIN
    SELECT RAISE(ABORT, 'program start still open');
END;
