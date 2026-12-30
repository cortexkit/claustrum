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
