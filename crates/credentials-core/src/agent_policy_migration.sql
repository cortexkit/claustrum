ALTER TABLE fleet_grant_rows ADD COLUMN groups TEXT NOT NULL DEFAULT '[]';

ALTER TABLE broker_action_requests ADD COLUMN withdrawn_at_ms INTEGER
    CHECK (withdrawn_at_ms IS NULL OR (typeof(withdrawn_at_ms) = 'integer' AND approved_at_ms IS NULL));

CREATE TRIGGER broker_action_requests_no_unwithdraw
BEFORE UPDATE OF withdrawn_at_ms ON broker_action_requests
WHEN OLD.withdrawn_at_ms IS NOT NULL AND NEW.withdrawn_at_ms IS NOT OLD.withdrawn_at_ms
BEGIN
    SELECT RAISE(ABORT, 'broker action withdrawal is write-once');
END;

CREATE TABLE agent_policy_migration (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    phase TEXT NOT NULL CHECK (phase IN ('frozen', 'switched')),
    policy_version INTEGER NOT NULL,
    policy_sha256 TEXT NOT NULL CHECK (typeof(policy_sha256) = 'text' AND length(policy_sha256) = 64
        AND length(CAST(policy_sha256 AS BLOB)) = 64 AND policy_sha256 NOT GLOB '*[^0-9a-f]*'),
    grant_id TEXT NOT NULL UNIQUE,
    record_bytes BLOB NOT NULL,
    payload_bytes BLOB NOT NULL,
    deliver_until_ms INTEGER NOT NULL,
    filing TEXT CHECK (filing IN ('pending', 'filed', 'unknown', 'failed')),
    card_id TEXT,
    last_attempt_ms INTEGER,
    last_filing_error TEXT,
    card_state TEXT CHECK (card_state IN ('none', 'open', 'declined', 'expired', 'withdrawn', 'answered')),
    frozen_at_ms INTEGER NOT NULL,
    switched_at_ms INTEGER,
    CHECK ((phase = 'switched') = (switched_at_ms IS NOT NULL))
);

CREATE TRIGGER agent_policy_migration_no_unfreeze
BEFORE UPDATE OF phase ON agent_policy_migration
WHEN OLD.phase = 'switched' AND NEW.phase <> OLD.phase
BEGIN
    SELECT RAISE(ABORT, 'cannot unfreeze a switched policy migration');
END;

CREATE TRIGGER agent_policy_migration_no_delete_switched
BEFORE DELETE ON agent_policy_migration
WHEN OLD.phase = 'switched'
BEGIN
    SELECT RAISE(ABORT, 'cannot delete a switched policy migration');
END;

-- REPLACE can delete the old row without invoking DELETE triggers.
CREATE TRIGGER agent_policy_migration_no_replace_switched
BEFORE INSERT ON agent_policy_migration
WHEN EXISTS (SELECT 1 FROM agent_policy_migration WHERE phase = 'switched')
BEGIN
    SELECT RAISE(ABORT, 'cannot replace a switched policy migration');
END;

CREATE TRIGGER agent_policy_migration_no_reopen_card
BEFORE UPDATE OF card_state ON agent_policy_migration
WHEN OLD.card_state IN ('declined', 'expired', 'withdrawn', 'answered')
    AND (NEW.card_state IS NULL OR NEW.card_state IN ('none', 'open'))
BEGIN
    SELECT RAISE(ABORT, 'cannot reopen a settled migration card');
END;

CREATE TABLE agent_policy_migration_bots (
    grant_id TEXT NOT NULL REFERENCES agent_policy_migration(grant_id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL,
    incarnation TEXT NOT NULL,
    github_app_id TEXT NOT NULL,
    github_app_agent TEXT NOT NULL,
    PRIMARY KEY (grant_id, credential_id)
);

CREATE TABLE agent_policy_migration_refusals (
    grant_id TEXT NOT NULL REFERENCES agent_policy_migration(grant_id) ON DELETE CASCADE,
    record_digest TEXT NOT NULL,
    code TEXT NOT NULL,
    reason TEXT NOT NULL,
    refused_at_ms INTEGER NOT NULL,
    PRIMARY KEY (grant_id, record_digest)
);

-- Deleting the active migration batch does not delete cancelled batches' withdrawals.
-- Each entry retains its original card deadline.
CREATE TABLE agent_policy_migration_withdrawals (
    grant_id TEXT NOT NULL PRIMARY KEY,
    card_id TEXT,
    drop_after_ms INTEGER NOT NULL
);

CREATE TABLE grant_card_tombstones (
    card_id TEXT NOT NULL PRIMARY KEY,
    seen_at_ms INTEGER NOT NULL
);

CREATE TABLE bot_grant_proposals (
    proposal_id TEXT NOT NULL PRIMARY KEY,
    agent_id TEXT NOT NULL,
    app_id INTEGER NOT NULL,
    app_slug TEXT NOT NULL,
    repo TEXT NOT NULL,
    grant_id TEXT NOT NULL UNIQUE,
    record_bytes BLOB NOT NULL,
    payload_bytes BLOB NOT NULL,
    deliver_until_ms INTEGER NOT NULL,
    filing TEXT NOT NULL CHECK (filing IN ('pending', 'filed', 'unknown', 'failed')),
    last_attempt_ms INTEGER,
    card_id TEXT UNIQUE,
    card_state TEXT NOT NULL CHECK (card_state IN ('none', 'open', 'declined', 'expired', 'withdrawn', 'answered')),
    state TEXT NOT NULL CHECK (state IN ('pending', 'filed', 'applied', 'declined', 'expired', 'failed', 'superseded'))
);

CREATE UNIQUE INDEX bot_grant_proposals_open_repo ON bot_grant_proposals (repo)
WHERE state IN ('pending', 'filed');

CREATE TRIGGER bot_grant_proposals_no_reopen
BEFORE UPDATE ON bot_grant_proposals
WHEN (OLD.card_state IN ('declined', 'expired', 'withdrawn', 'answered') AND NEW.card_state <> OLD.card_state)
    OR (OLD.state NOT IN ('pending', 'filed') AND NEW.state <> OLD.state)
    OR (OLD.state = 'filed' AND NEW.state = 'pending')
BEGIN
    SELECT RAISE(ABORT, 'cannot reopen a settled bot grant proposal or card');
END;
