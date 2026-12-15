ALTER TABLE fleet_grant_rows ADD COLUMN groups TEXT NOT NULL DEFAULT '[]';

-- Changes to projection inputs mark the transaction dirty. The writer compares
-- the final view, so a change undone inside one commit does not bump generation.
CREATE TABLE bot_grants_view (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    generation INTEGER NOT NULL CHECK (typeof(generation) = 'integer' AND generation >= 0),
    digest TEXT CHECK (digest IS NULL OR length(digest) = 64),
    dirty INTEGER NOT NULL CHECK (dirty IN (0, 1))
);
INSERT INTO bot_grants_view VALUES (1, 0, NULL, 0);

CREATE TRIGGER bot_grants_setting_insert AFTER INSERT ON settings
WHEN new.name IN ('authorization.mode', 'fleet.current')
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
CREATE TRIGGER bot_grants_setting_update AFTER UPDATE OF name, value ON settings
WHEN (old.name IN ('authorization.mode', 'fleet.current') OR new.name IN ('authorization.mode', 'fleet.current'))
    AND (old.name IS NOT new.name OR old.value IS NOT new.value)
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
CREATE TRIGGER bot_grants_setting_delete AFTER DELETE ON settings
WHEN old.name IN ('authorization.mode', 'fleet.current')
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;

CREATE TRIGGER bot_grants_credential_insert AFTER INSERT ON credentials
WHEN new.state = 'active' AND new.github_app_id IS NOT NULL
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
CREATE TRIGGER bot_grants_credential_update AFTER UPDATE OF state, credential_id, github_app_id, github_app_agent ON credentials
WHEN ((old.state = 'active' AND old.github_app_id IS NOT NULL)
      OR (new.state = 'active' AND new.github_app_id IS NOT NULL))
    AND (old.state IS NOT new.state OR old.credential_id IS NOT new.credential_id
         OR old.github_app_id IS NOT new.github_app_id OR old.github_app_agent IS NOT new.github_app_agent)
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
CREATE TRIGGER bot_grants_credential_delete AFTER DELETE ON credentials
WHEN old.state = 'active' AND old.github_app_id IS NOT NULL
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;

CREATE TRIGGER bot_grants_grant_insert AFTER INSERT ON fleet_accepted_grants
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
CREATE TRIGGER bot_grants_grant_update AFTER UPDATE ON fleet_accepted_grants
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
CREATE TRIGGER bot_grants_grant_delete AFTER DELETE ON fleet_accepted_grants
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
CREATE TRIGGER bot_grants_row_insert AFTER INSERT ON fleet_grant_rows
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
CREATE TRIGGER bot_grants_row_update AFTER UPDATE ON fleet_grant_rows
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
CREATE TRIGGER bot_grants_row_delete AFTER DELETE ON fleet_grant_rows
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
CREATE TRIGGER bot_grants_revoke_insert AFTER INSERT ON fleet_record_removals
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
CREATE TRIGGER bot_grants_revoke_update AFTER UPDATE ON fleet_record_removals
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
CREATE TRIGGER bot_grants_revoke_delete AFTER DELETE ON fleet_record_removals
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
CREATE TRIGGER bot_grants_local_remove_insert AFTER INSERT ON fleet_local_removals
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
CREATE TRIGGER bot_grants_local_remove_update AFTER UPDATE ON fleet_local_removals
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;
CREATE TRIGGER bot_grants_local_remove_delete AFTER DELETE ON fleet_local_removals
BEGIN UPDATE bot_grants_view SET dirty = 1 WHERE dirty = 0; END;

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
