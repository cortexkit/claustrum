-- One row for each approval card, the card's repositories in a child table, and the
-- repositories a person said no to for each bot. SQLite can't change a CHECK in place, so
-- the proposals move to a new table. Renaming the old one first keeps the child table's
-- reference on the new one.
ALTER TABLE bot_grant_proposals RENAME TO bot_grant_proposals_v70;

CREATE TABLE bot_grant_proposals (
    proposal_id TEXT NOT NULL PRIMARY KEY,
    agent_id TEXT NOT NULL,
    app_id INTEGER NOT NULL,
    app_slug TEXT NOT NULL,
    grant_id TEXT NOT NULL UNIQUE,
    record_bytes BLOB NOT NULL,
    payload_bytes BLOB NOT NULL,
    deliver_until_ms INTEGER NOT NULL,
    filing TEXT NOT NULL CHECK (filing IN ('pending', 'filed', 'unknown', 'failed')),
    last_attempt_ms INTEGER,
    card_id TEXT UNIQUE,
    card_state TEXT NOT NULL CHECK (card_state IN ('none', 'open', 'declined', 'expired', 'withdrawn', 'answered')),
    -- `withdrawn`: the vault took the card back because its list changed. An answer given
    -- before the card disappeared still counts. `superseded`: the bot's App was replaced,
    -- and an approval of the old App is refused.
    state TEXT NOT NULL CHECK (state IN ('pending', 'filed', 'applied', 'declined', 'expired', 'failed', 'superseded', 'withdrawn'))
);

-- A bot may have one open card. Where it had several, the newest stays open.
INSERT INTO bot_grant_proposals (proposal_id, agent_id, app_id, app_slug, grant_id, record_bytes,
    payload_bytes, deliver_until_ms, filing, last_attempt_ms, card_id, card_state, state)
SELECT proposal_id, agent_id, app_id, app_slug, grant_id, record_bytes,
    payload_bytes, deliver_until_ms, filing, last_attempt_ms, card_id, card_state,
    CASE WHEN state IN ('pending', 'filed') AND EXISTS (
        SELECT 1 FROM bot_grant_proposals_v70 AS newer
        WHERE newer.app_id = older.app_id AND newer.state IN ('pending', 'filed')
          AND (newer.deliver_until_ms, newer.proposal_id) > (older.deliver_until_ms, older.proposal_id)
    ) THEN 'withdrawn' ELSE state END
FROM bot_grant_proposals_v70 AS older ORDER BY older.rowid;

CREATE TABLE bot_grant_proposal_repos (
    grant_id TEXT NOT NULL REFERENCES bot_grant_proposals (grant_id) ON DELETE CASCADE,
    repo TEXT NOT NULL CHECK (repo = lower(repo)),
    PRIMARY KEY (grant_id, repo)
);
CREATE INDEX bot_grant_proposal_repos_repo ON bot_grant_proposal_repos (repo);
INSERT INTO bot_grant_proposal_repos (grant_id, repo)
SELECT grant_id, lower(repo) FROM bot_grant_proposals_v70;

CREATE TABLE bot_grant_declined_repos (
    app_id INTEGER NOT NULL,
    repo TEXT NOT NULL CHECK (repo = lower(repo)),
    PRIMARY KEY (app_id, repo)
);
-- A person's no counts where nothing was asked about the repository after it.
INSERT INTO bot_grant_declined_repos (app_id, repo)
SELECT DISTINCT app_id, lower(repo) FROM bot_grant_proposals_v70 AS answered
WHERE state = 'declined' AND NOT EXISTS (
    SELECT 1 FROM bot_grant_proposals_v70 AS later
    WHERE later.app_id = answered.app_id AND lower(later.repo) = lower(answered.repo)
      AND (later.deliver_until_ms, later.proposal_id) > (answered.deliver_until_ms, answered.proposal_id)
);

-- The older cards of a bot disappear like any other card the vault takes back. A card whose
-- filing reply was lost has no card id yet.
INSERT OR IGNORE INTO agent_policy_migration_withdrawals (grant_id, card_id, drop_after_ms)
SELECT grant_id, card_id, deliver_until_ms FROM bot_grant_proposals
WHERE state = 'withdrawn' AND last_attempt_ms IS NOT NULL AND card_state IN ('none', 'open');

DROP TABLE bot_grant_proposals_v70;

CREATE UNIQUE INDEX bot_grant_proposals_open_bot ON bot_grant_proposals (app_id)
WHERE state IN ('pending', 'filed');

CREATE TRIGGER bot_grant_proposals_no_reopen
BEFORE UPDATE ON bot_grant_proposals
WHEN (OLD.card_state IN ('declined', 'expired', 'withdrawn', 'answered') AND NEW.card_state <> OLD.card_state)
    OR (OLD.state NOT IN ('pending', 'filed') AND NEW.state <> OLD.state
        AND NOT (OLD.state = 'withdrawn' AND NEW.state = 'applied'))
    OR (OLD.state = 'filed' AND NEW.state = 'pending')
BEGIN
    SELECT RAISE(ABORT, 'cannot reopen a settled bot grant proposal or card');
END;
