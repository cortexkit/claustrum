-- One card can ask for new action groups for several bots, so a proposal may belong to no
-- single bot. SQLite can't drop a NOT NULL in place, so the proposals and the child table
-- that refers to them move to new tables.
DROP INDEX bot_grant_proposals_open_bot;
DROP TRIGGER bot_grant_proposals_no_reopen;
DROP INDEX bot_grant_proposal_repos_repo;
ALTER TABLE bot_grant_proposals RENAME TO bot_grant_proposals_v86;
ALTER TABLE bot_grant_proposal_repos RENAME TO bot_grant_proposal_repos_v86;

CREATE TABLE bot_grant_proposals (
    proposal_id TEXT NOT NULL PRIMARY KEY,
    -- The bot of a card that asks for repositories. All three are null on the card that
    -- asks for new groups: `bot_grant_proposal_groups` names its bots.
    agent_id TEXT,
    app_id INTEGER,
    app_slug TEXT,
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
    state TEXT NOT NULL CHECK (state IN ('pending', 'filed', 'applied', 'declined', 'expired', 'failed', 'superseded', 'withdrawn')),
    CHECK ((agent_id IS NULL) = (app_id IS NULL) AND (app_slug IS NULL) = (app_id IS NULL))
);
INSERT INTO bot_grant_proposals (proposal_id, agent_id, app_id, app_slug, grant_id, record_bytes,
    payload_bytes, deliver_until_ms, filing, last_attempt_ms, card_id, card_state, state)
SELECT proposal_id, agent_id, app_id, app_slug, grant_id, record_bytes,
    payload_bytes, deliver_until_ms, filing, last_attempt_ms, card_id, card_state, state
FROM bot_grant_proposals_v86 ORDER BY rowid;

CREATE TABLE bot_grant_proposal_repos (
    grant_id TEXT NOT NULL REFERENCES bot_grant_proposals (grant_id) ON DELETE CASCADE,
    repo TEXT NOT NULL CHECK (repo = lower(repo)),
    PRIMARY KEY (grant_id, repo)
);
INSERT INTO bot_grant_proposal_repos (grant_id, repo)
SELECT grant_id, repo FROM bot_grant_proposal_repos_v86;

DROP TABLE bot_grant_proposal_repos_v86;
DROP TABLE bot_grant_proposals_v86;

CREATE INDEX bot_grant_proposal_repos_repo ON bot_grant_proposal_repos (repo);
CREATE UNIQUE INDEX bot_grant_proposals_open_bot ON bot_grant_proposals (app_id)
WHERE state IN ('pending', 'filed');
CREATE UNIQUE INDEX bot_grant_proposals_open_groups ON bot_grant_proposals ((app_id IS NULL))
WHERE app_id IS NULL AND state IN ('pending', 'filed');
CREATE TRIGGER bot_grant_proposals_no_reopen
BEFORE UPDATE ON bot_grant_proposals
WHEN (OLD.card_state IN ('declined', 'expired', 'withdrawn', 'answered') AND NEW.card_state <> OLD.card_state)
    OR (OLD.state NOT IN ('pending', 'filed') AND NEW.state <> OLD.state
        AND NOT (OLD.state = 'withdrawn' AND NEW.state = 'applied'))
    OR (OLD.state = 'filed' AND NEW.state = 'pending')
BEGIN
    SELECT RAISE(ABORT, 'cannot reopen a settled bot grant proposal or card');
END;

-- The groups that a card for several bots asks for. A group's digest covers its id.
CREATE TABLE bot_grant_proposal_groups (
    grant_id TEXT NOT NULL REFERENCES bot_grant_proposals (grant_id) ON DELETE CASCADE,
    agent_id TEXT NOT NULL,
    app_id INTEGER NOT NULL,
    repo TEXT NOT NULL CHECK (repo = lower(repo)),
    group_id TEXT NOT NULL,
    group_digest TEXT NOT NULL,
    PRIMARY KEY (grant_id, app_id, repo, group_digest)
);
-- The groups a person said no to for a bot in a repository.
CREATE TABLE bot_grant_declined_groups (
    app_id INTEGER NOT NULL,
    repo TEXT NOT NULL CHECK (repo = lower(repo)),
    group_digest TEXT NOT NULL,
    PRIMARY KEY (app_id, repo, group_digest)
);
