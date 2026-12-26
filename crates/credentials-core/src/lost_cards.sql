-- Approvals can go back to an earlier copy of its store. It then no longer knows the cards
-- that were filed after the copy was made, and the vault files them again. Until now a card
-- id, once recorded, could never be cleared. Both triggers now allow exactly one step more:
-- a request that still waits gives up the id of its open card and counts as not sent.
DROP TRIGGER access_requests_update;
CREATE TRIGGER access_requests_update BEFORE UPDATE ON access_requests BEGIN
    SELECT RAISE(ABORT, 'access request identity is immutable')
    WHERE NEW.request_id IS NOT OLD.request_id OR NEW.request_key IS NOT OLD.request_key;

    SELECT RAISE(ABORT, 'access request state is terminal')
    WHERE NEW.state IS NOT OLD.state AND OLD.state <> 'pending';

    SELECT RAISE(ABORT, 'access request elicitation_id is write-once')
    WHERE OLD.elicitation_id IS NOT NULL AND NEW.elicitation_id IS NOT OLD.elicitation_id
        AND NOT (OLD.state = 'pending' AND NEW.state = 'pending'
            AND OLD.card_state = 'open' AND NEW.card_state = 'unfiled' AND NEW.elicitation_id IS NULL);

    -- A late filing reply can reopen withdrawal only by recording the first id.
    SELECT RAISE(ABORT, 'invalid access request card transition')
    WHERE NEW.card_state IS NOT OLD.card_state AND NOT (
        (OLD.card_state = 'unfiled' AND NEW.card_state IN ('open', 'withdraw_owed', 'closed'))
        OR (OLD.card_state = 'open' AND NEW.card_state IN ('withdraw_owed', 'closed'))
        OR (OLD.card_state = 'open' AND NEW.card_state = 'unfiled' AND NEW.elicitation_id IS NULL
            AND OLD.state = 'pending' AND NEW.state = 'pending')
        OR (OLD.card_state = 'withdraw_owed' AND NEW.card_state = 'closed')
        OR (OLD.card_state = 'closed' AND NEW.card_state = 'withdraw_owed'
            AND OLD.elicitation_id IS NULL AND NEW.elicitation_id IS NOT NULL)
    );
END;

DROP TRIGGER bot_grant_proposals_no_reopen;
CREATE TRIGGER bot_grant_proposals_no_reopen
BEFORE UPDATE ON bot_grant_proposals
WHEN (OLD.card_state IN ('declined', 'expired', 'withdrawn', 'answered') AND NEW.card_state <> OLD.card_state)
    OR (OLD.state NOT IN ('pending', 'filed') AND NEW.state <> OLD.state
        AND NOT (OLD.state = 'withdrawn' AND NEW.state = 'applied'))
    OR (OLD.state = 'filed' AND NEW.state = 'pending'
        AND NOT (OLD.card_state = 'open' AND NEW.card_state = 'none' AND NEW.card_id IS NULL))
BEGIN
    SELECT RAISE(ABORT, 'cannot reopen a settled bot grant proposal or card');
END;
