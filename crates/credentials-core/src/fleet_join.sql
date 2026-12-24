-- When a computer joins another fleet, every permission signed for the former one stops
-- counting. The vault writes down which of them were in effect at that moment and asks on
-- one card to keep them. Only a row of this list can be asked for.
CREATE TABLE fleet_join (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    fleet_id TEXT NOT NULL,
    joined_at_ms INTEGER NOT NULL,
    -- No card before this time, set when a card ended without an answer.
    next_card_at_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE fleet_join_keep (
    grant_id TEXT NOT NULL,
    row_key TEXT NOT NULL,
    -- The former fleet, which the row's signed record names.
    fleet_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('bot', 'secret')),
    -- A bot row's actions in effect at the join, as [[id, definition_digest], ...].
    actions TEXT NOT NULL CHECK (json_valid(actions) AND json_type(actions) = 'array'),
    -- Said no to, or ended by its owner, since the join. Never asked for again.
    refused INTEGER NOT NULL DEFAULT 0 CHECK (refused IN (0, 1)),
    -- The new record that asks for this row, while a card carries it.
    record_id TEXT,
    PRIMARY KEY (grant_id, row_key)
);
CREATE INDEX fleet_join_keep_record ON fleet_join_keep (record_id);

CREATE TABLE fleet_join_cards (
    card_key TEXT NOT NULL PRIMARY KEY,
    fleet_id TEXT NOT NULL,
    request BLOB NOT NULL,
    deliver_until_ms INTEGER NOT NULL,
    -- `attempted`: sent, but no reply came. `withdrawing`: ended by the vault, and
    -- Approvals may still show it.
    state TEXT NOT NULL CHECK (state IN ('unfiled', 'attempted', 'filed', 'answered',
        'declined', 'expired', 'failed', 'withdrawing', 'withdrawn')),
    card_id TEXT,
    bots INTEGER NOT NULL,
    keys INTEGER NOT NULL,
    -- The state that the log last told about.
    logged_state TEXT NOT NULL DEFAULT 'unfiled'
);
CREATE UNIQUE INDEX fleet_join_cards_one_open ON fleet_join_cards (fleet_id)
    WHERE state IN ('unfiled', 'attempted', 'filed');

-- The records that may arrive as `keep_existing`. Ending a card deletes its records here, so
-- a late approval of it is refused.
CREATE TABLE fleet_join_card_records (
    record_id TEXT NOT NULL PRIMARY KEY,
    record_digest TEXT NOT NULL,
    card_key TEXT NOT NULL REFERENCES fleet_join_cards (card_key) ON DELETE CASCADE
);
