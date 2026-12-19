-- The permission mode of this vault, not a user or fleet setting.
CREATE TABLE secret_permission_state (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    mode TEXT NOT NULL DEFAULT 'forwarded' CHECK (mode IN ('forwarded', 'fleet'))
);
INSERT INTO secret_permission_state (singleton) VALUES (1);

ALTER TABLE secret_grants ADD COLUMN session_epoch INTEGER
    CHECK (session_epoch IS NULL OR (typeof(session_epoch) = 'integer' AND session_epoch >= 0));
ALTER TABLE secret_grants ADD COLUMN settlement_destination TEXT;

-- Prepared records bind exact signed inputs to the subject and destination reviewed here.
CREATE TABLE secret_prepared_records (
    record_id TEXT NOT NULL PRIMARY KEY,
    record_digest TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    record BLOB NOT NULL,
    payload BLOB NOT NULL,
    deliver_until_ms INTEGER NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    request_id TEXT,
    generation INTEGER,
    incarnation TEXT NOT NULL,
    credential_id TEXT,
    entry_fingerprint BLOB,
    entry_replaced INTEGER CHECK (entry_replaced IN (0, 1)),
    binding_name TEXT NOT NULL,
    destination TEXT NOT NULL CHECK (json_valid(destination) AND json_type(destination) = 'object'),
    resolved_provider TEXT,
    flow_install_id TEXT,
    flow_version INTEGER,
    CHECK ((credential_id IS NULL) = (entry_fingerprint IS NULL)
       AND (credential_id IS NULL) = (entry_replaced IS NULL))
);
CREATE INDEX secret_prepared_records_request ON secret_prepared_records (request_id);
CREATE UNIQUE INDEX secret_prepared_records_active_binding
    ON secret_prepared_records (flow_install_id, binding_name)
    WHERE active = 1 AND flow_install_id IS NOT NULL;

-- Cancelled preparations cannot become active again when a container arrives later.
CREATE TABLE secret_prepared_cancellations (
    record_id TEXT NOT NULL PRIMARY KEY,
    cancelled_at_ms INTEGER NOT NULL
);

-- A decline suppresses preparations for the same agent and secret incarnation across generations.
CREATE TABLE secret_decline_cooldowns (
    computer_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    secret_name TEXT NOT NULL,
    incarnation TEXT NOT NULL,
    until_ms INTEGER NOT NULL,
    PRIMARY KEY (computer_id, agent_id, secret_name, incarnation)
);

-- The newest verified head stamp for each owner and scope survives a restart.
CREATE TABLE secret_head_stamps (
    owner TEXT NOT NULL,
    scope_ref TEXT NOT NULL,
    highest_epoch INTEGER NOT NULL CHECK (typeof(highest_epoch) = 'integer' AND highest_epoch >= 0),
    agent_id TEXT,
    PRIMARY KEY (owner, scope_ref)
);

-- A filed statement and its review context outlive cleanup of the live pending request.
CREATE TABLE secret_filed_requests (
    request_id TEXT NOT NULL PRIMARY KEY,
    statement_bytes BLOB NOT NULL,
    statement_sha256 TEXT NOT NULL,
    request_expires_at_ms INTEGER NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('forwarded', 'fleet')),
    filing_destination TEXT
);

-- The registration generation of each device eligible to answer at filing time.
CREATE TABLE secret_filed_request_generations (
    request_id TEXT NOT NULL REFERENCES secret_filed_requests(request_id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    registration_generation INTEGER NOT NULL
        CHECK (typeof(registration_generation) = 'integer' AND registration_generation >= 0),
    PRIMARY KEY (request_id, fingerprint)
);

-- Each head's logical request advances independently of its open cards.
CREATE TABLE secret_agent_card_generations (
    computer_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    secret_name TEXT NOT NULL,
    incarnation TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (typeof(generation) = 'integer' AND generation > 0),
    PRIMARY KEY (computer_id, agent_id, secret_name, incarnation)
);

-- Keep the original request body through uncertain sends and stale-card withdrawal.
CREATE TABLE secret_agent_cards (
    request_id TEXT PRIMARY KEY NOT NULL REFERENCES secret_filed_requests(request_id),
    fleet_id TEXT NOT NULL,
    computer_id TEXT NOT NULL,
    head_agent_id TEXT,
    secret_name TEXT NOT NULL,
    incarnation TEXT NOT NULL,
    asking_owner TEXT NOT NULL,
    asking_kind TEXT NOT NULL,
    asking_ref TEXT NOT NULL,
    asking_epoch INTEGER NOT NULL,
    coverage TEXT NOT NULL,
    request_body BLOB NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    local_program INTEGER NOT NULL CHECK (local_program IN (0, 1)),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    attempts INTEGER NOT NULL DEFAULT 0,
    recovery_attempted INTEGER NOT NULL DEFAULT 0 CHECK (recovery_attempted IN (0, 1)),
    card_id TEXT,
    settled_card_id TEXT,
    answer_until_ms INTEGER,
    retry_feed_owed INTEGER NOT NULL DEFAULT 0 CHECK (retry_feed_owed IN (0, 1))
);
CREATE INDEX secret_agent_cards_subject ON secret_agent_cards (secret_name, incarnation, active);
CREATE INDEX secret_agent_cards_asker ON secret_agent_cards (asking_owner, asking_ref, asking_kind, asking_epoch);

CREATE TABLE secret_agent_card_withdrawals (
    card_id TEXT PRIMARY KEY NOT NULL,
    request_id TEXT NOT NULL REFERENCES secret_agent_cards(request_id)
);

-- Closing one request disables its alternatives, even if a signed record is waiting for verification.
CREATE TRIGGER secret_agent_card_closed AFTER UPDATE OF active ON secret_agent_cards
WHEN OLD.active = 1 AND NEW.active = 0
BEGIN
    UPDATE secret_prepared_records SET active = 0 WHERE request_id = OLD.request_id;
    UPDATE secret_pending_requests SET consumed = 1 WHERE request_id = OLD.request_id;
END;

-- A destination edit ends the affected cards and local grants, even if the edit is reverted.
CREATE TRIGGER secret_agent_card_destination_changed AFTER UPDATE ON agent_secrets
WHEN OLD.incarnation IS NOT NEW.incarnation OR OLD.kind IS NOT NEW.kind
    OR OLD.host IS NOT NEW.host OR OLD.path_prefix IS NOT NEW.path_prefix
    OR OLD.location IS NOT NEW.location OR OLD.origin IS NOT NEW.origin
    OR OLD.scope_json IS NOT NEW.scope_json OR OLD.state IS NOT NEW.state
BEGIN
    UPDATE secret_agent_cards SET active = 0
        WHERE secret_name = OLD.name AND incarnation = OLD.incarnation AND active = 1;
    DELETE FROM secret_grants WHERE secret_name = OLD.name AND incarnation = OLD.incarnation
        AND settlement_destination IS NOT NULL;
END;

-- Sync can replace a destination by deleting the old row and creating a new incarnation.
CREATE TRIGGER secret_agent_card_subject_deleted AFTER DELETE ON agent_secrets
BEGIN
    UPDATE secret_agent_cards SET active = 0
        WHERE secret_name = OLD.name AND incarnation = OLD.incarnation AND active = 1;
END;

-- A newer verified head stamp invalidates older cards even if the new use never reaches filing.
CREATE TRIGGER secret_agent_card_head_epoch_changed AFTER UPDATE OF highest_epoch ON secret_head_stamps
WHEN NEW.highest_epoch > OLD.highest_epoch
BEGIN
    UPDATE secret_agent_cards SET active = 0
        WHERE asking_owner = NEW.owner AND asking_ref = NEW.scope_ref
            AND asking_epoch < NEW.highest_epoch AND asking_kind = 'head' AND active = 1;
END;

-- A committed card answer waits here without granting authority until verified.
CREATE TABLE secret_pending_answers (
    card_id TEXT NOT NULL PRIMARY KEY,
    request_id TEXT,
    answered_choice_id TEXT NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    container BLOB,
    container_hash TEXT,
    envelope BLOB,
    signature BLOB,
    CHECK ((container IS NOT NULL AND container_hash IS NOT NULL AND envelope IS NULL AND signature IS NULL)
        OR (container IS NULL AND container_hash IS NULL AND envelope IS NOT NULL AND signature IS NOT NULL))
);

-- Each accepted row retains the reviewed destination and subject incarnation for use checks.
CREATE TABLE fleet_secret_grant_use (
    grant_id TEXT NOT NULL,
    row_key TEXT NOT NULL,
    destination TEXT NOT NULL,
    methods TEXT,
    incarnation TEXT NOT NULL,
    credential_id TEXT,
    entry_fingerprint BLOB,
    entry_replaced INTEGER CHECK (entry_replaced IN (0, 1)),
    binding_name TEXT NOT NULL,
    resolved_provider TEXT,
    first_released INTEGER NOT NULL DEFAULT 0 CHECK (first_released IN (0, 1)),
    last_use_ms INTEGER,
    destination_changed INTEGER NOT NULL DEFAULT 0 CHECK (destination_changed IN (0, 1)),
    CHECK ((credential_id IS NULL) = (entry_fingerprint IS NULL)
       AND (credential_id IS NULL) = (entry_replaced IS NULL)),
    PRIMARY KEY (grant_id, row_key),
    FOREIGN KEY (grant_id, row_key) REFERENCES fleet_grant_rows(grant_id, row_key) ON DELETE CASCADE
);

-- Verified copies for other computers are kept apart from grants that can authorize use here.
CREATE TABLE fleet_secret_inert_copies (
    fleet_id TEXT NOT NULL,
    target_computer_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    record_digest TEXT NOT NULL,
    record BLOB NOT NULL,
    payload BLOB NOT NULL,
    PRIMARY KEY (fleet_id, target_computer_id, record_id, record_digest)
);

-- Off-target containers that cannot be verified yet are retried individually without a deadline.
CREATE TABLE fleet_secret_off_target_containers (
    fleet_id TEXT NOT NULL,
    container_hash TEXT NOT NULL,
    container BLOB NOT NULL,
    PRIMARY KEY (fleet_id, container_hash)
);

-- Verified off-target revokes stay available even when no stored copy yet matches them.
CREATE TABLE fleet_secret_off_target_revokes (
    fleet_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    record_digest TEXT NOT NULL,
    record BLOB NOT NULL,
    PRIMARY KEY (fleet_id, record_id, record_digest)
);

-- Queued off-target removals narrow the local copy until the exact signed revoke returns.
CREATE TABLE fleet_secret_off_target_removal_intents (
    fleet_id TEXT NOT NULL,
    target_computer_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    record_digest TEXT NOT NULL,
    record BLOB NOT NULL,
    grant_id TEXT NOT NULL,
    row_key TEXT,
    completed_at_ms INTEGER,
    PRIMARY KEY (fleet_id, record_id)
);
CREATE INDEX fleet_secret_off_target_intents_grant
    ON fleet_secret_off_target_removal_intents (fleet_id, target_computer_id, grant_id);

-- The existing local revoke queue accepts a NULL row key for a whole-grant intent.
CREATE TABLE fleet_local_revoke_intents_v77 (
    record_id TEXT NOT NULL PRIMARY KEY,
    grant_id TEXT NOT NULL,
    row_key TEXT,
    fleet_id TEXT NOT NULL,
    machine_id TEXT,
    issued_at_ms INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('unbuilt', 'unsent', 'accepted', 'signed', 'refused')),
    record BLOB,
    record_digest TEXT,
    CHECK ((record IS NULL) = (record_digest IS NULL)),
    CHECK (state != 'unbuilt' OR (machine_id IS NULL AND record IS NULL)),
    CHECK (state IN ('unbuilt', 'refused') OR machine_id IS NOT NULL),
    CHECK (state NOT IN ('unsent', 'accepted', 'signed') OR record IS NOT NULL)
);
-- The local revoke queue compares rowids to identify a refused intent's newer replacement.
INSERT INTO fleet_local_revoke_intents_v77
    (rowid, record_id, grant_id, row_key, fleet_id, machine_id, issued_at_ms, state, record, record_digest)
    SELECT rowid, record_id, grant_id, row_key, fleet_id, machine_id, issued_at_ms, state, record, record_digest
    FROM fleet_local_revoke_intents;
DROP TABLE fleet_local_revoke_intents;
ALTER TABLE fleet_local_revoke_intents_v77 RENAME TO fleet_local_revoke_intents;
CREATE UNIQUE INDEX fleet_local_revoke_intents_open_pair
    ON fleet_local_revoke_intents (grant_id, row_key) WHERE state != 'refused';
CREATE UNIQUE INDEX fleet_local_revoke_intents_open_grant
    ON fleet_local_revoke_intents (fleet_id, grant_id) WHERE row_key IS NULL AND state != 'refused';
CREATE INDEX fleet_local_revoke_intents_fleet ON fleet_local_revoke_intents (fleet_id);

-- Each caught-up receipt is ordered so the switch can distinguish receipts before and after commit.
CREATE TABLE fleet_records_caught_up_receipts (
    receipt_id INTEGER PRIMARY KEY,
    fleet_id TEXT NOT NULL,
    through_revision TEXT NOT NULL,
    received_at_ms INTEGER NOT NULL
);
CREATE INDEX fleet_records_caught_up_receipts_fleet
    ON fleet_records_caught_up_receipts (fleet_id, receipt_id);

-- A switch run records the reviewed inventory and resumes card filing and catch-up after a crash.
CREATE TABLE secret_switch_runs (
    run_id TEXT NOT NULL PRIMARY KEY,
    role TEXT NOT NULL CHECK (role IN ('single', 'home', 'remote')),
    inventory_baseline BLOB NOT NULL,
    card_request BLOB,
    card_id TEXT,
    card_filing_state TEXT,
    committed_at_ms INTEGER,
    catch_up_after_receipt_id INTEGER,
    caught_up_receipt_id INTEGER
);

-- The switch compares each prepared record id and digest against the reviewed baseline.
CREATE TABLE secret_switch_run_records (
    run_id TEXT NOT NULL REFERENCES secret_switch_runs(run_id) ON DELETE CASCADE,
    record_id TEXT NOT NULL,
    record_digest TEXT NOT NULL,
    PRIMARY KEY (run_id, record_id)
);

ALTER TABLE fleet_counted_device_keys ADD COLUMN registration_generation INTEGER NOT NULL DEFAULT 0
    CHECK (typeof(registration_generation) = 'integer' AND registration_generation >= 0);

-- An answer is valid only for the device's pairing period at filing. A repeated observation
-- does not start a new period; a recorded removal or a later registration does.
CREATE TRIGGER secret_device_generation_removed AFTER INSERT ON fleet_approver_key_removals
BEGIN
    UPDATE fleet_counted_device_keys SET registration_generation = registration_generation + 1
        WHERE fingerprint = NEW.fingerprint;
END;

CREATE TRIGGER secret_device_generation_removed_again AFTER UPDATE ON fleet_approver_key_removals
WHEN NEW.removed_at_ms > OLD.removed_at_ms OR NEW.fleet_since_ms > OLD.fleet_since_ms
BEGIN
    UPDATE fleet_counted_device_keys SET registration_generation = registration_generation + 1
        WHERE fingerprint = NEW.fingerprint;
END;

CREATE TRIGGER secret_device_generation_registered AFTER UPDATE OF fleet_since_ms ON fleet_counted_device_keys
WHEN NEW.fleet_since_ms > OLD.fleet_since_ms
BEGIN
    UPDATE fleet_counted_device_keys SET registration_generation = registration_generation + 1
        WHERE fingerprint = NEW.fingerprint;
END;

-- Retired agent and program grants remain recoverable without appearing in live queries.
CREATE TABLE retired_secret_grants (
    grant_id TEXT PRIMARY KEY,
    secret_name TEXT NOT NULL,
    incarnation TEXT NOT NULL,
    scope_owner TEXT NOT NULL,
    scope_kind TEXT NOT NULL,
    scope_ref TEXT NOT NULL,
    coverage TEXT NOT NULL CHECK (coverage IN ('scope', 'agent_and_workers')),
    duration TEXT NOT NULL CHECK (duration IN ('once', 'hour', 'session', 'permanent')),
    expires_at_ms INTEGER NOT NULL,
    granted_at_ms INTEGER NOT NULL,
    envelope_sha256 TEXT NOT NULL,
    agent_id TEXT,
    card_ref TEXT,
    first_released INTEGER NOT NULL DEFAULT 0 CHECK (first_released IN (0, 1)),
    last_use_ms INTEGER,
    asking_member_id TEXT NOT NULL DEFAULT '',
    local_use TEXT,
    session_epoch INTEGER
        CHECK (session_epoch IS NULL OR (typeof(session_epoch) = 'integer' AND session_epoch >= 0)),
    settlement_destination TEXT,
    retired_at_ms INTEGER NOT NULL
);

-- Retired name-only flow grants are kept apart from grants a flow can use.
CREATE TABLE retired_secret_flow_grants (
    grant_id TEXT PRIMARY KEY,
    secret_name TEXT NOT NULL,
    incarnation TEXT NOT NULL,
    flow_id TEXT NOT NULL,
    flow_version INTEGER NOT NULL CHECK (typeof(flow_version) = 'integer' AND flow_version BETWEEN 1 AND 9007199254740991),
    flow_code_hash TEXT NOT NULL,
    flow_install_id TEXT NOT NULL,
    methods TEXT,
    granted_at_ms INTEGER NOT NULL,
    envelope_sha256 TEXT NOT NULL,
    card_ref TEXT,
    first_released INTEGER NOT NULL DEFAULT 0 CHECK (first_released IN (0, 1)),
    last_use_ms INTEGER,
    asking_member_id TEXT NOT NULL DEFAULT '',
    retired_at_ms INTEGER NOT NULL
);

-- Retired saved-key grants do not take part in the live flow binding's uniqueness checks.
CREATE TABLE retired_flow_entry_grants (
    grant_id TEXT NOT NULL PRIMARY KEY,
    provider TEXT NOT NULL,
    name TEXT NOT NULL,
    flow_id TEXT NOT NULL,
    flow_version INTEGER NOT NULL,
    flow_code_hash TEXT NOT NULL,
    flow_install_id TEXT NOT NULL,
    connect_ref TEXT,
    credential_id TEXT,
    incarnation TEXT,
    fingerprint BLOB,
    replaced INTEGER NOT NULL DEFAULT 0,
    host TEXT NOT NULL,
    location TEXT NOT NULL,
    path_prefix TEXT NOT NULL,
    methods TEXT NOT NULL,
    granted_at_ms INTEGER NOT NULL,
    envelope_sha256 TEXT NOT NULL,
    card_ref TEXT,
    first_released INTEGER NOT NULL DEFAULT 0,
    last_use_ms INTEGER,
    retired_at_ms INTEGER NOT NULL,
    CHECK ((credential_id IS NULL) = (incarnation IS NULL) AND (credential_id IS NULL) = (fingerprint IS NULL)),
    CHECK (connect_ref IS NOT NULL OR credential_id IS NOT NULL)
);
