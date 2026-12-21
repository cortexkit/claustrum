ALTER TABLE read_grants ADD COLUMN provenance TEXT NOT NULL DEFAULT 'legacy_unproved'
    CHECK (provenance IN ('card', 'operator', 'built_in_default', 'legacy_unproved'));
ALTER TABLE secret_grants ADD COLUMN provenance TEXT NOT NULL DEFAULT 'legacy_unproved'
    CHECK (provenance IN ('card', 'operator', 'built_in_default', 'legacy_unproved'));
ALTER TABLE secret_flow_grants ADD COLUMN provenance TEXT NOT NULL DEFAULT 'legacy_unproved'
    CHECK (provenance IN ('card', 'operator', 'built_in_default', 'legacy_unproved'));
ALTER TABLE flow_entry_grants ADD COLUMN provenance TEXT NOT NULL DEFAULT 'legacy_unproved'
    CHECK (provenance IN ('card', 'operator', 'built_in_default', 'legacy_unproved'));
ALTER TABLE fleet_accepted_grants ADD COLUMN provenance TEXT NOT NULL DEFAULT 'legacy_unproved'
    CHECK (provenance IN ('card', 'operator', 'built_in_default', 'legacy_unproved'));

-- Keep provenance with retired grants so the archived row retains who installed it.
ALTER TABLE retired_secret_grants ADD COLUMN provenance TEXT NOT NULL DEFAULT 'legacy_unproved'
    CHECK (provenance IN ('card', 'operator', 'built_in_default', 'legacy_unproved'));
ALTER TABLE retired_secret_flow_grants ADD COLUMN provenance TEXT NOT NULL DEFAULT 'legacy_unproved'
    CHECK (provenance IN ('card', 'operator', 'built_in_default', 'legacy_unproved'));
ALTER TABLE retired_flow_entry_grants ADD COLUMN provenance TEXT NOT NULL DEFAULT 'legacy_unproved'
    CHECK (provenance IN ('card', 'operator', 'built_in_default', 'legacy_unproved'));

ALTER TABLE fleet_local_revoke_intents ADD COLUMN kind TEXT NOT NULL DEFAULT 'local'
    CHECK (kind IN ('local', 'reviewed'));
ALTER TABLE fleet_local_revoke_intents ADD COLUMN computers TEXT;
ALTER TABLE fleet_local_revoke_intents ADD COLUMN accepted_record_digest TEXT;
ALTER TABLE fleet_local_revoke_intents ADD COLUMN refusal_cause TEXT
    CHECK (refusal_cause IN ('signer_refused', 'machine_changed', 'fleet_changed'));

-- Update just the new scope column; even a refused row keeps its original rowid
-- and all of the bytes the signer and queue recognize.
UPDATE fleet_local_revoke_intents SET computers = json_array(machine_id) WHERE machine_id IS NOT NULL;
DROP INDEX fleet_local_revoke_intents_open_pair;
CREATE UNIQUE INDEX fleet_local_revoke_intents_open_local_pair
    ON fleet_local_revoke_intents (grant_id, row_key) WHERE kind = 'local' AND state != 'refused';
CREATE UNIQUE INDEX fleet_local_revoke_intents_open_reviewed_pair
    ON fleet_local_revoke_intents (fleet_id, grant_id, row_key) WHERE kind = 'reviewed' AND state != 'refused';
DROP INDEX fleet_local_revoke_intents_open_grant;
CREATE UNIQUE INDEX fleet_local_revoke_intents_open_grant
    ON fleet_local_revoke_intents (fleet_id, grant_id, kind) WHERE row_key IS NULL AND state != 'refused';

CREATE TABLE grant_revoke_applications (
    account TEXT NOT NULL,
    revoke_id TEXT NOT NULL,
    target_module TEXT NOT NULL,
    target_grant_id TEXT NOT NULL,
    requested_at_ms INTEGER NOT NULL,
    reported_granted_at_ms INTEGER,
    reviewed_fleet_id TEXT,
    reviewed_grant_id TEXT,
    reviewed_row_key TEXT,
    device_checked INTEGER NOT NULL DEFAULT 0 CHECK (device_checked IN (0, 1)),
    bound_fleet_id TEXT,
    computers TEXT,
    outcome TEXT CHECK (outcome IN ('revoked', 'kept_regranted', 'not_found', 'check_required')),
    applied_at_ms INTEGER,
    intent_record_id TEXT,
    intent_fleet_id TEXT,
    intent_issued_at_ms INTEGER,
    suppression INTEGER NOT NULL DEFAULT 0 CHECK (suppression IN (0, 1)),
    suppression_fleet_id TEXT,
    fleet_error TEXT CHECK (fleet_error IN (
        'unsupported_targets', 'signer_refused', 'machine_changed', 'fleet_changed', 'recovery_reset'
    )),
    recovery_finalized INTEGER NOT NULL DEFAULT 0 CHECK (recovery_finalized IN (0, 1)),
    PRIMARY KEY (account, revoke_id),
    CHECK ((reviewed_grant_id IS NULL) = (reviewed_row_key IS NULL)),
    CHECK (reviewed_fleet_id IS NULL OR reviewed_grant_id IS NOT NULL),
    CHECK ((outcome IS NULL) = (applied_at_ms IS NULL)),
    CHECK ((intent_record_id IS NULL) = (intent_fleet_id IS NULL)),
    CHECK ((intent_record_id IS NULL) = (intent_issued_at_ms IS NULL)),
    CHECK (suppression = 0 OR reviewed_grant_id IS NOT NULL),
    CHECK (suppression_fleet_id IS NULL OR suppression = 1)
);
CREATE INDEX grant_revoke_applications_marker
    ON grant_revoke_applications (reviewed_grant_id, reviewed_row_key) WHERE suppression = 1;

CREATE TABLE grant_revoke_confirmations (
    account TEXT NOT NULL,
    revoke_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    publish_id TEXT NOT NULL UNIQUE,
    confirmation BLOB NOT NULL,
    PRIMARY KEY (account, revoke_id, generation),
    FOREIGN KEY (account, revoke_id) REFERENCES grant_revoke_applications (account, revoke_id)
);

CREATE TABLE grant_revoke_narrowed_pairs (
    account TEXT NOT NULL,
    revoke_id TEXT NOT NULL,
    fleet_id TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    row_key TEXT NOT NULL,
    PRIMARY KEY (account, revoke_id, fleet_id, grant_id, row_key),
    FOREIGN KEY (account, revoke_id) REFERENCES grant_revoke_applications (account, revoke_id)
);
CREATE INDEX grant_revoke_narrowed_pairs_by_pair
    ON grant_revoke_narrowed_pairs (fleet_id, grant_id, row_key);

CREATE TABLE first_verified_fleet (
    grant_id TEXT NOT NULL,
    row_key TEXT NOT NULL,
    fleet_id TEXT NOT NULL,
    PRIMARY KEY (grant_id, row_key)
);
