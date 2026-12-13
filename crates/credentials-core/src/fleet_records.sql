CREATE TABLE fleet_held_records (
    record_id TEXT NOT NULL,
    record_digest TEXT NOT NULL,
    kind TEXT NOT NULL,
    fleet_id TEXT NOT NULL,
    deliver_until_ms INTEGER,
    phase TEXT NOT NULL CHECK (phase IN ('held', 'final', 'accepted')),
    answer TEXT NOT NULL,
    reported_answer TEXT,
    reported_fleet_id TEXT,
    CHECK (reported_fleet_id IS NULL OR reported_answer IS NOT NULL),
    PRIMARY KEY (record_id, record_digest)
);
CREATE TABLE fleet_record_containers (
    delivery_order INTEGER PRIMARY KEY,
    record_id TEXT NOT NULL,
    record_digest TEXT NOT NULL,
    container_hash TEXT NOT NULL,
    container BLOB NOT NULL,
    UNIQUE (record_id, record_digest, container_hash),
    FOREIGN KEY (record_id, record_digest)
        REFERENCES fleet_held_records(record_id, record_digest) ON DELETE CASCADE
);
CREATE TABLE fleet_accepted_grants (
    grant_id TEXT NOT NULL PRIMARY KEY,
    record_digest TEXT NOT NULL,
    issuer TEXT NOT NULL,
    fleet_id TEXT NOT NULL,
    computers TEXT NOT NULL,
    issued_at_ms INTEGER NOT NULL,
    deliver_until_ms INTEGER NOT NULL,
    expires_at_ms INTEGER,
    replaces TEXT NOT NULL,
    accepted_at_ms INTEGER NOT NULL,
    display_mismatch INTEGER NOT NULL DEFAULT 0 CHECK (display_mismatch IN (0, 1))
);
CREATE INDEX fleet_accepted_grants_fleet ON fleet_accepted_grants(fleet_id);
CREATE TABLE fleet_grant_rows (
    grant_id TEXT NOT NULL REFERENCES fleet_accepted_grants(grant_id) ON DELETE CASCADE,
    row_key TEXT NOT NULL,
    holder TEXT NOT NULL,
    subject TEXT NOT NULL,
    resource TEXT NOT NULL,
    actions TEXT NOT NULL,
    PRIMARY KEY (grant_id, row_key)
);
CREATE TABLE fleet_record_removals (
    revoke_id TEXT NOT NULL PRIMARY KEY,
    record_digest TEXT NOT NULL,
    fleet_id TEXT NOT NULL,
    computers TEXT NOT NULL,
    cancels TEXT NOT NULL,
    issued_at_ms INTEGER NOT NULL,
    signer TEXT NOT NULL
);
CREATE INDEX fleet_record_removals_fleet ON fleet_record_removals(fleet_id);
CREATE TABLE fleet_counted_device_keys (
    fingerprint TEXT NOT NULL PRIMARY KEY,
    public_key BLOB NOT NULL,
    fleet_since_ms INTEGER NOT NULL,
    is_local INTEGER NOT NULL CHECK (is_local IN (0, 1)),
    state TEXT NOT NULL CHECK (state IN ('counting', 'unreconciled', 'not_counting')),
    restored_at_ms INTEGER,
    CHECK ((state = 'unreconciled') = (restored_at_ms IS NOT NULL))
);
CREATE TABLE fleet_approver_key_removals (
    fingerprint TEXT NOT NULL PRIMARY KEY,
    public_key BLOB NOT NULL,
    fleet_since_ms INTEGER NOT NULL,
    removed_at_ms INTEGER NOT NULL
);
CREATE TABLE fleet_peer_key_versions (
    box_id TEXT NOT NULL,
    public_key BLOB NOT NULL,
    first_seen_at_ms INTEGER NOT NULL,
    listed INTEGER NOT NULL CHECK (listed IN (0, 1)),
    PRIMARY KEY (box_id, public_key)
);
CREATE TABLE fleet_desktop_key (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    public_key BLOB NOT NULL
);
