-- A display projection, not permission state or a second queue. A confirmed marker
-- keeps an unchecked offer hidden until the checked revoke can suppress it instead.
CREATE TABLE fleet_pending_shown_revokes (
    fleet_id TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    target_computer_id TEXT NOT NULL,
    pairing_fingerprint TEXT NOT NULL,
    grant_digest TEXT,
    display_json TEXT,
    expires_at_ms INTEGER,
    pressed_at_ms INTEGER,
    revoke_id TEXT,
    revoke_digest TEXT,
    confirmed_at_ms INTEGER,
    PRIMARY KEY (fleet_id, grant_id, target_computer_id)
);
