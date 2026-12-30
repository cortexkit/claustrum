ALTER TABLE fleet_record_containers ADD COLUMN key_checked INTEGER NOT NULL DEFAULT 0;

CREATE TABLE fleet_waiting_containers (
    container_hash TEXT PRIMARY KEY NOT NULL,
    record_id TEXT NOT NULL,
    record_digest TEXT NOT NULL,
    signer TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    received_at_ms INTEGER NOT NULL
);
CREATE INDEX fleet_waiting_record ON fleet_waiting_containers (record_id, record_digest);
CREATE INDEX fleet_waiting_signer ON fleet_waiting_containers (signer);

CREATE TRIGGER fleet_waiting_record_judged AFTER UPDATE OF phase ON fleet_held_records
WHEN NEW.phase <> 'held'
BEGIN
    DELETE FROM fleet_waiting_containers WHERE container_hash IN (
        SELECT container_hash FROM fleet_record_containers
        WHERE record_id = NEW.record_id AND record_digest = NEW.record_digest);
END;
CREATE TRIGGER fleet_waiting_container_gone AFTER DELETE ON fleet_record_containers
BEGIN
    DELETE FROM fleet_waiting_containers WHERE container_hash = OLD.container_hash;
END;
CREATE TRIGGER fleet_waiting_off_target_gone AFTER DELETE ON fleet_secret_off_target_containers
BEGIN
    DELETE FROM fleet_waiting_containers WHERE container_hash = OLD.container_hash;
END;
