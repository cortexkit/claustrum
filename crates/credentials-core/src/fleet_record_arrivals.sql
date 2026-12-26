-- When each signed grant first arrived here, by this vault's own clock. The delivery window
-- is judged by that moment, however long the vault then has to wait until it can check the
-- grant. A grant that arrived before this computer had an id has a row here and no container.
CREATE TABLE fleet_record_arrivals (
    container_hash TEXT NOT NULL PRIMARY KEY,
    deliver_until_ms INTEGER NOT NULL,
    arrived_at_ms INTEGER NOT NULL
);

-- An arrival counts only until its record is judged for good, and not without its container.
CREATE TRIGGER fleet_record_judged AFTER UPDATE OF phase ON fleet_held_records
WHEN NEW.phase <> 'held'
BEGIN
    DELETE FROM fleet_record_arrivals WHERE container_hash IN (
        SELECT container_hash FROM fleet_record_containers
         WHERE record_id = NEW.record_id AND record_digest = NEW.record_digest);
END;
CREATE TRIGGER fleet_record_container_gone AFTER DELETE ON fleet_record_containers
BEGIN
    DELETE FROM fleet_record_arrivals WHERE container_hash = OLD.container_hash;
END;

-- When Approvals first took a card of this join. The fourteen days count from then. An older
-- vault didn't write this down, so its list counts from its next card.
ALTER TABLE fleet_join ADD COLUMN asked_at_ms INTEGER;
