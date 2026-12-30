-- A key vouched for by a paired computer can sign records without being paired
-- as an answering device. Existing keys retain their device periods and generations.
ALTER TABLE fleet_counted_device_keys ADD COLUMN answer_since_ms INTEGER
    CHECK (answer_since_ms IS NULL OR (typeof(answer_since_ms) = 'integer' AND answer_since_ms >= 0));
UPDATE fleet_counted_device_keys SET answer_since_ms = fleet_since_ms;

DROP TRIGGER secret_device_generation_registered;
CREATE TRIGGER secret_device_generation_registered AFTER UPDATE OF answer_since_ms ON fleet_counted_device_keys
WHEN OLD.answer_since_ms IS NOT NULL
 AND (NEW.answer_since_ms IS NULL OR NEW.answer_since_ms > OLD.answer_since_ms)
BEGIN
    UPDATE fleet_counted_device_keys SET registration_generation = registration_generation + 1
        WHERE fingerprint = NEW.fingerprint;
END;
