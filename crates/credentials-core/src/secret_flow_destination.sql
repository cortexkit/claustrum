-- Older flow grants have no separate destination. They keep the rules and methods
-- already stored for them rather than being narrowed to one target on upgrade.
ALTER TABLE secret_pending_requests ADD COLUMN flow_destination TEXT;
ALTER TABLE secret_flow_grants ADD COLUMN destination TEXT;
ALTER TABLE retired_secret_flow_grants ADD COLUMN destination TEXT;
