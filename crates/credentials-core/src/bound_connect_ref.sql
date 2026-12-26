-- An automation's connection keeps its reference when the automation asks for it again after
-- the key is connected. The person then approves the exact key, and the statement they sign
-- names no reference, so the request has it in a column of its own. Requests and grants from
-- before stay as they are: which connection they came from isn't recorded, and a guess could
-- hand out a key that nobody approved for that automation.
ALTER TABLE flow_entry_requests ADD COLUMN bound_connect_ref TEXT
    CHECK (bound_connect_ref IS NULL OR credential_id IS NOT NULL);

-- 1 when the connection had its key at the request. Automations then waits for the approval
-- of a credential, not of a connection, although the grant has a reference in both cases.
ALTER TABLE flow_entry_grants ADD COLUMN bound_at_request INTEGER NOT NULL DEFAULT 0;
-- A retired grant keeps every column of its live row.
ALTER TABLE retired_flow_entry_grants ADD COLUMN bound_at_request INTEGER NOT NULL DEFAULT 0;

-- A copy of the renewal adapter's name in the sealed record, which says whose login it is. The
-- credential id can name another provider. Empty for a record without an adapter. NULL until
-- the vault has opened the record, which it does once after this step.
ALTER TABLE credentials ADD COLUMN refresh_adapter TEXT;
