CREATE TABLE agent_moves (
    cut_id TEXT NOT NULL PRIMARY KEY,
    side TEXT NOT NULL CHECK (side IN ('source', 'receiver', 'unknown')),
    step TEXT NOT NULL CHECK (step IN ('preparing', 'prepared', 'exported', 'imported', 'activated', 'aborted', 'released')),
    refs TEXT NOT NULL,
    source_cut_id TEXT,
    operations TEXT NOT NULL,
    export_items TEXT,
    staged_payload BLOB
);
CREATE TABLE agent_move_refs (
    cut_id TEXT NOT NULL REFERENCES agent_moves(cut_id) ON DELETE CASCADE,
    agent_id TEXT NOT NULL,
    app_credential_id TEXT,
    released INTEGER NOT NULL DEFAULT 0 CHECK (released IN (0,1)),
    holder_box TEXT,
    archive TEXT,
    PRIMARY KEY (cut_id, agent_id),
    CHECK (holder_box IS NULL OR archive IS NULL)
);
CREATE INDEX agent_move_refs_agent ON agent_move_refs(agent_id);
CREATE INDEX agent_move_refs_app ON agent_move_refs(app_credential_id) WHERE app_credential_id IS NOT NULL;
CREATE UNIQUE INDEX agent_move_refs_released ON agent_move_refs(agent_id) WHERE released = 1;
