CREATE TABLE secret_program_places (
    place_id TEXT NOT NULL PRIMARY KEY CHECK (length(place_id) = 32 AND place_id NOT GLOB '*[^0-9a-f]*'),
    incarnation TEXT NOT NULL CHECK (length(incarnation) = 32),
    machine_id TEXT NOT NULL CHECK (machine_id != ''),
    path TEXT NOT NULL,
    confirmed_file TEXT NOT NULL,
    confirmed_size INTEGER NOT NULL CHECK (confirmed_size >= 0),
    confirmed_sha256 TEXT NOT NULL CHECK (length(confirmed_sha256) = 64 AND confirmed_sha256 NOT GLOB '*[^0-9a-f]*'),
    confirmed_at_ms INTEGER NOT NULL,
    confirmation_id TEXT NOT NULL CHECK (length(confirmation_id) = 32 AND confirmation_id NOT GLOB '*[^0-9a-f]*'),
    UNIQUE (incarnation, machine_id, path)
);
