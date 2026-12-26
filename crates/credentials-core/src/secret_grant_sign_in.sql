-- 1 when the person's yes for "once" or "for a day" also covers pressing the sign-in button of
-- the login's website. The grant names neither its request nor its signed statement, so the
-- answer is kept with the grant. Every grant from before was given on a card that spoke only of
-- using the secret, so it stays 0 for good.
ALTER TABLE secret_grants ADD COLUMN sign_in INTEGER NOT NULL DEFAULT 0
    CHECK (sign_in IN (0, 1));
-- A retired grant keeps every column of its live row.
ALTER TABLE retired_secret_grants ADD COLUMN sign_in INTEGER NOT NULL DEFAULT 0
    CHECK (sign_in IN (0, 1));
