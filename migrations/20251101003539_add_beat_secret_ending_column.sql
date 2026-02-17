ALTER TABLE comments
-- Uses smallint and not boolean because the AnyDriver doesn't like boolean
ADD beat_secret_ending SMALLINT NOT NULL DEFAULT 0;