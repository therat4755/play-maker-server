ALTER TABLE users
-- Uses smallint and not boolean because the AnyDriver doesn't like boolean
ADD is_expert SMALLINT NOT NULL DEFAULT 0;
