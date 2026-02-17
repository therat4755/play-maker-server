CREATE TABLE users (
    id VARCHAR(36) NOT NULL PRIMARY KEY,
    username VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    login_token VARCHAR(255) NOT NULL UNIQUE,
    -- TIMESTAMP has the year 2038 problem
    created_at BIGINT NOT NULL
);
