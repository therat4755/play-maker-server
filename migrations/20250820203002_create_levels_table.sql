CREATE TABLE levels (
    id VARCHAR(36) NOT NULL PRIMARY KEY,
    client_level_id VARCHAR(255) NOT NULL UNIQUE,
    user_id VARCHAR(255) NOT NULL,
    title VARCHAR(255) NOT NULL,
    -- TIMESTAMP has the year 2038 problem
    created_at BIGINT NOT NULL,
    level_data_native VARCHAR(524288) NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
