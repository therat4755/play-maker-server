CREATE TABLE comments (
    id VARCHAR(36) NOT NULL PRIMARY KEY,
    user_id VARCHAR(255) NOT NULL,
    level_id VARCHAR(255) NOT NULL,
    comment VARCHAR(4096) NOT NULL,
    -- TIMESTAMP has the year 2038 problem
    created_at BIGINT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (level_id) REFERENCES levels(id) ON DELETE CASCADE
);
