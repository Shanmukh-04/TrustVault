-- The users table must exist before the migrations that point foreign keys at it
-- (audit log has none by design; documents and shares do). Flyway runs before Hibernate,
-- so on a brand-new database Hibernate has not created it yet. IF NOT EXISTS keeps this
-- harmless on a database where Hibernate already did. Columns mirror the User entity.
CREATE TABLE IF NOT EXISTS users (
    id            BIGINT       NOT NULL AUTO_INCREMENT,
    name          VARCHAR(100) NOT NULL,
    email         VARCHAR(150) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role          VARCHAR(20)  NOT NULL,
    created_at    TIMESTAMP(6)  NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uk_users_email UNIQUE (email)
);
