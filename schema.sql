-- ─────────────────────────────────────────────────────────────────────────────
-- Secure Auth System — PostgreSQL Schema
-- Run:  psql -U postgres -d auth_db -f schema.sql
-- ─────────────────────────────────────────────────────────────────────────────

CREATE EXTENSION IF NOT EXISTS "pgcrypto";  -- provides gen_random_uuid()

-- Users table
CREATE TABLE IF NOT EXISTS users (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    username    VARCHAR(50)  UNIQUE NOT NULL,
    email       VARCHAR(255) UNIQUE NOT NULL,
    password    TEXT         NOT NULL,       -- bcrypt hash
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    is_active   BOOLEAN      NOT NULL DEFAULT TRUE,
    last_login  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_users_email    ON users (email);
CREATE INDEX IF NOT EXISTS idx_users_username ON users (username);

-- Automatically update updated_at
CREATE OR REPLACE FUNCTION touch_updated_at()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS users_updated_at ON users;
CREATE TRIGGER users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();


-- Refresh tokens (token rotation)
CREATE TABLE IF NOT EXISTS refresh_tokens (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token       TEXT         UNIQUE NOT NULL,
    expires_at  TIMESTAMPTZ  NOT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    revoked     BOOLEAN      NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_rt_token   ON refresh_tokens (token);
CREATE INDEX IF NOT EXISTS idx_rt_user_id ON refresh_tokens (user_id);

-- Purge expired tokens (call periodically via pg_cron or a cron job)
CREATE OR REPLACE FUNCTION purge_expired_tokens()
RETURNS void LANGUAGE sql AS $$
    DELETE FROM refresh_tokens
    WHERE expires_at < NOW() OR revoked = TRUE;
$$;


-- Login attempt audit log (rate-limiting source of truth)
CREATE TABLE IF NOT EXISTS login_attempts (
    id           UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    email        VARCHAR(255),
    ip_address   VARCHAR(45),
    success      BOOLEAN      NOT NULL,
    attempted_at TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_la_email ON login_attempts (email);
CREATE INDEX IF NOT EXISTS idx_la_ip    ON login_attempts (ip_address);
CREATE INDEX IF NOT EXISTS idx_la_time  ON login_attempts (attempted_at);
