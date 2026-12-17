CREATE TABLE users (
    id uuid PRIMARY KEY,
    email varchar(254) NOT NULL UNIQUE CHECK (email = lower(email)),
    password_hash varchar(60) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- One family represents one login. Keep consumed hashes to identify replay.
CREATE TABLE refresh_tokens (
    token_hash char(64) PRIMARY KEY,
    family_id uuid NOT NULL,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > issued_at),
    used_at timestamptz,
    revoked_at timestamptz
);
CREATE INDEX refresh_by_user ON refresh_tokens (user_id);
CREATE INDEX refresh_expiry ON refresh_tokens (expires_at);
CREATE UNIQUE INDEX one_active_token_per_family ON refresh_tokens (family_id)
    WHERE used_at IS NULL AND revoked_at IS NULL;

CREATE TABLE login_attempts (
    ip inet NOT NULL,
    attempted_at timestamptz NOT NULL
);
CREATE INDEX attempts_by_ip ON login_attempts (ip, attempted_at);
CREATE INDEX attempts_expiry ON login_attempts (attempted_at);
