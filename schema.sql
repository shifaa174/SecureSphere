-- ╔══════════════════════════════════════════════════════════════════════╗
-- ║   SecureSphere – PostgreSQL Schema                                  ║
-- ║   Run: psql -U postgres -d securesphere -f schema.sql              ║
-- ╚══════════════════════════════════════════════════════════════════════╝

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ─── ORGANIZATIONS ─────────────────────────────────────────────────────
CREATE TABLE organizations (
    id          SERIAL PRIMARY KEY,
    name        VARCHAR(200) NOT NULL UNIQUE,
    type        VARCHAR(50)  NOT NULL,
    org_code    VARCHAR(20)  NOT NULL UNIQUE,
    is_active   BOOLEAN DEFAULT TRUE,
    created_at  TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX idx_orgs_code ON organizations(org_code);

-- ─── USERS ──────────────────────────────────────────────────────────────
CREATE TABLE users (
    id               SERIAL PRIMARY KEY,
    org_id           INT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name             VARCHAR(200) NOT NULL,
    email            VARCHAR(255) NOT NULL UNIQUE,
    phone            VARCHAR(30),
    role             VARCHAR(50) NOT NULL DEFAULT 'user',
    password_hash    VARCHAR(255),
    totp_secret      VARCHAR(100),
    is_verified      BOOLEAN DEFAULT FALSE,
    is_active        BOOLEAN DEFAULT TRUE,
    last_login       TIMESTAMPTZ,
    failed_attempts  INT DEFAULT 0,
    locked_until     TIMESTAMPTZ,
    risk_score       FLOAT DEFAULT 0.0,
    created_at       TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX idx_users_email  ON users(email);
CREATE INDEX idx_users_org_id ON users(org_id);
-- Row-Level Security: users can only see their org's data
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
CREATE POLICY user_org_isolation ON users
    USING (org_id = current_setting('app.org_id')::INT);

-- ─── PROJECTS ───────────────────────────────────────────────────────────
CREATE TABLE projects (
    id          SERIAL PRIMARY KEY,
    org_id      INT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name        VARCHAR(200) NOT NULL,
    description TEXT,
    status      VARCHAR(50) DEFAULT 'planning',
    start_date  TIMESTAMPTZ,
    end_date    TIMESTAMPTZ,
    created_by  INT REFERENCES users(id),
    created_at  TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX idx_projects_org ON projects(org_id);

-- ─── SPRINTS ────────────────────────────────────────────────────────────
CREATE TABLE sprints (
    id          SERIAL PRIMARY KEY,
    project_id  INT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name        VARCHAR(100),
    start_date  TIMESTAMPTZ,
    end_date    TIMESTAMPTZ,
    status      VARCHAR(30) DEFAULT 'planning',
    created_at  TIMESTAMPTZ DEFAULT NOW()
);

-- ─── TASKS ──────────────────────────────────────────────────────────────
CREATE TABLE tasks (
    id          SERIAL PRIMARY KEY,
    project_id  INT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    sprint_id   INT REFERENCES sprints(id),
    title       VARCHAR(300) NOT NULL,
    description TEXT,
    status      VARCHAR(50) DEFAULT 'backlog',
    priority    VARCHAR(20) DEFAULT 'medium',
    assigned_to INT REFERENCES users(id),
    created_by  INT REFERENCES users(id),
    created_at  TIMESTAMPTZ DEFAULT NOW(),
    updated_at  TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX idx_tasks_project  ON tasks(project_id);
CREATE INDEX idx_tasks_assigned ON tasks(assigned_to);
CREATE INDEX idx_tasks_status   ON tasks(status);

-- ─── ENCRYPTED FILES (VAULT) ────────────────────────────────────────────
CREATE TABLE files (
    id              SERIAL PRIMARY KEY,
    org_id          INT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    uploaded_by     INT REFERENCES users(id),
    filename        VARCHAR(500) NOT NULL,
    encrypted_data  TEXT NOT NULL,        -- AES-256-GCM, base64
    iv              VARCHAR(100) NOT NULL, -- Initialization vector, base64
    sha256_hash     CHAR(64) NOT NULL,    -- File integrity hash
    file_size       INT,
    is_honeypot     BOOLEAN DEFAULT FALSE,
    created_at      TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX idx_files_org ON files(org_id);

-- ─── ACTIVITY LOGS ──────────────────────────────────────────────────────
CREATE TABLE activity_logs (
    id          SERIAL PRIMARY KEY,
    user_id     INT REFERENCES users(id),
    org_id      INT NOT NULL,
    action      VARCHAR(100) NOT NULL,
    resource    VARCHAR(300),
    ip_address  INET,
    user_agent  VARCHAR(300),
    status      VARCHAR(20) DEFAULT 'success',
    metadata    JSONB DEFAULT '{}',
    timestamp   TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX idx_logs_org       ON activity_logs(org_id);
CREATE INDEX idx_logs_user      ON activity_logs(user_id);
CREATE INDEX idx_logs_timestamp ON activity_logs(timestamp DESC);
CREATE INDEX idx_logs_action    ON activity_logs(action);

-- ─── ALERTS ─────────────────────────────────────────────────────────────
CREATE TABLE alerts (
    id          SERIAL PRIMARY KEY,
    org_id      INT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    message     TEXT NOT NULL,
    severity    VARCHAR(20) DEFAULT 'info',   -- info | low | medium | high | critical
    source      VARCHAR(100),
    is_read     BOOLEAN DEFAULT FALSE,
    created_at  TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX idx_alerts_org      ON alerts(org_id);
CREATE INDEX idx_alerts_severity ON alerts(severity);
CREATE INDEX idx_alerts_unread   ON alerts(org_id, is_read) WHERE is_read = FALSE;

-- ─── OTP STORE ──────────────────────────────────────────────────────────
CREATE TABLE otp_store (
    id         SERIAL PRIMARY KEY,
    email      VARCHAR(255) NOT NULL,
    otp_hash   VARCHAR(255) NOT NULL,
    purpose    VARCHAR(50) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used       BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX idx_otp_email   ON otp_store(email, purpose);
CREATE INDEX idx_otp_expires ON otp_store(expires_at);

-- ─── RISK SCORES ────────────────────────────────────────────────────────
CREATE TABLE risk_scores (
    id         SERIAL PRIMARY KEY,
    user_id    INT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    score      FLOAT DEFAULT 0.0,
    factors    JSONB DEFAULT '{}',
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- ─── BLOCKED IPS ────────────────────────────────────────────────────────
CREATE TABLE blocked_ips (
    id          SERIAL PRIMARY KEY,
    ip_address  INET NOT NULL,
    org_id      INT REFERENCES organizations(id),
    reason      VARCHAR(200),
    blocked_at  TIMESTAMPTZ DEFAULT NOW(),
    expires_at  TIMESTAMPTZ
);
CREATE INDEX idx_blocked_ips ON blocked_ips(ip_address);

-- ─── ENCRYPTION KEYS (KMS) ──────────────────────────────────────────────
CREATE TABLE encryption_keys (
    id          SERIAL PRIMARY KEY,
    org_id      INT NOT NULL REFERENCES organizations(id),
    key_id      UUID DEFAULT uuid_generate_v4() UNIQUE,
    key_data    BYTEA NOT NULL,            -- Encrypted with master key
    algorithm   VARCHAR(50) DEFAULT 'AES-256-GCM',
    is_active   BOOLEAN DEFAULT TRUE,
    created_at  TIMESTAMPTZ DEFAULT NOW(),
    rotated_at  TIMESTAMPTZ,
    expires_at  TIMESTAMPTZ
);

-- ─── MEETINGS ───────────────────────────────────────────────────────────
CREATE TABLE meetings (
    id          SERIAL PRIMARY KEY,
    org_id      INT NOT NULL REFERENCES organizations(id),
    project_id  INT REFERENCES projects(id),
    title       VARCHAR(200) NOT NULL,
    description TEXT,
    start_time  TIMESTAMPTZ NOT NULL,
    end_time    TIMESTAMPTZ,
    created_by  INT REFERENCES users(id),
    attendees   JSONB DEFAULT '[]',   -- Array of user IDs
    created_at  TIMESTAMPTZ DEFAULT NOW()
);

-- ─── SAMPLE DATA ────────────────────────────────────────────────────────
-- Demo organization (password: Admin@123!)
INSERT INTO organizations (name, type, org_code) VALUES
    ('Acme Corporation', 'Company', 'ORG-DEMO1');

INSERT INTO users (org_id, name, email, role, password_hash, totp_secret, is_verified) VALUES
    (1, 'Demo Admin', 'admin@acme.com', 'admin',
     crypt('Admin@123!', gen_salt('bf', 12)),
     'JBSWY3DPEHPK3PXP', TRUE);
