CREATE TABLE IF NOT EXISTS accounts(
 id uuid PRIMARY KEY, login text UNIQUE NOT NULL, password text NOT NULL,
 secret bytea NOT NULL, admin boolean NOT NULL DEFAULT false, disabled boolean NOT NULL DEFAULT false,
 last_step bigint NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS invitations(digest text PRIMARY KEY, expires timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
 digest text PRIMARY KEY, actor uuid REFERENCES accounts NOT NULL,
 expires timestamptz NOT NULL, kind text NOT NULL, scope text, writable boolean NOT NULL DEFAULT false);
CREATE INDEX IF NOT EXISTS by_actor ON sessions(actor);
CREATE TABLE IF NOT EXISTS projects(
 id uuid PRIMARY KEY, owner_id uuid REFERENCES accounts NOT NULL, name text NOT NULL,
 icon text NOT NULL, parent uuid REFERENCES projects, root uuid NOT NULL);
CREATE TABLE IF NOT EXISTS members(project uuid REFERENCES projects, actor uuid REFERENCES accounts,PRIMARY KEY(project,actor));
CREATE TABLE IF NOT EXISTS tasks(
 id uuid PRIMARY KEY, project uuid REFERENCES projects NOT NULL, body jsonb NOT NULL,
 rev bigint NOT NULL DEFAULT 1, updated timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS by_project ON tasks(project);
CREATE TABLE IF NOT EXISTS receipts(actor uuid REFERENCES accounts, mutation uuid NOT NULL, digest text NOT NULL,
 PRIMARY KEY(actor,mutation));
CREATE TABLE IF NOT EXISTS events(seq bigserial PRIMARY KEY, project uuid REFERENCES projects, actor uuid REFERENCES accounts, task uuid, action text, created timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS images(
 id uuid PRIMARY KEY, actor uuid REFERENCES accounts, project uuid REFERENCES projects,
 mime text NOT NULL, content bytea NOT NULL, created timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS image_project ON images(project);

ALTER TABLE sessions ADD COLUMN IF NOT EXISTS family uuid;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS issued timestamptz NOT NULL DEFAULT now();
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS label text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS session_family ON sessions(family);
CREATE TABLE IF NOT EXISTS refresh_tokens (
 digest text PRIMARY KEY, actor uuid REFERENCES accounts NOT NULL, family uuid NOT NULL,
 issued timestamptz NOT NULL, expires timestamptz NOT NULL, used boolean NOT NULL DEFAULT false,
 label text NOT NULL);
CREATE INDEX IF NOT EXISTS refresh_actor ON refresh_tokens(actor);
CREATE INDEX IF NOT EXISTS refresh_family ON refresh_tokens(family);
CREATE TABLE IF NOT EXISTS security_events (
 seq bigserial PRIMARY KEY, created timestamptz DEFAULT now(), actor uuid, action text NOT NULL, subject uuid);
CREATE INDEX IF NOT EXISTS audit_time ON security_events(created);
CREATE TABLE IF NOT EXISTS login_limits (
 bucket text PRIMARY KEY, started timestamptz NOT NULL, attempts integer NOT NULL);
CREATE INDEX IF NOT EXISTS recent_tasks ON tasks(project,updated DESC);
CREATE INDEX IF NOT EXISTS by_membership ON members(actor,project);
CREATE INDEX IF NOT EXISTS by_image_owner ON images(actor);
CREATE INDEX IF NOT EXISTS recent_events ON events(project,seq DESC);
CREATE UNIQUE INDEX IF NOT EXISTS single_admin ON accounts(admin) WHERE admin;
-- Retire legacy bearer sessions without a rotation family.
DELETE FROM sessions WHERE family IS NULL AND kind='native';
UPDATE sessions SET family=gen_random_uuid() WHERE family IS NULL AND kind IN ('api','mcp');
