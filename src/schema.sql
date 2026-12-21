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
