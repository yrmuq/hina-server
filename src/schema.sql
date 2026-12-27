CREATE TABLE IF NOT EXISTS accounts(
 id uuid PRIMARY KEY,
 login text UNIQUE NOT NULL,
 password text NOT NULL,
 secret bytea NOT NULL,
 admin boolean NOT NULL DEFAULT false,
 disabled boolean NOT NULL DEFAULT false,
 last_step bigint NOT NULL DEFAULT 0,
 quota_bytes bigint,
 color text NOT NULL DEFAULT ''
);
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS quota_bytes bigint;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS color text NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS server_settings(
 key text PRIMARY KEY,
 value jsonb NOT NULL,
 updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS recovery_codes(
 id uuid PRIMARY KEY,
 actor uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
 digest text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 used_at timestamptz
);
CREATE INDEX IF NOT EXISTS recovery_codes_actor ON recovery_codes(actor) WHERE used_at IS NULL;

CREATE TABLE IF NOT EXISTS invitations(digest text PRIMARY KEY, expires timestamptz NOT NULL);

CREATE TABLE IF NOT EXISTS sessions(
 digest text PRIMARY KEY,
 actor uuid REFERENCES accounts NOT NULL,
 expires timestamptz,
 kind text NOT NULL,
 scope text,
 writable boolean NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS by_actor ON sessions(actor);
ALTER TABLE sessions ALTER COLUMN expires DROP NOT NULL;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS family uuid;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS issued timestamptz NOT NULL DEFAULT now();
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS label text NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS scopes uuid[];
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS permissions text[];
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS all_projects boolean NOT NULL DEFAULT false;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS last_used_at timestamptz;
CREATE INDEX IF NOT EXISTS session_family ON sessions(family);

CREATE TABLE IF NOT EXISTS device_proofs(
 family uuid PRIMARY KEY,
 actor uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
 proof_key bytea NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS device_proofs_actor ON device_proofs(actor);

CREATE TABLE IF NOT EXISTS refresh_tokens (
 digest text PRIMARY KEY,
 actor uuid REFERENCES accounts NOT NULL,
 family uuid NOT NULL,
 issued timestamptz NOT NULL,
 expires timestamptz NOT NULL,
 used boolean NOT NULL DEFAULT false,
 label text NOT NULL
);
CREATE INDEX IF NOT EXISTS refresh_actor ON refresh_tokens(actor);
CREATE INDEX IF NOT EXISTS refresh_family ON refresh_tokens(family);

CREATE TABLE IF NOT EXISTS projects(
 id uuid PRIMARY KEY,
 owner_id uuid REFERENCES accounts NOT NULL,
 name text NOT NULL,
 icon text NOT NULL,
 parent uuid REFERENCES projects,
 root uuid NOT NULL
);
ALTER TABLE projects ADD COLUMN IF NOT EXISTS color text NOT NULL DEFAULT '';
ALTER TABLE projects ADD COLUMN IF NOT EXISTS description text NOT NULL DEFAULT '';
ALTER TABLE projects ADD COLUMN IF NOT EXISTS sort_order text NOT NULL DEFAULT 'n';
ALTER TABLE projects ADD COLUMN IF NOT EXISTS show_completed boolean NOT NULL DEFAULT false;
ALTER TABLE projects ADD COLUMN IF NOT EXISTS archived boolean NOT NULL DEFAULT false;
ALTER TABLE projects ADD COLUMN IF NOT EXISTS deleted_at timestamptz;
ALTER TABLE projects ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();
CREATE INDEX IF NOT EXISTS projects_owner ON projects(owner_id);
CREATE INDEX IF NOT EXISTS projects_root ON projects(root);

CREATE TABLE IF NOT EXISTS members(
 project uuid REFERENCES projects,
 actor uuid REFERENCES accounts,
 PRIMARY KEY(project,actor)
);
ALTER TABLE members ADD COLUMN IF NOT EXISTS role text NOT NULL DEFAULT 'editor';
ALTER TABLE members ADD COLUMN IF NOT EXISTS color text NOT NULL DEFAULT '';
ALTER TABLE members ADD COLUMN IF NOT EXISTS notify_create boolean NOT NULL DEFAULT true;
ALTER TABLE members ADD COLUMN IF NOT EXISTS notify_edit boolean NOT NULL DEFAULT true;
ALTER TABLE members ADD COLUMN IF NOT EXISTS notify_delete boolean NOT NULL DEFAULT true;
ALTER TABLE members ADD COLUMN IF NOT EXISTS notify_complete boolean NOT NULL DEFAULT true;
ALTER TABLE members ADD COLUMN IF NOT EXISTS notify_comment boolean NOT NULL DEFAULT true;
ALTER TABLE members ADD COLUMN IF NOT EXISTS notify_invite boolean NOT NULL DEFAULT true;

CREATE TABLE IF NOT EXISTS user_preferences(
 actor uuid PRIMARY KEY REFERENCES accounts ON DELETE CASCADE,
 inbox_project uuid REFERENCES projects ON DELETE SET NULL,
 date_project uuid REFERENCES projects ON DELETE SET NULL,
 default_reminder_time text NOT NULL DEFAULT '09:00',
 sort_mode text NOT NULL DEFAULT 'manual',
 extra jsonb NOT NULL DEFAULT '{}',
 rev bigint NOT NULL DEFAULT 1,
 updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tasks(
 id uuid PRIMARY KEY,
 project uuid REFERENCES projects NOT NULL,
 body jsonb NOT NULL,
 rev bigint NOT NULL DEFAULT 1,
 updated timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS due_day date;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS done boolean NOT NULL DEFAULT false;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS deleted_at timestamptz;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS sort_order text NOT NULL DEFAULT 'n';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS tags text[] NOT NULL DEFAULT '{}';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS parent uuid REFERENCES tasks(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS by_project ON tasks(project);
CREATE INDEX IF NOT EXISTS recent_tasks ON tasks(project,updated DESC);
CREATE INDEX IF NOT EXISTS tasks_due_day ON tasks(project,due_day) WHERE deleted_at IS NULL AND NOT done;
CREATE INDEX IF NOT EXISTS tasks_trash_cleanup ON tasks(deleted_at) WHERE deleted_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS tasks_tags_gin ON tasks USING GIN(tags);
CREATE INDEX IF NOT EXISTS tasks_parent ON tasks(parent) WHERE parent IS NOT NULL;

CREATE TABLE IF NOT EXISTS legacy_subtask_backups(
 task uuid PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
 items jsonb NOT NULL
);

CREATE TABLE IF NOT EXISTS receipts(
 actor uuid REFERENCES accounts,
 mutation uuid NOT NULL,
 digest text NOT NULL,
 PRIMARY KEY(actor,mutation)
);

CREATE TABLE IF NOT EXISTS events(
 seq bigserial PRIMARY KEY,
 project uuid REFERENCES projects,
 actor uuid REFERENCES accounts,
 task uuid,
 action text,
 created timestamptz DEFAULT now()
);
CREATE INDEX IF NOT EXISTS recent_events ON events(project,seq DESC);
-- Serialize sequence allocation through commit, including across projects.
CREATE OR REPLACE FUNCTION hina_event_number() RETURNS bigint LANGUAGE plpgsql AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(17840,2);
 RETURN nextval('events_seq_seq');
END $$;
ALTER TABLE events ALTER COLUMN seq SET DEFAULT hina_event_number();
-- A restored database may contain explicit event IDs ahead of its sequence.
DO $$
DECLARE high_water bigint;
BEGIN
 SELECT max(seq) INTO high_water FROM events;
 IF EXISTS (SELECT 1 FROM events_seq_seq WHERE high_water > last_value
            OR (high_water = last_value AND NOT is_called)) THEN
   PERFORM setval('events_seq_seq',high_water,true);
 END IF;
END $$;

CREATE TABLE IF NOT EXISTS images(
 id uuid PRIMARY KEY,
 actor uuid REFERENCES accounts,
 project uuid REFERENCES projects,
 mime text NOT NULL,
 content bytea,
 created timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE images ALTER COLUMN content DROP NOT NULL;
ALTER TABLE images ADD COLUMN IF NOT EXISTS storage_key text;
ALTER TABLE images ADD COLUMN IF NOT EXISTS thumb_key text;
ALTER TABLE images ADD COLUMN IF NOT EXISTS size_bytes bigint NOT NULL DEFAULT 0;
ALTER TABLE images ADD COLUMN IF NOT EXISTS width integer NOT NULL DEFAULT 0;
ALTER TABLE images ADD COLUMN IF NOT EXISTS height integer NOT NULL DEFAULT 0;
ALTER TABLE images ADD COLUMN IF NOT EXISTS sha256 text NOT NULL DEFAULT '';
UPDATE images SET size_bytes = octet_length(content) WHERE size_bytes = 0 AND content IS NOT NULL;
CREATE INDEX IF NOT EXISTS image_project ON images(project);
CREATE INDEX IF NOT EXISTS by_image_owner ON images(actor);

CREATE TABLE IF NOT EXISTS security_events (
 seq bigserial PRIMARY KEY,
 created timestamptz DEFAULT now(),
 actor uuid,
 action text NOT NULL,
 subject uuid
);
CREATE INDEX IF NOT EXISTS audit_time ON security_events(created);

CREATE TABLE IF NOT EXISTS login_limits (
 bucket text PRIMARY KEY,
 started timestamptz NOT NULL,
 attempts integer NOT NULL
);
ALTER TABLE login_limits ADD COLUMN IF NOT EXISTS locked_until timestamptz;

CREATE INDEX IF NOT EXISTS by_membership ON members(actor,project);
CREATE UNIQUE INDEX IF NOT EXISTS single_admin ON accounts(admin) WHERE admin;

-- Retire legacy bearer sessions without a rotation family.
DELETE FROM sessions WHERE family IS NULL AND kind='native';
UPDATE sessions SET family=gen_random_uuid() WHERE family IS NULL AND kind IN ('api','mcp');

-- Per-project counters are transactional. A sequence alone can miss out-of-order commits.
CREATE TABLE IF NOT EXISTS project_clocks(
 project uuid PRIMARY KEY REFERENCES projects,
 version bigint NOT NULL
);
CREATE TABLE IF NOT EXISTS task_changes(
 project uuid REFERENCES projects,
 task uuid NOT NULL,
 version bigint NOT NULL,
 PRIMARY KEY(project,task)
);
CREATE INDEX IF NOT EXISTS changed_since ON task_changes(project,version);

CREATE TABLE IF NOT EXISTS push_devices(
 family uuid PRIMARY KEY,
 actor uuid NOT NULL REFERENCES accounts,
 provider text NOT NULL,
 endpoint bytea NOT NULL,
 changed timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS push_actors ON push_devices(actor);

CREATE TABLE IF NOT EXISTS push_wakes(
 family uuid REFERENCES push_devices ON DELETE CASCADE,
 root uuid REFERENCES projects,
 ticket uuid NOT NULL,
 due timestamptz NOT NULL DEFAULT now(),
 attempts int NOT NULL DEFAULT 0,
 last_error text,
 PRIMARY KEY(family,root)
);
ALTER TABLE push_wakes ADD COLUMN IF NOT EXISTS last_error text;
CREATE INDEX IF NOT EXISTS push_due ON push_wakes(due);

CREATE TABLE IF NOT EXISTS webhooks(
 id uuid PRIMARY KEY,
 actor uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
 name text NOT NULL,
 url text NOT NULL,
 secret_enc bytea NOT NULL,
 project_ids uuid[] NOT NULL DEFAULT '{}',
 events text[] NOT NULL DEFAULT '{}',
 active boolean NOT NULL DEFAULT true,
 created_at timestamptz NOT NULL DEFAULT now(),
 last_status integer,
 last_error text,
 last_triggered_at timestamptz
);
CREATE INDEX IF NOT EXISTS webhooks_actor ON webhooks(actor);

CREATE TABLE IF NOT EXISTS webhook_deliveries(
 id uuid PRIMARY KEY,
 webhook_id uuid NOT NULL REFERENCES webhooks ON DELETE CASCADE,
 event_name text NOT NULL,
 payload jsonb NOT NULL,
 attempts integer NOT NULL DEFAULT 0,
 next_due timestamptz NOT NULL DEFAULT now(),
 last_error text,
 project uuid,
 root uuid,
 created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE webhook_deliveries ADD COLUMN IF NOT EXISTS last_error text;
ALTER TABLE webhook_deliveries ADD COLUMN IF NOT EXISTS project uuid;
ALTER TABLE webhook_deliveries ADD COLUMN IF NOT EXISTS root uuid;
CREATE INDEX IF NOT EXISTS webhook_deliveries_due ON webhook_deliveries(next_due);

-- A missing manifest marks an older series whose generated children cannot be identified safely.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS generated_children uuid[];
ALTER TABLE events ADD COLUMN IF NOT EXISTS recipient uuid REFERENCES accounts ON DELETE CASCADE;

CREATE OR REPLACE FUNCTION hina_task_consistency() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE v bigint;
BEGIN
 IF OLD.parent IS NOT NULL AND NEW.parent IS NULL AND NEW.body->>'parent' IS NOT NULL THEN
   NEW.body := NEW.body - 'parent';
   NEW.rev := OLD.rev + 1;
   NEW.updated := now();
   INSERT INTO project_clocks VALUES(NEW.project,1) ON CONFLICT(project)
     DO UPDATE SET version=project_clocks.version+1 RETURNING version INTO v;
   INSERT INTO task_changes VALUES(NEW.project,NEW.id,v) ON CONFLICT(project,task)
     DO UPDATE SET version=excluded.version;
 END IF;
 NEW.body := jsonb_set(NEW.body,'{rev}',to_jsonb(NEW.rev));
 RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER hina_task_consistency BEFORE UPDATE ON tasks
 FOR EACH ROW EXECUTE FUNCTION hina_task_consistency();
-- Repair links left behind by earlier purges and advertise repairs to existing clients.
WITH repaired AS (
 UPDATE tasks SET body=CASE WHEN parent IS NULL THEN body-'parent' ELSE body END,
   rev=rev+1, updated=now()
 WHERE (parent IS NULL AND body->>'parent' IS NOT NULL)
    OR body->>'rev' IS DISTINCT FROM rev::text
 RETURNING id,project
), clocks AS (
 INSERT INTO project_clocks SELECT DISTINCT project,1 FROM repaired
 ON CONFLICT(project) DO UPDATE SET version=project_clocks.version+1 RETURNING project,version
)
INSERT INTO task_changes SELECT r.project,r.id,c.version FROM repaired r JOIN clocks c USING(project)
 ON CONFLICT(project,task) DO UPDATE SET version=excluded.version;

CREATE TABLE IF NOT EXISTS blob_cleanup(object_key text PRIMARY KEY);
CREATE INDEX IF NOT EXISTS image_references ON tasks USING gin((body->'images') jsonb_path_ops);
CREATE INDEX IF NOT EXISTS image_storage ON images(storage_key);
CREATE INDEX IF NOT EXISTS image_thumbnails ON images(thumb_key);
