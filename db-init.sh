#!/usr/bin/env bash
# Used on first startup and for an explicit upgrade of an existing volume.
set -euo pipefail
internal=${HINA_INTERNAL_DIR:-/run/hina/internal}
if [[ ${1:-} == prepare ]]; then
    # Prepare the two mount roots only. Never change existing files recursively.
    chown postgres:17840 "$internal"
    chmod 2750 "$internal"
    if [[ ! -L /data && ( $(stat -c %u /data) == 0 || -z $(ls -A /data) ) ]]; then
        chown 17840:17840 /data
    fi
    exit 0
fi
if [[ ${POSTGRES_USER} == hina_app ]]; then
    echo "Choose a PostgreSQL owner other than hina_app." >&2
    exit 1
fi
if [[ -z ${APP_PASSWORD:-} ]]; then
    file="$internal/app-password"
    if [[ ! -e $file ]]; then
        tmp=$(mktemp "$internal/.password.XXXXXX")
        od -An -N32 -tx1 /dev/urandom | tr -d '[:space:]' > "$tmp"
        chmod 0640 "$tmp"
        ln "$tmp" "$file"
        rm "$tmp"
    fi
    [[ -f $file && ! -L $file ]]
    APP_PASSWORD=$(cat "$file")
fi
export APP_PASSWORD
[[ "${APP_PASSWORD:-}" =~ ^[a-f0-9]{64}$ ]]
psql -X --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -v ON_ERROR_STOP=1 <<'SQL'
\getenv app_password APP_PASSWORD
BEGIN;
SELECT 'CREATE ROLE hina_app LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='hina_app') \gexec
ALTER ROLE hina_app WITH NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'app_password';
ALTER ROLE hina_app SET statement_timeout='15s';
ALTER ROLE hina_app SET lock_timeout='5s';
ALTER ROLE hina_app SET idle_in_transaction_session_timeout='30s';
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE,CREATE ON SCHEMA public TO hina_app;
SELECT format('ALTER TABLE public.%I OWNER TO hina_app',tablename)
FROM pg_tables WHERE schemaname='public' AND tableowner=current_user
AND tablename IN (
  'accounts','server_settings','recovery_codes','sessions','device_proofs',
  'refresh_tokens','security_events','login_limits','invitations','members',
  'projects','user_preferences','tasks','receipts','events','images',
  'project_clocks','task_changes','push_devices','push_wakes',
  'webhooks','webhook_deliveries','blob_cleanup'
) \gexec
COMMIT;
SQL
