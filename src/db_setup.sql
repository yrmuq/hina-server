DO $$
BEGIN
    EXECUTE format('CREATE ROLE hina_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
                   current_setting('hina.first_password'));
END $$;
ALTER ROLE hina_app SET statement_timeout='15s';
ALTER ROLE hina_app SET lock_timeout='5s';
ALTER ROLE hina_app SET idle_in_transaction_session_timeout='30s';
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE,CREATE ON SCHEMA public TO hina_app;
