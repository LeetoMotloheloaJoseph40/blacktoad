-- Test fixture for the PostgreSQL audit. Run with psql as a superuser:
--   psql -v ON_ERROR_STOP=1 -f tests/database/postgres_setup.sql
-- It creates roles bt_readonly, bt_writer and bt_super and the database bt_test
-- with deliberately risky objects so every audit check has something to find.
DROP DATABASE IF EXISTS bt_test;
DO $$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['bt_readonly', 'bt_writer', 'bt_super'] LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('DROP OWNED BY %I', r);
      EXECUTE format('DROP ROLE %I', r);
    END IF;
  END LOOP;
END $$;

CREATE ROLE bt_readonly LOGIN PASSWORD 'readonly_pw';
CREATE ROLE bt_writer   LOGIN PASSWORD 'writer_pw';
CREATE ROLE bt_super    LOGIN SUPERUSER PASSWORD 'super_pw';
CREATE DATABASE bt_test OWNER bt_writer;
\connect bt_test

CREATE TABLE users (id serial PRIMARY KEY, email text, password text, api_token text);
CREATE TABLE audit_log (id serial PRIMARY KEY, message text);
ALTER TABLE users OWNER TO bt_writer;
ALTER TABLE audit_log OWNER TO bt_writer;
GRANT SELECT ON users, audit_log TO bt_readonly;
GRANT INSERT, UPDATE, DELETE ON audit_log TO PUBLIC;
GRANT CREATE ON SCHEMA public TO PUBLIC;

CREATE FUNCTION unsafe_definer() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;
CREATE FUNCTION safe_definer() RETURNS int LANGUAGE sql SECURITY DEFINER
  SET search_path = pg_catalog, public AS $$ SELECT 1 $$;
CREATE FUNCTION purge_table(t text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE format('DELETE FROM %I', t);
END $$;
CREATE FUNCTION purge_concat(t text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE 'DELETE FROM ' || t;
END $$;
CREATE FUNCTION plain_function(x int) RETURNS int LANGUAGE sql AS $$ SELECT x + 1 $$;
