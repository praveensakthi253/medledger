-- MedLedger schema. Two layers of protection:
--  1. Prevention: triggers reject UPDATE, DELETE and TRUNCATE for every role,
--     and the app role only gets INSERT/SELECT.
--  2. Detection: hash chain + signed checkpoints (see src/ledger.ts) catch
--     anyone who gets around layer 1, e.g. a superuser disabling triggers.

CREATE TABLE IF NOT EXISTS ledger_entries (
  seq        BIGINT PRIMARY KEY CHECK (seq >= 1),
  ts         TEXT   NOT NULL,            -- stored as text so the hashed bytes never change
  kind       TEXT   NOT NULL,
  actor      TEXT   NOT NULL,
  subject    TEXT   NOT NULL,
  payload    JSONB  NOT NULL,
  prev_hash  CHAR(64) NOT NULL,
  hash       CHAR(64) NOT NULL UNIQUE
);

CREATE INDEX IF NOT EXISTS ledger_entries_subject_idx ON ledger_entries (subject, seq);
CREATE INDEX IF NOT EXISTS ledger_entries_actor_idx   ON ledger_entries (actor, seq);
-- For data-loss rules: "what did this actor / this subject do in the last N minutes?"
CREATE INDEX IF NOT EXISTS ledger_entries_actor_kind_ts_idx   ON ledger_entries (actor, kind, ts);
CREATE INDEX IF NOT EXISTS ledger_entries_subject_kind_ts_idx ON ledger_entries (subject, kind, ts);

CREATE TABLE IF NOT EXISTS ledger_checkpoints (
  id         BIGSERIAL PRIMARY KEY,
  seq        BIGINT NOT NULL,
  hash       CHAR(64) NOT NULL,
  ts         TEXT NOT NULL,
  key_id     TEXT NOT NULL,
  signature  TEXT NOT NULL
);

CREATE OR REPLACE FUNCTION ledger_reject_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'ledger is append-only: % on % is not allowed', TG_OP, TG_TABLE_NAME
    USING ERRCODE = 'insufficient_privilege';
END;
$$ LANGUAGE plpgsql;

DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['ledger_entries', 'ledger_checkpoints'] LOOP
    EXECUTE format('DROP TRIGGER IF EXISTS %I_no_update_delete ON %I', t, t);
    EXECUTE format('CREATE TRIGGER %I_no_update_delete BEFORE UPDATE OR DELETE ON %I
                    FOR EACH ROW EXECUTE FUNCTION ledger_reject_mutation()', t, t);
    EXECUTE format('DROP TRIGGER IF EXISTS %I_no_truncate ON %I', t, t);
    EXECUTE format('CREATE TRIGGER %I_no_truncate BEFORE TRUNCATE ON %I
                    FOR EACH STATEMENT EXECUTE FUNCTION ledger_reject_mutation()', t, t);
  END LOOP;
END $$;

-- Least-privilege role for the application. Create the login separately:
--   CREATE ROLE medledger_app_login LOGIN PASSWORD '...' IN ROLE medledger_app;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'medledger_app') THEN
    CREATE ROLE medledger_app NOLOGIN;
  END IF;
END $$;

GRANT USAGE ON SCHEMA public TO medledger_app;
REVOKE ALL ON ledger_entries, ledger_checkpoints FROM PUBLIC, medledger_app;
GRANT SELECT, INSERT ON ledger_entries, ledger_checkpoints TO medledger_app;
GRANT USAGE ON SEQUENCE ledger_checkpoints_id_seq TO medledger_app;
