-- MedLedger Audit Kit — multi-tenant schema.
--
-- Each tenant owns an independent hash chain, identified by `stream`. Within a
-- stream, seq is 1,2,3… and each entry hashes the one before it (the hash input
-- includes the stream, so chains can't be grafted onto each other). This is the
-- generalisation of the single-chain ledger in ../db/schema.sql: one deployment
-- serves many customers, billed by event volume, each cryptographically isolated.
--
-- Prevention (triggers + least privilege) and detection (hash chain + signed
-- checkpoints) are the same two layers as the core ledger.

CREATE TABLE IF NOT EXISTS audit_tenants (
  id            TEXT PRIMARY KEY,                 -- also the stream name
  name          TEXT NOT NULL,
  api_key_hash  TEXT NOT NULL UNIQUE,             -- SHA-256 of the key; the key itself is shown once, never stored
  disabled      BOOLEAN NOT NULL DEFAULT false,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_events (
  stream     TEXT   NOT NULL,
  seq        BIGINT NOT NULL CHECK (seq >= 1),
  ts         TEXT   NOT NULL,
  kind       TEXT   NOT NULL,
  actor      TEXT   NOT NULL,
  subject    TEXT   NOT NULL,
  payload    JSONB  NOT NULL,
  prev_hash  CHAR(64) NOT NULL,
  hash       CHAR(64) NOT NULL,
  PRIMARY KEY (stream, seq),
  UNIQUE (stream, hash)
);
CREATE INDEX IF NOT EXISTS audit_events_lookup_idx ON audit_events (stream, subject, seq);

CREATE TABLE IF NOT EXISTS audit_checkpoints (
  id         BIGSERIAL PRIMARY KEY,
  stream     TEXT NOT NULL,
  seq        BIGINT NOT NULL,
  hash       CHAR(64) NOT NULL,
  ts         TEXT NOT NULL,
  key_id     TEXT NOT NULL,
  signature  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_checkpoints_stream_idx ON audit_checkpoints (stream, id);

-- Append-only: reject any UPDATE/DELETE/TRUNCATE on the event and checkpoint logs.
CREATE OR REPLACE FUNCTION audit_reject_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit log is append-only: % on % is not allowed', TG_OP, TG_TABLE_NAME
    USING ERRCODE = 'insufficient_privilege';
END;
$$ LANGUAGE plpgsql;

DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['audit_events', 'audit_checkpoints'] LOOP
    EXECUTE format('DROP TRIGGER IF EXISTS %I_no_update_delete ON %I', t, t);
    EXECUTE format('CREATE TRIGGER %I_no_update_delete BEFORE UPDATE OR DELETE ON %I
                    FOR EACH ROW EXECUTE FUNCTION audit_reject_mutation()', t, t);
    EXECUTE format('DROP TRIGGER IF EXISTS %I_no_truncate ON %I', t, t);
    EXECUTE format('CREATE TRIGGER %I_no_truncate BEFORE TRUNCATE ON %I
                    FOR EACH STATEMENT EXECUTE FUNCTION audit_reject_mutation()', t, t);
  END LOOP;
END $$;

-- Least-privilege role for the service process: it may read and append, never rewrite.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auditkit_service') THEN
    CREATE ROLE auditkit_service NOLOGIN;
  END IF;
END $$;

GRANT USAGE ON SCHEMA public TO auditkit_service;
REVOKE ALL ON audit_events, audit_checkpoints, audit_tenants FROM PUBLIC, auditkit_service;
GRANT SELECT, INSERT ON audit_events, audit_checkpoints TO auditkit_service;
GRANT SELECT, INSERT, UPDATE ON audit_tenants TO auditkit_service;
GRANT USAGE ON SEQUENCE audit_checkpoints_id_seq TO auditkit_service;
