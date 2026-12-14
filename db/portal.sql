-- MedLedger portal schema. Run after db/schema.sql.
--
-- Access rules live in Postgres row-level security, not only in the app. The app
-- runs every request as the restricted role `medledger_portal` with the signed-in
-- user's id in the transaction setting `app.user_id`. Everything else (the user's
-- role, which patients they may see) is looked up from tables, so even a bug in an
-- API route can't return rows the user isn't allowed to see.
--
--   role      patients            visits                   claims
--   doctor    assigned + BG       read/write assigned + BG  -
--   nurse     assigned + BG       read assigned + BG        -
--   billing   all (no phone)      -                         read/write all
--   patient   self                read own                  read own
--   admin     -                   -                         -        (manages assignments, reads audit)
--   BG = break-glass: emergency access with a written reason, 1 hour, always audited.

CREATE TABLE IF NOT EXISTS patients (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  mrn            TEXT UNIQUE NOT NULL,
  full_name      TEXT NOT NULL,
  date_of_birth  DATE NOT NULL,
  phone          TEXT
);

CREATE TABLE IF NOT EXISTS users (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email          TEXT UNIQUE NOT NULL CHECK (email = lower(email)),
  display_name   TEXT NOT NULL,
  role           TEXT NOT NULL CHECK (role IN ('doctor', 'nurse', 'billing', 'patient', 'admin')),
  patient_id     UUID REFERENCES patients(id),
  password_hash  TEXT NOT NULL,
  totp_secret    TEXT,          -- base32 TOTP secret; NULL = 2FA not enrolled. Read only via functions.
  disabled       BOOLEAN NOT NULL DEFAULT false,
  CHECK ((role = 'patient') = (patient_id IS NOT NULL))
);
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret TEXT;

CREATE TABLE IF NOT EXISTS care_assignments (
  user_id     UUID NOT NULL REFERENCES users(id),
  patient_id  UUID NOT NULL REFERENCES patients(id),
  PRIMARY KEY (user_id, patient_id)
);

CREATE TABLE IF NOT EXISTS visits (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_id       UUID NOT NULL REFERENCES patients(id),
  author_id        UUID NOT NULL REFERENCES users(id),
  visit_date       DATE NOT NULL DEFAULT current_date,
  reason           TEXT NOT NULL,
  notes            TEXT NOT NULL DEFAULT '',
  diagnosis_codes  TEXT[] NOT NULL DEFAULT '{}',
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS visits_patient_idx ON visits (patient_id, visit_date DESC);

CREATE TABLE IF NOT EXISTS claims (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_id    UUID NOT NULL REFERENCES patients(id),
  visit_id      UUID REFERENCES visits(id),
  amount_paise  BIGINT NOT NULL CHECK (amount_paise > 0),
  payer         TEXT NOT NULL,
  status        TEXT NOT NULL DEFAULT 'submitted' CHECK (status IN ('submitted', 'approved', 'denied', 'paid')),
  created_by    UUID NOT NULL REFERENCES users(id),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS claims_patient_idx ON claims (patient_id);

CREATE TABLE IF NOT EXISTS break_glass_grants (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     UUID NOT NULL REFERENCES users(id),
  patient_id  UUID NOT NULL REFERENCES patients(id),
  reason      TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS break_glass_lookup_idx ON break_glass_grants (user_id, patient_id, expires_at);

-- Only a SHA-256 of the session token is stored, so a leaked table can't be replayed.
CREATE TABLE IF NOT EXISTS sessions (
  token_hash   TEXT PRIMARY KEY,
  user_id      UUID NOT NULL REFERENCES users(id),
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),  -- for idle timeout
  expires_at   TIMESTAMPTZ NOT NULL                 -- absolute timeout
);
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now();

-- ── Roles ────────────────────────────────────────────────────────────────────
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'medledger_portal') THEN
    CREATE ROLE medledger_portal NOLOGIN;
  END IF;
END $$;
GRANT medledger_app TO medledger_portal;   -- may append to the ledger
GRANT USAGE ON SCHEMA public TO medledger_portal;

-- ── Request context ─────────────────────────────────────────────────────────
-- SECURITY DEFINER functions run as the schema owner, so they can read users and
-- assignments even though the portal role can't. search_path is pinned so a caller
-- can't shadow the tables with their own.

CREATE OR REPLACE FUNCTION app_user_id() RETURNS UUID
LANGUAGE sql STABLE AS $$
  SELECT nullif(current_setting('app.user_id', true), '')::uuid
$$;

CREATE OR REPLACE FUNCTION app_role() RETURNS TEXT
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT role FROM users WHERE id = app_user_id() AND NOT disabled
$$;

CREATE OR REPLACE FUNCTION app_patient_id() RETURNS UUID
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT patient_id FROM users WHERE id = app_user_id() AND NOT disabled AND role = 'patient'
$$;

-- Why the current user may see patient p's clinical record: 'self', 'assigned',
-- 'break_glass', or NULL (no access).
CREATE OR REPLACE FUNCTION access_basis(p UUID) RETURNS TEXT
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT CASE
    WHEN app_role() = 'patient' AND p = app_patient_id() THEN 'self'
    WHEN app_role() IN ('doctor', 'nurse') AND EXISTS (
      SELECT 1 FROM care_assignments a WHERE a.user_id = app_user_id() AND a.patient_id = p) THEN 'assigned'
    WHEN app_role() IN ('doctor', 'nurse') AND EXISTS (
      SELECT 1 FROM break_glass_grants g
      WHERE g.user_id = app_user_id() AND g.patient_id = p AND g.expires_at > now()) THEN 'break_glass'
    ELSE NULL
  END
$$;

-- ── Row-level security ──────────────────────────────────────────────────────
ALTER TABLE patients           ENABLE ROW LEVEL SECURITY;
ALTER TABLE users              ENABLE ROW LEVEL SECURITY;
ALTER TABLE care_assignments   ENABLE ROW LEVEL SECURITY;
ALTER TABLE visits             ENABLE ROW LEVEL SECURITY;
ALTER TABLE claims             ENABLE ROW LEVEL SECURITY;
ALTER TABLE break_glass_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE sessions           ENABLE ROW LEVEL SECURITY;  -- no policies: portal role sees nothing

DROP POLICY IF EXISTS patients_read ON patients;
CREATE POLICY patients_read ON patients FOR SELECT
  USING (access_basis(id) IS NOT NULL OR app_role() = 'billing');

DROP POLICY IF EXISTS users_read ON users;
CREATE POLICY users_read ON users FOR SELECT
  USING (id = app_user_id() OR app_role() = 'admin');

DROP POLICY IF EXISTS assignments_read ON care_assignments;
CREATE POLICY assignments_read ON care_assignments FOR SELECT
  USING (user_id = app_user_id() OR app_role() = 'admin');
DROP POLICY IF EXISTS assignments_insert ON care_assignments;
CREATE POLICY assignments_insert ON care_assignments FOR INSERT
  WITH CHECK (app_role() = 'admin');
DROP POLICY IF EXISTS assignments_delete ON care_assignments;
CREATE POLICY assignments_delete ON care_assignments FOR DELETE
  USING (app_role() = 'admin');

DROP POLICY IF EXISTS visits_read ON visits;
CREATE POLICY visits_read ON visits FOR SELECT
  USING (access_basis(patient_id) IS NOT NULL);
DROP POLICY IF EXISTS visits_insert ON visits;
CREATE POLICY visits_insert ON visits FOR INSERT
  WITH CHECK (app_role() = 'doctor'
              AND access_basis(patient_id) IN ('assigned', 'break_glass')
              AND author_id = app_user_id());

DROP POLICY IF EXISTS claims_read ON claims;
CREATE POLICY claims_read ON claims FOR SELECT
  USING (app_role() = 'billing' OR (app_role() = 'patient' AND patient_id = app_patient_id()));
DROP POLICY IF EXISTS claims_insert ON claims;
CREATE POLICY claims_insert ON claims FOR INSERT
  WITH CHECK (app_role() = 'billing' AND created_by = app_user_id());
DROP POLICY IF EXISTS claims_update ON claims;
CREATE POLICY claims_update ON claims FOR UPDATE
  USING (app_role() = 'billing') WITH CHECK (app_role() = 'billing');

DROP POLICY IF EXISTS break_glass_read ON break_glass_grants;
CREATE POLICY break_glass_read ON break_glass_grants FOR SELECT
  USING (user_id = app_user_id() OR app_role() = 'admin');
-- No INSERT policy: grants are only created through break_glass_open().

-- ── Table privileges (least privilege for the portal role) ──────────────────
REVOKE ALL ON patients, users, care_assignments, visits, claims, break_glass_grants, sessions
  FROM PUBLIC, medledger_portal;
GRANT SELECT ON visits, claims, care_assignments, break_glass_grants TO medledger_portal;
-- Column-level: phone is readable only through patient_phone(), which checks clinical access.
GRANT SELECT (id, mrn, full_name, date_of_birth) ON patients TO medledger_portal;
GRANT SELECT (id, email, display_name, role, patient_id, disabled) ON users TO medledger_portal;  -- never password_hash
GRANT INSERT ON visits, claims TO medledger_portal;
GRANT UPDATE (status, updated_at) ON claims TO medledger_portal;
GRANT INSERT, DELETE ON care_assignments TO medledger_portal;

-- ── Narrow entry points for things the portal role can't do directly ───────
CREATE OR REPLACE FUNCTION auth_lookup(p_email TEXT)
RETURNS TABLE (user_id UUID, password_hash TEXT, totp_secret TEXT)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT id, password_hash, totp_secret FROM users WHERE email = lower(p_email) AND NOT disabled
$$;

-- Enrol or clear the current user's TOTP secret (self only).
CREATE OR REPLACE FUNCTION set_totp_secret(p_secret TEXT)
RETURNS VOID
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  UPDATE users SET totp_secret = p_secret WHERE id = app_user_id()
$$;

-- Read the current user's own TOTP secret (self only), e.g. to verify a disable request.
CREATE OR REPLACE FUNCTION get_totp_secret()
RETURNS TEXT
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT totp_secret FROM users WHERE id = app_user_id()
$$;

CREATE OR REPLACE FUNCTION session_create(p_token_hash TEXT, p_user UUID, p_ttl_seconds INT)
RETURNS VOID
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  INSERT INTO sessions (token_hash, user_id, expires_at)
  VALUES (p_token_hash, p_user, now() + make_interval(secs => least(p_ttl_seconds, 43200)))
$$;

-- Resolves a session if it is within both its absolute expiry and the idle window,
-- and bumps last_seen_at. Idle sessions resolve to no row (treated as signed out).
CREATE OR REPLACE FUNCTION session_resolve(p_token_hash TEXT, p_idle_seconds INT DEFAULT 1800)
RETURNS TABLE (user_id UUID, role TEXT, display_name TEXT, patient_id UUID)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  WITH live AS (
    UPDATE sessions s SET last_seen_at = now()
    FROM users u
    WHERE s.token_hash = p_token_hash AND u.id = s.user_id AND NOT u.disabled
      AND s.expires_at > now()
      AND s.last_seen_at > now() - make_interval(secs => p_idle_seconds)
    RETURNING u.id, u.role, u.display_name, u.patient_id
  )
  SELECT * FROM live
$$;

CREATE OR REPLACE FUNCTION session_delete(p_token_hash TEXT)
RETURNS VOID
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  DELETE FROM sessions WHERE token_hash = p_token_hash
$$;

-- Phone number only for people with clinical access (self, assigned, break-glass), not billing.
CREATE OR REPLACE FUNCTION patient_phone(p UUID) RETURNS TEXT
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT phone FROM patients WHERE id = p AND access_basis(p) IS NOT NULL
$$;

-- Staff display names (for "seen by Dr. X" on visits) without exposing the users table.
CREATE OR REPLACE FUNCTION staff_name(p_user UUID) RETURNS TEXT
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT display_name FROM users WHERE id = p_user AND role <> 'patient'
$$;

-- Emergency access: clinical staff only, a real reason, one hour.
CREATE OR REPLACE FUNCTION break_glass_open(p_mrn TEXT, p_reason TEXT)
RETURNS TABLE (patient_id UUID, expires_at TIMESTAMPTZ)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp AS $$
#variable_conflict use_column
DECLARE
  v_patient UUID;
  v_expires TIMESTAMPTZ := now() + interval '1 hour';
BEGIN
  IF coalesce(app_role(), '') NOT IN ('doctor', 'nurse') THEN
    RAISE EXCEPTION 'break-glass access is for clinical staff only' USING ERRCODE = '42501';
  END IF;
  IF length(trim(coalesce(p_reason, ''))) < 20 THEN
    RAISE EXCEPTION 'reason must be at least 20 characters' USING ERRCODE = '22023';
  END IF;
  SELECT id INTO v_patient FROM patients WHERE mrn = p_mrn;
  IF v_patient IS NULL THEN
    RAISE EXCEPTION 'no patient with that MRN' USING ERRCODE = 'P0002';
  END IF;
  INSERT INTO break_glass_grants (user_id, patient_id, reason, expires_at)
  VALUES (app_user_id(), v_patient, trim(p_reason), v_expires);
  RETURN QUERY SELECT v_patient, v_expires;
END
$$;

REVOKE EXECUTE ON FUNCTION auth_lookup(TEXT), set_totp_secret(TEXT), get_totp_secret(), session_create(TEXT, UUID, INT),
  session_resolve(TEXT, INT), session_delete(TEXT), break_glass_open(TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_lookup(TEXT), set_totp_secret(TEXT), get_totp_secret(), session_create(TEXT, UUID, INT),
  session_resolve(TEXT, INT), session_delete(TEXT), break_glass_open(TEXT, TEXT) TO medledger_portal;
