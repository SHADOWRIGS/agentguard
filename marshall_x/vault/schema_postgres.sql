-- Marshall X vault on PostgreSQL (>= 13). Run as a DBA, NOT as the application role.
--
--   psql -v ON_ERROR_STOP=1 -f marshall_x/vault/schema_postgres.sql
--
-- Two roles:
--   marshall_x_owner  owns the objects (migrations only; no login for the app)
--   marshall_x_app    the gateway: INSERT + SELECT on the journal, nothing else
-- The journal is append-only three times over: the app role has no UPDATE /
-- DELETE / TRUNCATE privilege, row and statement triggers abort them for every
-- role (owner included, unless it drops the trigger, which an external anchor
-- then exposes), and every insert must chain onto the tenant's last hash,
-- checked under a per-tenant advisory lock so two replicas cannot fork a chain.

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'marshall_x_owner') THEN
    CREATE ROLE marshall_x_owner NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'marshall_x_app') THEN
    CREATE ROLE marshall_x_app LOGIN;
  END IF;
END $$;

CREATE SCHEMA IF NOT EXISTS marshall-x AUTHORIZATION marshall_x_owner;
SET search_path = marshall-x;

CREATE TABLE IF NOT EXISTS vault_entries (
    seq         BIGSERIAL PRIMARY KEY,
    tenant_id   TEXT        NOT NULL CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
    entry_id    TEXT        NOT NULL UNIQUE,
    event_type  TEXT        NOT NULL,
    case_id     TEXT        NOT NULL,
    -- the exact canonical JSON the hash was computed over (jsonb would reorder keys)
    payload     TEXT        NOT NULL,
    payload_jb  JSONB       GENERATED ALWAYS AS (payload::jsonb) STORED,
    ts          TEXT        NOT NULL,
    -- '' only for the first entry of a tenant's chain
    prev_hash   TEXT        NOT NULL CHECK (prev_hash = '' OR prev_hash ~ '^[0-9a-f]{64}$'),
    entry_hash  TEXT        NOT NULL UNIQUE CHECK (entry_hash ~ '^[0-9a-f]{64}$'),
    sig_alg     TEXT        NOT NULL DEFAULT 'ed25519',
    sig_key_id  TEXT        NOT NULL DEFAULT '',
    signature   TEXT        NOT NULL DEFAULT '',
    anchor_ref  TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE vault_entries OWNER TO marshall_x_owner;
CREATE INDEX IF NOT EXISTS idx_vault_tenant_seq ON vault_entries (tenant_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_vault_case ON vault_entries (tenant_id, case_id, seq);
CREATE INDEX IF NOT EXISTS idx_vault_type ON vault_entries (tenant_id, event_type, seq DESC);

-- One-shot claims (one approval resolves a case, one capability token executes).
CREATE TABLE IF NOT EXISTS vault_claims (
    tenant_id  TEXT NOT NULL,
    claim_key  TEXT NOT NULL,
    entry_id   TEXT NOT NULL REFERENCES vault_entries (entry_id),
    PRIMARY KEY (tenant_id, claim_key)
);
ALTER TABLE vault_claims OWNER TO marshall_x_owner;

-- Execution idempotency: one row per (tenant, key); only IN_PROGRESS may move,
-- and only to EXECUTED or FAILED. A crashed IN_PROGRESS stays reserved
-- ("maybe ran, ask a person" beats "ran twice").
CREATE TABLE IF NOT EXISTS idempotency_keys (
    tenant_id       TEXT        NOT NULL,
    idempotency_key TEXT        NOT NULL,
    case_id         TEXT        NOT NULL,
    status          TEXT        NOT NULL CHECK (status IN ('IN_PROGRESS', 'EXECUTED', 'FAILED')),
    result          TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, idempotency_key)
);
ALTER TABLE idempotency_keys OWNER TO marshall_x_owner;

-- --- triggers ---

CREATE OR REPLACE FUNCTION marshall_x.forbid_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'marshall-x: % on % is not allowed (append-only)', TG_OP, TG_TABLE_NAME
    USING ERRCODE = 'insufficient_privilege';
END $$;

CREATE OR REPLACE FUNCTION marshall_x.chain_check() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE head TEXT;
BEGIN
  -- serialize appends per tenant, across connections and replicas
  PERFORM pg_advisory_xact_lock(hashtextextended('marshall-x:' || NEW.tenant_id, 0));
  SELECT entry_hash INTO head FROM marshall_x.vault_entries
   WHERE tenant_id = NEW.tenant_id ORDER BY seq DESC LIMIT 1;
  IF head IS NULL THEN
    IF NEW.prev_hash <> '' THEN
      RAISE EXCEPTION 'marshall-x: first entry of tenant % must start the chain', NEW.tenant_id;
    END IF;
  ELSIF NEW.prev_hash <> head THEN
    RAISE EXCEPTION 'marshall-x: prev_hash does not match the chain head of tenant % (fork or replay)', NEW.tenant_id
      USING ERRCODE = 'serialization_failure';
  END IF;
  RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION marshall_x.idem_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.status <> 'IN_PROGRESS' OR NEW.status NOT IN ('EXECUTED', 'FAILED')
     OR NEW.tenant_id <> OLD.tenant_id OR NEW.idempotency_key <> OLD.idempotency_key
     OR NEW.case_id <> OLD.case_id THEN
    RAISE EXCEPTION 'marshall-x: idempotency key % cannot move from % to %', OLD.idempotency_key, OLD.status, NEW.status;
  END IF;
  NEW.updated_at := now();
  RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS vault_chain ON vault_entries;
CREATE TRIGGER vault_chain BEFORE INSERT ON vault_entries FOR EACH ROW EXECUTE FUNCTION marshall_x.chain_check();
DROP TRIGGER IF EXISTS vault_no_update ON vault_entries;
CREATE TRIGGER vault_no_update BEFORE UPDATE OR DELETE ON vault_entries FOR EACH ROW EXECUTE FUNCTION marshall_x.forbid_change();
DROP TRIGGER IF EXISTS vault_no_truncate ON vault_entries;
CREATE TRIGGER vault_no_truncate BEFORE TRUNCATE ON vault_entries FOR EACH STATEMENT EXECUTE FUNCTION marshall_x.forbid_change();
DROP TRIGGER IF EXISTS claims_no_change ON vault_claims;
CREATE TRIGGER claims_no_change BEFORE UPDATE OR DELETE ON vault_claims FOR EACH ROW EXECUTE FUNCTION marshall_x.forbid_change();
DROP TRIGGER IF EXISTS claims_no_truncate ON vault_claims;
CREATE TRIGGER claims_no_truncate BEFORE TRUNCATE ON vault_claims FOR EACH STATEMENT EXECUTE FUNCTION marshall_x.forbid_change();
DROP TRIGGER IF EXISTS idem_move ON idempotency_keys;
CREATE TRIGGER idem_move BEFORE UPDATE ON idempotency_keys FOR EACH ROW EXECUTE FUNCTION marshall_x.idem_transition();
DROP TRIGGER IF EXISTS idem_no_delete ON idempotency_keys;
CREATE TRIGGER idem_no_delete BEFORE DELETE ON idempotency_keys FOR EACH ROW EXECUTE FUNCTION marshall_x.forbid_change();
DROP TRIGGER IF EXISTS idem_no_truncate ON idempotency_keys;
CREATE TRIGGER idem_no_truncate BEFORE TRUNCATE ON idempotency_keys FOR EACH STATEMENT EXECUTE FUNCTION marshall_x.forbid_change();

ALTER FUNCTION marshall_x.forbid_change() OWNER TO marshall_x_owner;
ALTER FUNCTION marshall_x.chain_check() OWNER TO marshall_x_owner;
ALTER FUNCTION marshall_x.idem_transition() OWNER TO marshall_x_owner;

-- --- privileges: the app may add and read, never change or remove ---

REVOKE ALL ON ALL TABLES IN SCHEMA marshall-x FROM PUBLIC;
REVOKE ALL ON SCHEMA marshall-x FROM PUBLIC;
GRANT USAGE ON SCHEMA marshall-x TO marshall_x_app;
GRANT SELECT, INSERT ON vault_entries, vault_claims TO marshall_x_app;
REVOKE UPDATE, DELETE, TRUNCATE ON vault_entries, vault_claims FROM marshall_x_app;
GRANT SELECT, INSERT ON idempotency_keys TO marshall_x_app;
GRANT UPDATE (status, result, updated_at) ON idempotency_keys TO marshall_x_app;
REVOKE DELETE, TRUNCATE ON idempotency_keys FROM marshall_x_app;
GRANT USAGE ON SEQUENCE vault_entries_seq_seq TO marshall_x_app;
