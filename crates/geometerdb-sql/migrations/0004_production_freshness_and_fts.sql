-- Purpose: PostgreSQL schema upgrade v4 adding tenant freshness index and native PostgreSQL FTS tsvector + GIN index on facts_eavt.
-- Architectural layer: crates/geometerdb-sql (PostgreSQL RLS persistence migration v4).

-- 1. Indexes accelerating per-tenant freshness, incremental multi-replica delta sync,
--    and strictly selective subject-scoped live reads under FORCE ROW LEVEL SECURITY
CREATE INDEX IF NOT EXISTS idx_facts_eavt_tenant_recorded
  ON facts_eavt (tenant_id, recorded_at DESC);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_tenant_superseded
  ON facts_eavt (tenant_id, superseded_at DESC)
  WHERE superseded_at < 9007199254740991;

CREATE INDEX IF NOT EXISTS idx_facts_eavt_tenant_subject_active
  ON facts_eavt (tenant_id, subject_id, valid_from, valid_to)
  WHERE subject_id IS NOT NULL AND erased = FALSE AND superseded_at = 9007199254740991;

-- 2. Native PostgreSQL full-text search vector column on facts_eavt
ALTER TABLE facts_eavt ADD COLUMN IF NOT EXISTS search_tsv tsvector;

-- 3. Idempotent trigger maintaining search_tsv on insert/update and clearing tokens on erasure
CREATE OR REPLACE FUNCTION geometerdb_facts_eavt_tsv_update()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.erased THEN
    NEW.search_tsv := NULL;
  ELSE
    NEW.search_tsv := to_tsvector(
      'simple',
      COALESCE(NEW.entity_id, '') || ' '
        || COALESCE(NEW.predicate, '') || ' '
        || COALESCE(NEW.search_text, '') || ' '
        || COALESCE(NEW.value_json, '')
    );
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_facts_eavt_search_tsv ON facts_eavt;
CREATE TRIGGER trg_facts_eavt_search_tsv
  BEFORE INSERT OR UPDATE ON facts_eavt
  FOR EACH ROW
  EXECUTE FUNCTION geometerdb_facts_eavt_tsv_update();

-- 4. Backfill existing non-erased rows safely (tolerates non-BYPASSRLS owner without tenant GUC)
DO $$
BEGIN
  UPDATE facts_eavt
  SET search_tsv = to_tsvector(
    'simple',
    COALESCE(entity_id, '') || ' '
      || COALESCE(predicate, '') || ' '
      || COALESCE(search_text, '') || ' '
      || COALESCE(value_json, '')
  )
  WHERE erased = FALSE AND search_tsv IS NULL;

  UPDATE facts_eavt
  SET search_tsv = NULL
  WHERE erased = TRUE AND search_tsv IS NOT NULL;
EXCEPTION
  WHEN undefined_object THEN
    NULL;
END $$;

-- 5. Partial GIN index over active non-erased facts only
CREATE INDEX IF NOT EXISTS idx_facts_eavt_search_tsv
  ON facts_eavt USING GIN (search_tsv)
  WHERE erased = FALSE;

-- 6. Ensure non-owner application role can read schema_migrations version state
GRANT SELECT ON schema_migrations TO memory_app;
