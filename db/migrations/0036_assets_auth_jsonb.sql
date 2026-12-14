-- assets.auth held discovered credentials as a plaintext JSONB[] array.
-- Collapse it to a single JSONB value (a JSON array in clear, or the
-- {"__artex_enc":"enc:v1:..."} sealed envelope once InitSecrets backfills it),
-- so it can join secretColumns like every other secret column. Idempotent:
-- a fresh database already creates auth as JSONB from schema.sql.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'assets' AND column_name = 'auth' AND data_type = 'ARRAY'
    ) THEN
        ALTER TABLE assets
            ALTER COLUMN auth TYPE JSONB
                USING COALESCE(array_to_json(auth), '[]'::json)::jsonb,
            ALTER COLUMN auth SET DEFAULT '[]'::jsonb;
    END IF;
END
$$;
