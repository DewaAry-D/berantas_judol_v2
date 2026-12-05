-- Migrasi non-destruktif Hackathon 303 (`hackathon303_factory`)
-- Hanya menambah tabel h303_* pada database brantas_judol; tabel `urls` tetap READ ONLY.

-- 1. Tabel klaster operator
CREATE TABLE IF NOT EXISTS h303_clusters (
    id SERIAL PRIMARY KEY,
    seed_domain TEXT UNIQUE NOT NULL,
    tier TEXT NOT NULL DEFAULT 'FACTORY', -- FLAGSHIP | FACTORY
    domain_count INT NOT NULL DEFAULT 1,
    signal_classes TEXT[] NOT NULL DEFAULT '{}',
    unique_signals JSONB NOT NULL DEFAULT '[]'::jsonb,
    passive_exposures JSONB NOT NULL DEFAULT '{}'::jsonb,
    estimated_score REAL NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'DISCOVERED', -- DISCOVERED, COLLECTED, ANALYZED, BUILT, READY_QA, SUBMITTED
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Anggota domain klaster (UNIQUE(domain) mencegah 1 domain masuk 2 klaster / anti-farming)
CREATE TABLE IF NOT EXISTS h303_cluster_domains (
    id SERIAL PRIMARY KEY,
    cluster_id INT NOT NULL REFERENCES h303_clusters(id) ON DELETE CASCADE,
    domain TEXT UNIQUE NOT NULL,
    source_url_id BIGINT,
    http_status INT,
    favicon_mmh3 TEXT,
    tracker_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    san_domains JSONB NOT NULL DEFAULT '[]'::jsonb,
    payment_fingerprints JSONB NOT NULL DEFAULT '[]'::jsonb, -- rekening, ewallet, NMID QRIS
    ns_records JSONB NOT NULL DEFAULT '[]'::jsonb,
    ip_address TEXT,
    asn TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Status submission, R2 artifact keys & guard antrean/update
CREATE TABLE IF NOT EXISTS h303_submissions (
    id SERIAL PRIMARY KEY,
    cluster_id INT UNIQUE NOT NULL REFERENCES h303_clusters(id) ON DELETE CASCADE,
    submission_code TEXT UNIQUE NOT NULL,
    seed_domain TEXT NOT NULL,
    tier TEXT NOT NULL DEFAULT 'FACTORY',
    category_claim TEXT NOT NULL DEFAULT 'judol',
    claims_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    ticket_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    human_qa_passed BOOLEAN NOT NULL DEFAULT FALSE,
    human_qa_notes TEXT,
    r2_pdf_key TEXT,
    r2_raw_prefix TEXT,
    local_dir TEXT,
    status TEXT NOT NULL DEFAULT 'DRAFT', -- DRAFT, READY_QA, QUEUED, SUBMITTED, FAILED
    portal_submission_id TEXT,
    update_count INT NOT NULL DEFAULT 0,
    max_updates INT NOT NULL DEFAULT 5,
    found_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_verified_at TIMESTAMPTZ,
    submitted_at TIMESTAMPTZ,
    next_eligible_submit_at TIMESTAMPTZ,
    last_error TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Checkpoint & resume state per klaster dan stage pipeline
CREATE TABLE IF NOT EXISTS h303_pipeline_runs (
    id SERIAL PRIMARY KEY,
    cluster_id INT REFERENCES h303_clusters(id) ON DELETE CASCADE,
    seed_domain TEXT NOT NULL,
    stage TEXT NOT NULL, -- MINE, COLLECT, ANALYZE, BUILD, VERIFY, SUBMIT
    status TEXT NOT NULL DEFAULT 'PENDING', -- PENDING, RUNNING, DONE, FAILED
    attempt_count INT NOT NULL DEFAULT 0,
    input_hash TEXT,
    error_message TEXT,
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    UNIQUE (seed_domain, stage)
);

CREATE INDEX IF NOT EXISTS idx_h303_clusters_status_score
    ON h303_clusters (status, tier, estimated_score DESC);
CREATE INDEX IF NOT EXISTS idx_h303_submissions_status
    ON h303_submissions (status, tier);
