-- Global AI Incident Census (GAIIC) schema v0.1 (SQLite; portable to PostgreSQL).
-- Layering: sources -> immutable source_records -> claims -> canonical records,
-- with explicit, reviewable links and append-only revision history.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_version (
    version TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

-- Dataset / publisher registry, including licensing and access status.
CREATE TABLE IF NOT EXISTS source (
    source_id TEXT PRIMARY KEY,                 -- e.g. 'mitre-atlas'
    name TEXT NOT NULL,
    publisher TEXT,
    homepage TEXT,
    distribution_url TEXT,
    licence TEXT,                               -- SPDX id or 'unknown'
    licence_evidence TEXT,                      -- where the licence was read
    redistribution TEXT NOT NULL CHECK (redistribution IN ('permitted','attribution_required','restricted','unknown')),
    access_status TEXT NOT NULL CHECK (access_status IN ('acquired','blocked_network','not_found','not_attempted','manual_only','rejected')),
    access_note TEXT,
    existence_verified INTEGER NOT NULL DEFAULT 0 CHECK (existence_verified IN (0,1)),
    source_kind TEXT NOT NULL CHECK (source_kind IN ('incident_database','vulnerability_database','threat_knowledge_base','government','provider_report','research','news','manual_review'))
);

-- One acquisition of a dataset: reproducible manifest entry.
CREATE TABLE IF NOT EXISTS acquisition (
    acquisition_id INTEGER PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES source(source_id),
    retrieved_at TEXT NOT NULL,
    upstream_revision TEXT,                     -- e.g. git commit
    artifact_sha256 TEXT,
    record_count INTEGER NOT NULL,
    adapter TEXT NOT NULL,
    adapter_version TEXT NOT NULL
);

-- Raw records exactly as received. Never updated or deleted.
CREATE TABLE IF NOT EXISTS source_record (
    record_pk INTEGER PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES source(source_id),
    acquisition_id INTEGER NOT NULL REFERENCES acquisition(acquisition_id),
    external_id TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    original_language TEXT,
    UNIQUE (source_id, external_id, content_sha256)
);
CREATE TRIGGER IF NOT EXISTS source_record_no_update BEFORE UPDATE ON source_record
BEGIN SELECT RAISE(ABORT, 'source_record is immutable'); END;
CREATE TRIGGER IF NOT EXISTS source_record_no_delete BEFORE DELETE ON source_record
BEGIN SELECT RAISE(ABORT, 'source_record is immutable'); END;

-- References (URLs) cited by a source record: evidence and dedup signal.
CREATE TABLE IF NOT EXISTS record_reference (
    record_pk INTEGER NOT NULL REFERENCES source_record(record_pk),
    url TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    label TEXT,
    PRIMARY KEY (record_pk, normalized_url)
);

-- Canonical census entries.
CREATE TABLE IF NOT EXISTS canonical_record (
    gaiic_id TEXT PRIMARY KEY,                  -- GAIIC-<class-code>-<n>
    title TEXT NOT NULL,
    summary TEXT,
    record_class TEXT NOT NULL CHECK (record_class IN (
        'incident','near_miss','hazard','vulnerability','lab_demonstration',
        'red_team_exercise','threat_intelligence','regulatory_development','allegation')),
    verification_status TEXT NOT NULL CHECK (verification_status IN (
        'confirmed','probable','unverified','disputed','retracted')),
    evidence_grade TEXT NOT NULL CHECK (evidence_grade IN ('A','B','C','D','U')),
    human_directed TEXT NOT NULL DEFAULT 'unknown' CHECK (human_directed IN ('yes','no','mixed','unknown')),
    autonomy TEXT NOT NULL DEFAULT 'unknown' CHECK (autonomy IN ('none','assistive','partial','high','unknown')),
    occurred_start TEXT,
    occurred_end TEXT,
    date_precision TEXT CHECK (date_precision IN ('day','month','year','unknown')),
    disclosed_date TEXT,
    location_confidence TEXT NOT NULL DEFAULT 'unknown' CHECK (location_confidence IN ('verified','text_mention','unknown')),
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL
);

-- Links canonical records to the raw records they rest on. Merges add links;
-- they never delete source records.
CREATE TABLE IF NOT EXISTS canonical_source (
    gaiic_id TEXT NOT NULL REFERENCES canonical_record(gaiic_id),
    record_pk INTEGER NOT NULL REFERENCES source_record(record_pk),
    link_role TEXT NOT NULL CHECK (link_role IN ('primary','corroborating','duplicate','crosswalk')),
    method TEXT NOT NULL,                       -- e.g. 'adapter', 'url_match', 'reviewer'
    score REAL,
    PRIMARY KEY (gaiic_id, record_pk)
);

-- Individual factual claims with their evidence.
CREATE TABLE IF NOT EXISTS claim (
    claim_id INTEGER PRIMARY KEY,
    gaiic_id TEXT NOT NULL REFERENCES canonical_record(gaiic_id),
    field TEXT NOT NULL,
    value TEXT NOT NULL,
    evidence_url TEXT,
    record_pk INTEGER REFERENCES source_record(record_pk),
    evidence_grade TEXT NOT NULL CHECK (evidence_grade IN ('A','B','C','D','U')),
    status TEXT NOT NULL DEFAULT 'asserted' CHECK (status IN ('asserted','corroborated','disputed','corrected')),
    note TEXT
);

-- Entities and their roles. Hosting/infrastructure is never treated as operator.
CREATE TABLE IF NOT EXISTS entity (
    entity_id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('organisation','model','system','person_role','group','unknown')),
    UNIQUE (name, kind)
);
CREATE TABLE IF NOT EXISTS record_entity (
    gaiic_id TEXT NOT NULL REFERENCES canonical_record(gaiic_id),
    entity_id INTEGER NOT NULL REFERENCES entity(entity_id),
    role TEXT NOT NULL CHECK (role IN ('developer','deployer','operator','infrastructure_provider','actor','target','affected','reporter','artifact')),
    confidence TEXT NOT NULL CHECK (confidence IN ('stated_by_source','inferred','disputed')),
    PRIMARY KEY (gaiic_id, entity_id, role)
);

-- Jurisdictions (UN members, observers, other ISO territories, other entities).
CREATE TABLE IF NOT EXISTS jurisdiction (
    code TEXT PRIMARY KEY,                      -- ISO 3166-1 alpha-3, or XKX
    name TEXT NOT NULL,
    un_status TEXT NOT NULL CHECK (un_status IN ('member','observer','territory_or_other')),
    region TEXT
);
CREATE TABLE IF NOT EXISTS record_jurisdiction (
    gaiic_id TEXT NOT NULL REFERENCES canonical_record(gaiic_id),
    code TEXT NOT NULL REFERENCES jurisdiction(code),
    basis TEXT NOT NULL CHECK (basis IN ('verified','text_mention')),
    PRIMARY KEY (gaiic_id, code)
);
-- Per-jurisdiction research coverage: what has actually been looked at.
CREATE TABLE IF NOT EXISTS jurisdiction_coverage (
    code TEXT NOT NULL REFERENCES jurisdiction(code),
    source_name TEXT NOT NULL,
    source_type TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('identified','reviewed','ingested','inaccessible')),
    last_checked TEXT,
    note TEXT,
    PRIMARY KEY (code, source_name)
);

CREATE TABLE IF NOT EXISTS taxonomy (
    code TEXT PRIMARY KEY,                      -- AI-001 ... AI-030
    label TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS record_taxonomy (
    gaiic_id TEXT NOT NULL REFERENCES canonical_record(gaiic_id),
    code TEXT NOT NULL REFERENCES taxonomy(code),
    method TEXT NOT NULL,                       -- 'reviewer' or 'rule:<version>'
    PRIMARY KEY (gaiic_id, code)
);

-- Candidate duplicate pairs awaiting or after review.
CREATE TABLE IF NOT EXISTS dedup_candidate (
    a_record_pk INTEGER NOT NULL REFERENCES source_record(record_pk),
    b_record_pk INTEGER NOT NULL REFERENCES source_record(record_pk),
    method TEXT NOT NULL,
    score REAL NOT NULL,
    decision TEXT NOT NULL DEFAULT 'pending' CHECK (decision IN ('pending','same','different','related')),
    decided_by TEXT,
    PRIMARY KEY (a_record_pk, b_record_pk, method)
);

-- Append-only revision log for canonical changes and corrections.
CREATE TABLE IF NOT EXISTS revision (
    revision_id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    gaiic_id TEXT,
    detail TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS revision_no_update BEFORE UPDATE ON revision
BEGIN SELECT RAISE(ABORT, 'revision log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS revision_no_delete BEFORE DELETE ON revision
BEGIN SELECT RAISE(ABORT, 'revision log is append-only'); END;

-- Full-text search over canonical records (lexical, Unicode-aware tokenizer).
CREATE VIRTUAL TABLE IF NOT EXISTS canonical_fts USING fts5(
    gaiic_id UNINDEXED, title, summary, tokenize = 'unicode61 remove_diacritics 2'
);
