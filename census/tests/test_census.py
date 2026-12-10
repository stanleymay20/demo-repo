"""Data-quality, integrity and API tests for the GAIIC census build.

Uses the real acquired sources when GAIIC_ATLAS and GAIIC_AVID point at local clones;
otherwise only the source-independent tests run.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from gaiic.api import _fts_query, connect_ro, make_handler, search
from gaiic.build import Census, build, jaccard, mention_jurisdictions, normalize_url, title_tokens
from gaiic.jurisdictions import build_registry

ATLAS = os.environ.get("GAIIC_ATLAS")
AVID = os.environ.get("GAIIC_AVID")
needs_sources = pytest.mark.skipif(not (ATLAS and AVID), reason="GAIIC_ATLAS/GAIIC_AVID not set")


def test_registry_has_exactly_193_members_and_2_observers():
    rows = build_registry()
    status = [s for _, _, s in rows]
    assert status.count("member") == 193
    assert status.count("observer") == 2
    assert {c for c, _, s in rows if s == "observer"} == {"VAT", "PSE"}
    assert len({c for c, _, _ in rows}) == len(rows)


def test_url_normalisation_and_title_similarity():
    assert normalize_url("HTTPS://www.Example.com/a/b/#x") == "example.com/a/b"
    assert jaccard(title_tokens("Data exfiltration via prompt injection"),
                   title_tokens("Data Exfiltration from Slack AI via Indirect Prompt Injection")) > 0.5


def test_ambiguous_place_names_need_explicit_alias():
    names = {c: n for c, n, _ in build_registry()}
    assert "JEY" not in mention_jurisdictions("A breach in New Jersey hospitals", names)
    assert "GEO" not in mention_jurisdictions("Atlanta, Georgia police", names)
    assert "KOR" in mention_jurisdictions("South Korean financial organizations", names)


def test_fts_query_quotes_operators():
    assert _fts_query('x OR "y" NEAR(z)') == '"x" "OR" """y""" "NEAR(z)"'


def test_source_records_and_revisions_are_immutable(tmp_path):
    c = Census(str(tmp_path / "c.sqlite"))
    c.load_reference_data()
    c.ingest_review()
    with pytest.raises(sqlite3.IntegrityError):
        c.db.execute("UPDATE source_record SET raw_json='{}'")
    with pytest.raises(sqlite3.IntegrityError):
        c.db.execute("DELETE FROM source_record")
    with pytest.raises(sqlite3.IntegrityError):
        c.db.execute("DELETE FROM revision")


def test_review_records_keep_infrastructure_separate_from_operator(tmp_path):
    c = Census(str(tmp_path / "c.sqlite"))
    c.load_reference_data()
    c.ingest_review()
    roles = c.db.execute("""SELECT re.role FROM record_entity re JOIN entity e USING(entity_id)
                            WHERE e.name='Tencent Cloud'""").fetchall()
    assert roles == [("infrastructure_provider",)]


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    if not (ATLAS and AVID):
        pytest.skip("sources not available")
    d = tmp_path_factory.mktemp("census")
    db = str(d / "census.sqlite")
    report = build(db, Path(ATLAS), Path(AVID), d / "out")
    return db, report, d


@needs_sources
def test_every_canonical_record_rests_on_a_source_record(built):
    db = sqlite3.connect(built[0])
    orphans = db.execute("""SELECT COUNT(*) FROM canonical_record c WHERE NOT EXISTS
                            (SELECT 1 FROM canonical_source s WHERE s.gaiic_id = c.gaiic_id
                             AND s.link_role='primary')""").fetchone()[0]
    assert orphans == 0


@needs_sources
def test_every_raw_record_is_linked_or_canonical(built):
    db = sqlite3.connect(built[0])
    unlinked = db.execute("""SELECT COUNT(*) FROM source_record r WHERE NOT EXISTS
                             (SELECT 1 FROM canonical_source s WHERE s.record_pk = r.record_pk)""").fetchone()[0]
    assert unlinked == 0


@needs_sources
def test_imported_records_are_never_marked_verified_by_import(built):
    db = sqlite3.connect(built[0])
    bad = db.execute("""SELECT COUNT(*) FROM canonical_record WHERE created_by LIKE 'adapter:%'
                        AND (verification_status IN ('confirmed','probable') OR evidence_grade IN ('A','B'))""").fetchone()[0]
    assert bad == 0


@needs_sources
def test_crosswalk_links_preserve_provenance_and_do_not_duplicate(built):
    db = sqlite3.connect(built[0])
    xw = db.execute("SELECT COUNT(*) FROM canonical_source WHERE link_role='crosswalk'").fetchone()[0]
    assert xw == built[1]["avid_linking"]["crosswalk_to_atlas"] > 0
    raw = db.execute("SELECT COUNT(*) FROM source_record").fetchone()[0]
    canon = db.execute("SELECT COUNT(*) FROM canonical_record").fetchone()[0]
    linked = db.execute("SELECT COUNT(*) FROM canonical_source WHERE link_role<>'primary'").fetchone()[0]
    assert raw == canon + linked


@needs_sources
def test_manifest_is_reproducible_metadata(built):
    manifest = json.loads((built[2] / "out" / "manifest.json").read_text())
    sources = {a["source_id"] for a in manifest["acquisitions"]}
    assert {"mitre-atlas", "avid", "gaiic-review"} <= sources
    assert all(a["artifact_sha256"] and len(a["artifact_sha256"]) == 64 for a in manifest["acquisitions"])


@needs_sources
def test_api_search_and_record_detail(built):
    db = connect_ro(built[0])
    hits = search(db, {"q": "Hugging Face", "class": "incident"})
    assert any("Hugging Face" in h["title"] for h in hits)
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(db))
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        gid = hits[0]["gaiic_id"]
        detail = json.load(urllib.request.urlopen(f"{base}/records/{gid}"))
        assert detail["sources"] and detail["revisions"]
        cov = json.load(urllib.request.urlopen(f"{base}/coverage"))
        assert len(cov) == 250
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(f"{base}/records/does-not-exist")
    finally:
        server.shutdown()


@needs_sources
def test_api_connection_is_read_only(built):
    db = connect_ro(built[0])
    with pytest.raises(sqlite3.OperationalError):
        db.execute("INSERT INTO taxonomy VALUES ('X','y')")
