"""Census quality and coverage report computed from the database (no hand-entered numbers)."""

from __future__ import annotations

import sqlite3
from typing import Any


def _rows(db: sqlite3.Connection, sql: str, *args) -> list[tuple]:
    return db.execute(sql, args).fetchall()


def census_report(db: sqlite3.Connection) -> dict[str, Any]:
    one = lambda sql, *a: db.execute(sql, a).fetchone()[0]  # noqa: E731
    totals = {
        "sources_registered": one("SELECT COUNT(*) FROM source"),
        "sources_existence_verified": one("SELECT COUNT(*) FROM source WHERE existence_verified=1"),
        "sources_acquired": one("SELECT COUNT(*) FROM source WHERE access_status='acquired'"),
        "sources_blocked_network": one("SELECT COUNT(*) FROM source WHERE access_status='blocked_network'"),
        "sources_not_found": one("SELECT COUNT(*) FROM source WHERE access_status='not_found'"),
        "raw_records_imported": one("SELECT COUNT(*) FROM source_record"),
        "canonical_records": one("SELECT COUNT(*) FROM canonical_record"),
        "raw_records_linked_not_primary": one(
            "SELECT COUNT(*) FROM canonical_source WHERE link_role <> 'primary'"),
        "dedup_candidates_pending_review": one("SELECT COUNT(*) FROM dedup_candidate WHERE decision='pending'"),
        "jurisdictions_in_registry": one("SELECT COUNT(*) FROM jurisdiction"),
        "jurisdictions_with_any_record": one("SELECT COUNT(DISTINCT code) FROM record_jurisdiction"),
        "jurisdictions_with_verified_location": one(
            "SELECT COUNT(DISTINCT code) FROM record_jurisdiction WHERE basis='verified'"),
        "jurisdictions_with_national_source_reviewed": one(
            "SELECT COUNT(DISTINCT code) FROM jurisdiction_coverage WHERE source_name NOT LIKE '%(global)%'"
            " AND status IN ('reviewed','ingested')"),
    }
    by_class = dict(_rows(db, "SELECT record_class, COUNT(*) FROM canonical_record GROUP BY 1 ORDER BY 2 DESC"))
    by_status = dict(_rows(db, "SELECT verification_status, COUNT(*) FROM canonical_record GROUP BY 1"))
    by_grade = dict(_rows(db, "SELECT evidence_grade, COUNT(*) FROM canonical_record GROUP BY 1"))
    by_source = dict(_rows(db, "SELECT source_id, COUNT(*) FROM source_record GROUP BY 1"))
    incidents = {
        "incidents_confirmed": one("SELECT COUNT(*) FROM canonical_record WHERE record_class='incident'"
                                   " AND verification_status='confirmed'"),
        "incidents_probable": one("SELECT COUNT(*) FROM canonical_record WHERE record_class='incident'"
                                  " AND verification_status='probable'"),
        "incidents_unverified": one("SELECT COUNT(*) FROM canonical_record WHERE record_class='incident'"
                                    " AND verification_status='unverified'"),
        "incidents_disputed": one("SELECT COUNT(*) FROM canonical_record WHERE record_class='incident'"
                                  " AND verification_status='disputed'"),
    }
    by_year = dict(_rows(db, """SELECT substr(COALESCE(occurred_start, disclosed_date),1,4) y, COUNT(*)
                                FROM canonical_record WHERE record_class='incident' GROUP BY 1 ORDER BY 1"""))
    top_jur = _rows(db, """SELECT j.code, j.name, j.un_status, COUNT(*) n FROM record_jurisdiction r
                           JOIN jurisdiction j USING(code) GROUP BY 1 ORDER BY n DESC LIMIT 15""")
    un_status_cov = dict(_rows(db, """SELECT j.un_status, COUNT(DISTINCT r.code) FROM record_jurisdiction r
                                      JOIN jurisdiction j USING(code) GROUP BY 1"""))
    return {
        "totals": totals,
        "canonical_by_class": by_class,
        "canonical_by_verification_status": by_status,
        "canonical_by_evidence_grade": by_grade,
        "raw_records_by_source": by_source,
        "incident_verification": incidents,
        "incidents_by_year": by_year,
        "top_jurisdictions_by_text_or_verified_mention": [
            {"code": c, "name": n, "un_status": s, "records": k} for c, n, s, k in top_jur],
        "jurisdictions_with_records_by_un_status": un_status_cov,
        "limitations": [
            "Only MITRE ATLAS and AVID were acquired in bulk; AIID, OECD AIM and AIAAIC are blocked by the "
            "build environment's network policy and are not represented.",
            "Imported records are graded C and 'unverified': GAIIC has not independently checked them.",
            "Jurisdiction for imported records comes from text mentions only and is not verified.",
            "Taxonomy tags with method rule:v0 are unevaluated keyword heuristics.",
            "No national CERT, regulator or court source has been reviewed for any jurisdiction yet; zero "
            "records for a jurisdiction means not researched, not no incidents.",
            "Counts are not risk rates: no exposure denominators or reporting-bias correction are applied.",
        ],
    }
