"""Read-only research API over a census database (standard library only).

    python -m gaiic.api --db census.sqlite --port 8765

GET /records?q=&class=&status=&jurisdiction=&limit=   search and filter canonical records
GET /records/<gaiic_id>                               record with sources, claims, entities
GET /sources                                          source and licensing register
GET /coverage                                         jurisdiction coverage summary
GET /report                                           quality report (computed live)

The database is opened read-only; the API never writes. Raw source payloads are returned
only for sources whose licence permits redistribution.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .report import census_report

CLASSES = {"incident", "near_miss", "hazard", "vulnerability", "lab_demonstration", "red_team_exercise",
           "threat_intelligence", "regulatory_development", "allegation"}
STATUSES = {"confirmed", "probable", "unverified", "disputed", "retracted"}


def connect_ro(path: str) -> sqlite3.Connection:
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, check_same_thread=False)
    db.row_factory = sqlite3.Row
    return db


def _fts_query(q: str) -> str:
    # Quote every term so user input cannot inject FTS operators.
    terms = [t.replace('"', '""') for t in q.split() if t.strip()]
    return " ".join(f'"{t}"' for t in terms[:12])


def search(db: sqlite3.Connection, params: dict[str, str]) -> list[dict]:
    where, args = [], []
    q = (params.get("q") or "").strip()
    sql = "SELECT c.* FROM canonical_record c"
    if q:
        sql += " JOIN canonical_fts f ON f.gaiic_id = c.gaiic_id"
        where.append("canonical_fts MATCH ?")
        args.append(_fts_query(q))
    if params.get("class") in CLASSES:
        where.append("c.record_class = ?")
        args.append(params["class"])
    if params.get("status") in STATUSES:
        where.append("c.verification_status = ?")
        args.append(params["status"])
    if params.get("jurisdiction"):
        where.append("c.gaiic_id IN (SELECT gaiic_id FROM record_jurisdiction WHERE code = ?)")
        args.append(params["jurisdiction"].upper()[:3])
    if where:
        sql += " WHERE " + " AND ".join(where)
    try:
        limit = max(1, min(int(params.get("limit", 50)), 500))
    except ValueError:
        limit = 50
    sql += " ORDER BY COALESCE(c.occurred_start, c.disclosed_date) DESC LIMIT ?"
    args.append(limit)
    return [dict(r) for r in db.execute(sql, args)]


def record(db: sqlite3.Connection, gid: str) -> dict | None:
    row = db.execute("SELECT * FROM canonical_record WHERE gaiic_id = ?", (gid,)).fetchone()
    if row is None:
        return None
    out = dict(row)
    out["sources"] = [dict(r) for r in db.execute("""
        SELECT cs.link_role, cs.method, cs.score, s.source_id, s.external_id, s.content_sha256,
               src.licence, src.redistribution,
               CASE WHEN src.redistribution IN ('permitted','attribution_required') THEN s.raw_json END AS raw_json
        FROM canonical_source cs JOIN source_record s ON s.record_pk = cs.record_pk
        JOIN source src ON src.source_id = s.source_id WHERE cs.gaiic_id = ?""", (gid,))]
    out["references"] = [dict(r) for r in db.execute("""
        SELECT DISTINCT rr.url, rr.label FROM record_reference rr
        JOIN canonical_source cs ON cs.record_pk = rr.record_pk WHERE cs.gaiic_id = ?""", (gid,))]
    out["claims"] = [dict(r) for r in db.execute("SELECT * FROM claim WHERE gaiic_id = ?", (gid,))]
    out["entities"] = [dict(r) for r in db.execute("""
        SELECT e.name, e.kind, re.role, re.confidence FROM record_entity re
        JOIN entity e USING(entity_id) WHERE re.gaiic_id = ?""", (gid,))]
    out["jurisdictions"] = [dict(r) for r in db.execute(
        "SELECT code, basis FROM record_jurisdiction WHERE gaiic_id = ?", (gid,))]
    out["taxonomy"] = [dict(r) for r in db.execute(
        "SELECT code, method FROM record_taxonomy WHERE gaiic_id = ?", (gid,))]
    out["revisions"] = [dict(r) for r in db.execute(
        "SELECT at, actor, action, detail FROM revision WHERE gaiic_id = ? ORDER BY revision_id", (gid,))]
    return out


def coverage(db: sqlite3.Connection) -> list[dict]:
    return [dict(r) for r in db.execute("""
        SELECT j.code, j.name, j.un_status,
               (SELECT COUNT(*) FROM record_jurisdiction r WHERE r.code = j.code) AS records,
               (SELECT COUNT(*) FROM jurisdiction_coverage c WHERE c.code = j.code
                  AND c.source_name NOT LIKE '%(global)%' AND c.status IN ('reviewed','ingested')) AS national_sources_reviewed
        FROM jurisdiction j ORDER BY j.un_status, j.name""")]


def make_handler(db: sqlite3.Connection):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body) -> None:
            data = json.dumps(body, indent=2, default=str).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            url = urlparse(self.path)
            params = {k: v[0] for k, v in parse_qs(url.query).items()}
            parts = [p for p in url.path.split("/") if p]
            try:
                if parts == ["records"]:
                    return self._send(200, search(db, params))
                if len(parts) == 2 and parts[0] == "records":
                    r = record(db, parts[1])
                    return self._send(200, r) if r else self._send(404, {"error": "not found"})
                if parts == ["sources"]:
                    return self._send(200, [dict(r) for r in db.execute("SELECT * FROM source")])
                if parts == ["coverage"]:
                    return self._send(200, coverage(db))
                if parts == ["report"]:
                    return self._send(200, census_report(db))
                return self._send(404, {"error": "unknown endpoint"})
            except sqlite3.Error:
                return self._send(400, {"error": "bad query"})

        def log_message(self, *args):  # quiet
            pass

    return Handler


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--db", required=True)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    a = p.parse_args()
    ThreadingHTTPServer((a.host, a.port), make_handler(connect_ro(a.db))).serve_forever()


if __name__ == "__main__":
    main()
