"""Build the GAIIC census database from acquired sources.

Usage:
    python -m gaiic.build --db census.sqlite --atlas PATH/atlas-data --avid PATH/avid-db

Every run writes a manifest (sources, upstream revisions, artifact hashes, counts) so a
build can be reproduced and audited. Nothing here fetches from the network.
"""

from __future__ import annotations

import argparse
import datetime as dt
import glob
import hashlib
import json
import math
import os
import re
import sqlite3
import subprocess
from pathlib import Path
from typing import Any, Iterable

from .jurisdictions import ALIASES, build_registry
from .review_records import REVIEW_RECORDS
from .sources import SOURCES
from .taxonomy import RULES, TAXONOMY, RULES_VERSION

SCHEMA_VERSION = "0.1.0"
ADAPTER_VERSION = "0.1.0"
NOW = lambda: dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()  # noqa: E731


# --------------------------------------------------------------------------- helpers

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def normalize_url(url: str) -> str:
    url = url.strip()
    url = re.sub(r"^https?://", "", url, flags=re.I)
    url = re.sub(r"^www\.", "", url, flags=re.I)
    url = url.split("#", 1)[0].rstrip("/")
    host, _, rest = url.partition("/")
    return host.lower() + ("/" + rest if rest else "")


_STOP = set("a an the of in on for and or to via with by from at as is are was were be using use"
            " ai model models attack attacks".split())


def title_tokens(text: str) -> frozenset[str]:
    words = re.findall(r"[a-z0-9]+", (text or "").lower())
    return frozenset(w for w in words if w not in _STOP and len(w) > 1)


def jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def git_head(path: Path) -> str | None:
    try:
        return subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True).strip()
    except Exception:
        return None


def date_of(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text[:10] if re.match(r"^\d{4}-\d{2}-\d{2}", text) else None


# ISO names that are also US states, people, animals or parts of other country names.
AMBIGUOUS_NAMES = {"JEY", "GEO", "JOR", "TCD", "GIN", "DMA", "TUR", "NER", "MLI", "CHL", "WLF", "GUM"}


def mention_jurisdictions(text: str, names: dict[str, str]) -> set[str]:
    low = " " + (text or "").lower() + " "
    found = set()
    for code, aliases in ALIASES.items():
        for alias in aliases:
            if re.search(r"(?<![a-z])" + re.escape(alias) + r"(?![a-z])", low):
                found.add(code)
                break
    for code, name in names.items():
        if code in AMBIGUOUS_NAMES:
            continue  # only explicit aliases count for names that collide with other words/places
        n = name.lower()
        if len(n) >= 5 and re.search(r"(?<![a-z])" + re.escape(n) + r"(?![a-z])", low):
            found.add(code)
    return found


def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float] | None:
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(max(0.0, c - h), 4), round(min(1.0, c + h), 4))


# --------------------------------------------------------------------------- database

class Census:
    def __init__(self, path: str) -> None:
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA foreign_keys = ON")
        schema = (Path(__file__).with_name("schema.sql")).read_text()
        self.db.executescript(schema)
        self.db.execute("INSERT OR IGNORE INTO schema_version VALUES (?, ?)", (SCHEMA_VERSION, NOW()))
        self._counters: dict[str, int] = {}
        self.manifest: dict[str, Any] = {"built_at": NOW(), "schema_version": SCHEMA_VERSION, "acquisitions": []}

    # -- reference data -----------------------------------------------------------

    def load_reference_data(self) -> None:
        self.db.executemany("INSERT OR REPLACE INTO source VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", SOURCES)
        self.db.executemany("INSERT OR REPLACE INTO jurisdiction (code, name, un_status) VALUES (?,?,?)",
                            build_registry())
        self.db.executemany("INSERT OR REPLACE INTO taxonomy VALUES (?,?)", TAXONOMY)
        self.names = {c: n for c, n, _ in build_registry()}

    # -- primitives ----------------------------------------------------------------

    def acquisition(self, source_id: str, revision: str | None, artifact_hash: str | None,
                    count: int, adapter: str) -> int:
        cur = self.db.execute(
            "INSERT INTO acquisition (source_id, retrieved_at, upstream_revision, artifact_sha256, record_count,"
            " adapter, adapter_version) VALUES (?,?,?,?,?,?,?)",
            (source_id, NOW(), revision, artifact_hash, count, adapter, ADAPTER_VERSION))
        self.manifest["acquisitions"].append({
            "source_id": source_id, "upstream_revision": revision, "artifact_sha256": artifact_hash,
            "record_count": count, "adapter": adapter, "adapter_version": ADAPTER_VERSION})
        return cur.lastrowid

    def add_record(self, source_id: str, acq: int, external_id: str, raw: Any,
                   refs: Iterable[tuple[str, str | None]] = (), language: str | None = "en") -> int:
        text = canonical_json(raw)
        digest = sha256_bytes(text.encode())
        row = self.db.execute(
            "SELECT record_pk FROM source_record WHERE source_id=? AND external_id=? AND content_sha256=?",
            (source_id, external_id, digest)).fetchone()
        if row:
            return row[0]
        cur = self.db.execute(
            "INSERT INTO source_record (source_id, acquisition_id, external_id, raw_json, content_sha256,"
            " original_language) VALUES (?,?,?,?,?,?)", (source_id, acq, external_id, text, digest, language))
        pk = cur.lastrowid
        for url, label in refs:
            if url:
                self.db.execute("INSERT OR IGNORE INTO record_reference VALUES (?,?,?,?)",
                                (pk, url, normalize_url(url), label))
        return pk

    def new_id(self, record_class: str) -> str:
        code = {"incident": "INC", "near_miss": "NM", "hazard": "HAZ", "vulnerability": "VUL",
                "lab_demonstration": "LAB", "red_team_exercise": "RTE", "threat_intelligence": "TI",
                "regulatory_development": "REG", "allegation": "ALG"}[record_class]
        self._counters[code] = self._counters.get(code, 0) + 1
        return f"GAIIC-{code}-{self._counters[code]:06d}"

    def add_canonical(self, *, title: str, summary: str | None, record_class: str, verification_status: str,
                      evidence_grade: str, record_pk: int, created_by: str, human_directed: str = "unknown",
                      autonomy: str = "unknown", occurred_start: str | None = None,
                      occurred_end: str | None = None, date_precision: str = "unknown",
                      disclosed_date: str | None = None) -> str:
        gid = self.new_id(record_class)
        self.db.execute(
            "INSERT INTO canonical_record (gaiic_id, title, summary, record_class, verification_status,"
            " evidence_grade, human_directed, autonomy, occurred_start, occurred_end, date_precision,"
            " disclosed_date, created_at, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (gid, title, summary, record_class, verification_status, evidence_grade, human_directed, autonomy,
             occurred_start, occurred_end, date_precision, disclosed_date, NOW(), created_by))
        self.link(gid, record_pk, "primary", "adapter", None)
        self.db.execute("INSERT INTO canonical_fts VALUES (?,?,?)", (gid, title, summary or ""))
        self.db.execute("INSERT INTO revision (at, actor, action, gaiic_id, detail) VALUES (?,?,?,?,?)",
                        (NOW(), created_by, "create", gid, f"from record {record_pk}"))
        return gid

    def link(self, gid: str, record_pk: int, role: str, method: str, score: float | None) -> None:
        self.db.execute("INSERT OR IGNORE INTO canonical_source VALUES (?,?,?,?,?)",
                        (gid, record_pk, role, method, score))

    def entity(self, gid: str, name: str | None, kind: str, role: str, confidence: str = "stated_by_source") -> None:
        if not name or not str(name).strip() or str(name).strip().lower() in {"none", "unknown", "n/a"}:
            return
        name = str(name).strip()[:300]
        self.db.execute("INSERT OR IGNORE INTO entity (name, kind) VALUES (?,?)", (name, kind))
        eid = self.db.execute("SELECT entity_id FROM entity WHERE name=? AND kind=?", (name, kind)).fetchone()[0]
        self.db.execute("INSERT OR IGNORE INTO record_entity VALUES (?,?,?,?)", (gid, eid, role, confidence))

    def jurisdictions_from_text(self, gid: str, text: str) -> None:
        codes = mention_jurisdictions(text, self.names)
        for code in codes:
            self.db.execute("INSERT OR IGNORE INTO record_jurisdiction VALUES (?,?,?)", (gid, code, "text_mention"))
        if codes:
            self.db.execute("UPDATE canonical_record SET location_confidence='text_mention' WHERE gaiic_id=?",
                            (gid,))

    def tag(self, gid: str, text: str) -> None:
        low = (text or "").lower()
        for code, patterns in RULES.items():
            if any(re.search(p, low) for p in patterns):
                self.db.execute("INSERT OR IGNORE INTO record_taxonomy VALUES (?,?,?)",
                                (gid, code, f"rule:{RULES_VERSION}"))

    # -- adapters ------------------------------------------------------------------

    def ingest_atlas(self, repo: Path) -> dict[str, str]:
        import yaml

        path = repo / "dist" / "ATLAS-latest.yaml"
        data_bytes = path.read_bytes()
        data = yaml.safe_load(data_bytes)
        studies = data["case-studies"]
        acq = self.acquisition("mitre-atlas", git_head(repo), sha256_bytes(data_bytes), len(studies),
                               "atlas_case_studies")
        class_map = {"Incident": ("incident", "unverified"),
                     "Exercise": ("red_team_exercise", "unverified"),
                     "Research": ("lab_demonstration", "unverified")}
        by_id: dict[str, str] = {}
        for cs_id, cs in studies.items():
            refs = [(r.get("url"), r.get("title")) for r in cs.get("references") or []]
            refs.append((f"https://atlas.mitre.org/studies/{cs_id}", "ATLAS case study page"))
            pk = self.add_record("mitre-atlas", acq, cs_id, cs, refs)
            record_class, status = class_map.get(cs.get("type"), ("incident", "unverified"))
            gran = (cs.get("start-date-granularity") or "").lower()
            precision = {"day": "day", "month": "month", "year": "year"}.get(gran, "unknown")
            gid = self.add_canonical(
                title=cs["name"], summary=cs.get("description"), record_class=record_class,
                verification_status=status, evidence_grade="C", record_pk=pk, created_by="adapter:atlas",
                human_directed="yes" if cs.get("type") in ("Exercise", "Research") else "unknown",
                occurred_start=date_of(cs.get("start-date")), occurred_end=date_of(cs.get("end-date")),
                date_precision=precision)
            self.entity(gid, cs.get("actor"), "unknown", "actor")
            self.entity(gid, cs.get("target"), "system", "target")
            self.entity(gid, cs.get("reporter"), "unknown", "reporter")
            text = " ".join(str(cs.get(k) or "") for k in ("name", "description", "target", "actor"))
            self.jurisdictions_from_text(gid, text)
            self.tag(gid, text)
            by_id[cs_id] = gid
        return by_id

    def ingest_avid(self, repo: Path, atlas_ids: dict[str, str]) -> dict[str, Any]:
        rep_files = sorted(glob.glob(str(repo / "reports" / "*" / "*.json")))
        vul_files = sorted(glob.glob(str(repo / "vulnerabilities" / "*" / "*.json")))
        blob = b"".join(Path(f).read_bytes() for f in rep_files + vul_files)
        acq = self.acquisition("avid", git_head(repo), sha256_bytes(blob), len(rep_files) + len(vul_files),
                               "avid_reports_vulnerabilities")
        stats = {"crosswalk_to_atlas": 0, "reports_linked_to_vulnerability": 0}
        vuln_gid: dict[str, str] = {}
        self.avid_atlas_truth: list[tuple[int, str]] = []  # (avid vuln record_pk, atlas gaiic id)

        for f in vul_files:
            v = json.loads(Path(f).read_text())
            vid = v["metadata"]["vuln_id"]
            refs = [(r.get("url"), r.get("label")) for r in v.get("references") or []]
            pk = self.add_record("avid", acq, vid, v, refs)
            classof = v.get("problemtype", {}).get("classof")
            title = v.get("problemtype", {}).get("description", {}).get("value") or vid
            desc = (v.get("description") or {}).get("value")
            atlas_ref = next((re.search(r"AML\.CS\d{4}", r.get("url") or "") for r in v.get("references") or []
                              if "atlas.mitre.org/studies/" in (r.get("url") or "")), None)
            if classof == "ATLAS Case Study" and atlas_ref and atlas_ref.group(0) in atlas_ids:
                gid = atlas_ids[atlas_ref.group(0)]
                self.link(gid, pk, "crosswalk", "external_id:atlas", 1.0)
                self.avid_atlas_truth.append((pk, gid))
                stats["crosswalk_to_atlas"] += 1
                vuln_gid[vid] = gid
                continue
            if classof == "AIID Incident":
                record_class, status = "incident", "unverified"
            else:
                record_class, status = "vulnerability", "unverified"
            gid = self.add_canonical(title=title, summary=desc, record_class=record_class,
                                     verification_status=status, evidence_grade="C", record_pk=pk,
                                     created_by="adapter:avid", disclosed_date=date_of(v.get("published_date")),
                                     date_precision="unknown")
            self._avid_entities(gid, v)
            self.jurisdictions_from_text(gid, f"{title} {desc or ''}")
            self.tag(gid, f"{title} {desc or ''}")
            vuln_gid[vid] = gid

        for f in rep_files:
            r = json.loads(Path(f).read_text())
            rid = (r.get("metadata") or {}).get("report_id") or Path(f).stem
            refs = [(x.get("url"), x.get("label")) for x in r.get("references") or []]
            pk = self.add_record("avid", acq, rid, r, refs)
            linked = ((r.get("impact") or {}).get("avid") or {}).get("vuln_id")
            if linked and linked in vuln_gid:
                self.link(vuln_gid[linked], pk, "corroborating", "external_id:avid_vuln", 1.0)
                stats["reports_linked_to_vulnerability"] += 1
                continue
            title = (r.get("problemtype") or {}).get("description", {}).get("value") or rid
            desc = (r.get("description") or {}).get("value")
            gid = self.add_canonical(title=title, summary=desc, record_class="vulnerability",
                                     verification_status="unverified", evidence_grade="C", record_pk=pk,
                                     created_by="adapter:avid", disclosed_date=date_of(r.get("reported_date")))
            self._avid_entities(gid, r)
            self.tag(gid, f"{title} {desc or ''}")
        return stats

    def _avid_entities(self, gid: str, doc: dict) -> None:
        affects = doc.get("affects") or {}
        for name in affects.get("developer") or []:
            self.entity(gid, name, "organisation", "developer")
        for name in affects.get("deployer") or []:
            self.entity(gid, name, "organisation", "deployer")
        for art in affects.get("artifacts") or []:
            kind = "model" if (art.get("type") or "").lower() == "model" else "system"
            self.entity(gid, art.get("name"), kind, "artifact")

    def ingest_review(self) -> list[str]:
        acq = self.acquisition("gaiic-review", None, sha256_bytes(canonical_json(REVIEW_RECORDS).encode()),
                               len(REVIEW_RECORDS), "review_records")
        ids = []
        for rec in REVIEW_RECORDS:
            refs = [(u, "primary or official source") for u in rec["evidence"]]
            pk = self.add_record("gaiic-review", acq, rec["external_id"], rec, refs)
            gid = self.add_canonical(
                title=rec["title"], summary=rec["summary"], record_class=rec["record_class"],
                verification_status=rec["verification_status"], evidence_grade=rec["evidence_grade"],
                record_pk=pk, created_by="reviewer:claude-2026-12-10", human_directed=rec["human_directed"],
                autonomy=rec["autonomy"], occurred_start=rec["occurred_start"], occurred_end=rec["occurred_end"],
                date_precision=rec["date_precision"], disclosed_date=rec["disclosed_date"])
            for name, kind, role in rec["entities"]:
                self.entity(gid, name, kind, role)
            located = False
            for code, basis in rec["jurisdictions"]:
                self.db.execute("INSERT OR IGNORE INTO record_jurisdiction VALUES (?,?,?)", (gid, code, basis))
                located = located or basis == "verified"
            if rec["jurisdictions"]:
                self.db.execute("UPDATE canonical_record SET location_confidence=? WHERE gaiic_id=?",
                                ("verified" if located else "text_mention", gid))
            for code in rec["taxonomy"]:
                self.db.execute("INSERT OR IGNORE INTO record_taxonomy VALUES (?,?,?)", (gid, code, "reviewer"))
            for url in rec["evidence"]:
                self.db.execute(
                    "INSERT INTO claim (gaiic_id, field, value, evidence_url, record_pk, evidence_grade, status)"
                    " VALUES (?,?,?,?,?,?,?)", (gid, "summary", rec["summary"][:500], url, pk,
                                                rec["evidence_grade"], "asserted"))
            ids.append(gid)
        return ids

    # -- deduplication ---------------------------------------------------------------

    GENERIC_HOSTS = {"github.com", "arxiv.org", "huggingface.co", "twitter.com", "x.com", "youtube.com"}

    def dedup_candidates(self, title_threshold: float = 0.5) -> dict[str, int]:
        """Find candidate duplicates across canonical records. Nothing is merged automatically:
        candidates are stored for review, with method and score."""

        # 1. Shared specific reference URL between records from different sources. URLs cited by
        #    many records (tool homepages, release tags shared by many CVEs) identify tooling, not
        #    an event, so only URLs cited by at most `max_df` records count as a signal.
        max_df = 3
        rows = self.db.execute("""
            WITH df AS (SELECT normalized_url, COUNT(DISTINCT record_pk) n FROM record_reference GROUP BY 1)
            SELECT r1.record_pk, r2.record_pk, r1.normalized_url
            FROM record_reference r1
            JOIN record_reference r2 ON r1.normalized_url = r2.normalized_url AND r1.record_pk < r2.record_pk
            JOIN df ON df.normalized_url = r1.normalized_url AND df.n <= ?
            JOIN source_record s1 ON s1.record_pk = r1.record_pk
            JOIN source_record s2 ON s2.record_pk = r2.record_pk AND s2.source_id <> s1.source_id
            JOIN canonical_source c1 ON c1.record_pk = r1.record_pk
            JOIN canonical_source c2 ON c2.record_pk = r2.record_pk
            WHERE c1.gaiic_id <> c2.gaiic_id""", (max_df,)).fetchall()
        url_pairs = 0
        for a, b, url in rows:
            host, _, path = url.partition("/")
            if not path or (host in self.GENERIC_HOSTS and path.count("/") < 1):
                continue
            cur = self.db.execute("INSERT OR IGNORE INTO dedup_candidate (a_record_pk, b_record_pk, method, score)"
                                  " VALUES (?,?,?,?)", (a, b, "shared_reference_url", 1.0))
            url_pairs += cur.rowcount

        # 2. Title similarity across sources, primary records only.
        prim = self.db.execute("""
            SELECT s.record_pk, s.source_id, c.title, c.occurred_start FROM canonical_source cs
            JOIN source_record s ON s.record_pk = cs.record_pk
            JOIN canonical_record c ON c.gaiic_id = cs.gaiic_id
            WHERE cs.link_role = 'primary'""").fetchall()
        toks = [(pk, src, title_tokens(t), d) for pk, src, t, d in prim]
        title_pairs = 0
        for i in range(len(toks)):
            for j in range(i + 1, len(toks)):
                a, b = toks[i], toks[j]
                if a[1] == b[1]:
                    continue
                score = jaccard(a[2], b[2])
                if score >= title_threshold:
                    cur = self.db.execute("INSERT OR IGNORE INTO dedup_candidate (a_record_pk, b_record_pk, method, score)"
                                    " VALUES (?,?,?,?)", (a[0], b[0], "title_jaccard", round(score, 4)))
                    title_pairs += cur.rowcount
        return {"shared_reference_url": url_pairs, "title_jaccard": title_pairs}

    def evaluate_title_dedup(self) -> list[dict[str, Any]]:
        """Score the title-only matcher against the AVID->ATLAS crosswalk, which AVID's
        maintainers created independently of this project. URL and id signals are withheld."""

        truth = set()
        avid_titles = {}
        for pk, gid in getattr(self, "avid_atlas_truth", []):
            raw = json.loads(self.db.execute("SELECT raw_json FROM source_record WHERE record_pk=?", (pk,)).fetchone()[0])
            avid_titles[pk] = title_tokens(raw.get("problemtype", {}).get("description", {}).get("value", ""))
            truth.add((pk, gid))
        atlas = self.db.execute("""SELECT c.gaiic_id, c.title FROM canonical_record c
                                   WHERE c.created_by='adapter:atlas'""").fetchall()
        results = []
        for threshold in (0.3, 0.4, 0.5, 0.6, 0.7, 0.8):
            predicted = {(pk, gid) for pk, t in avid_titles.items() for gid, title in atlas
                         if jaccard(t, title_tokens(title)) >= threshold}
            tp = len(predicted & truth)
            fp = len(predicted - truth)
            fn = len(truth - predicted)
            results.append({
                "threshold": threshold, "true_pairs": len(truth), "predicted": len(predicted), "tp": tp,
                "fp": fp, "fn": fn,
                "precision": round(tp / (tp + fp), 4) if tp + fp else None,
                "precision_ci95": wilson(tp, tp + fp),
                "recall": round(tp / (tp + fn), 4) if tp + fn else None,
                "recall_ci95": wilson(tp, tp + fn),
            })
        return results

    # -- coverage --------------------------------------------------------------------

    def record_coverage(self) -> None:
        today = dt.date.today().isoformat()
        codes = [r[0] for r in self.db.execute("SELECT code FROM jurisdiction")]
        for code in codes:
            for src, kind, status in (("MITRE ATLAS (global)", "threat_knowledge_base", "ingested"),
                                      ("AVID (global)", "vulnerability_database", "ingested"),
                                      ("AI Incident Database (global)", "incident_database", "inaccessible"),
                                      ("OECD AIM (global)", "incident_database", "inaccessible")):
                self.db.execute("INSERT OR REPLACE INTO jurisdiction_coverage VALUES (?,?,?,?,?,?)",
                                (code, src, kind, status, today, None))

    def close(self) -> None:
        self.db.commit()
        self.db.close()


def build(db_path: str, atlas: Path, avid: Path, out_dir: Path) -> dict[str, Any]:
    if os.path.exists(db_path):
        os.remove(db_path)
    c = Census(db_path)
    c.load_reference_data()
    atlas_ids = c.ingest_atlas(atlas)
    avid_stats = c.ingest_avid(avid, atlas_ids)
    review_ids = c.ingest_review()
    dedup = c.dedup_candidates()
    evaluation = c.evaluate_title_dedup()
    c.record_coverage()
    c.db.commit()
    from .report import census_report
    report = census_report(c.db)
    report["avid_linking"] = avid_stats
    report["dedup_candidates_by_method"] = dedup
    report["dedup_title_matcher_evaluation"] = evaluation
    manifest = c.manifest
    c.close()
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest["database_sha256"] = sha256_bytes(Path(db_path).read_bytes())
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    (out_dir / "census_report.json").write_text(json.dumps(report, indent=2))
    return report


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--db", default="census.sqlite")
    p.add_argument("--atlas", required=True, type=Path)
    p.add_argument("--avid", required=True, type=Path)
    p.add_argument("--out", default="data/manifests", type=Path)
    a = p.parse_args()
    report = build(a.db, a.atlas, a.avid, a.out)
    print(json.dumps(report["totals"], indent=2))


if __name__ == "__main__":
    main()
