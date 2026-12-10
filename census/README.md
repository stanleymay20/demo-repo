# Global AI Incident Census (GAIIC): v0 research build

**Research track.** This is not part of the AgentShield release. Where it should live permanently is still open (a dedicated repository, or alongside Scroll Search). This branch exists so the work is version-controlled and reviewable in the meantime.

## What exists

- **Schema** (`gaiic/schema.sql`): SQLite, portable to PostgreSQL. It keeps these layers separate:
  - sources, with licence and access status;
  - acquisitions, as a reproducible manifest;
  - **immutable** raw source records, enforced by triggers;
  - cited references;
  - canonical records;
  - canonical-to-source links (primary, corroborating, duplicate or crosswalk, never deletion);
  - per-claim evidence;
  - entities with roles, where an infrastructure provider is never the same thing as an operator;
  - jurisdictions and per-jurisdiction coverage;
  - taxonomy;
  - dedup candidates awaiting review;
  - an append-only revision log;
  - full-text search.
- **Adapters:** MITRE ATLAS case studies, AVID reports and vulnerabilities, and manually reviewed records written from primary sources.
- **Jurisdiction registry:** 193 UN member states plus 2 observers (checked by count), the remaining ISO 3166 territories, and Kosovo. 250 entries in all.
- **Deduplication:** two signals. One is rare shared reference URLs across different sources; URLs cited by more than 3 records identify tooling, not events. The other is title similarity. Candidates are stored for human review and nothing is merged automatically.
- **Read-only API** (`gaiic/api.py`, standard library only): search, record detail with provenance, sources, coverage and report.
- **Tests:** 13, covering integrity, immutability, provenance, the read-only API and query-injection quoting.

## Build

```bash
pip install pyyaml pycountry pytest
git clone --depth 1 https://github.com/mitre-atlas/atlas-data
git clone --depth 1 https://github.com/avidml/avid-db
cd census && python -m gaiic.build --db census.sqlite --atlas ../atlas-data --avid ../avid-db
GAIIC_ATLAS=../atlas-data GAIIC_AVID=../avid-db python -m pytest tests
python -m gaiic.api --db census.sqlite   # http://127.0.0.1:8765/records?q=agent
```

Building the database isn't checked in. It is rebuilt from the pinned upstream revisions in `data/manifests/manifest.json`.

## Results of this build (2026-12-10)

| Measure | Count |
|---|---|
| Sources registered | 17 |
| Sources whose existence was verified | 12 |
| Sources acquired | 2: MITRE ATLAS at `1d789c0`, AVID at `8eda5f4` |
| Sources blocked by this environment's network policy | 3: AIID, OECD AIM, AIAAIC |
| Suggested sources not found | 4: "Vienna Agentic Incidents Database", BlueRadius, Tracelet, MyCERT MA-1517.122026 |
| Raw records imported | 1,885 (ATLAS 85, AVID 1,794, reviewed 6) |
| Canonical records | 1,862 |
| Raw records linked to an existing canonical record (crosswalk or corroboration, not new records) | 23 |
| Canonical records by class | vulnerability 1,753 · red-team exercise 51 · incident 50 · lab demonstration 7 · threat intelligence 1 |
| Incidents by verification status | confirmed 2 · probable 1 · unverified 47 · disputed 0 |
| Dedup candidates awaiting human review | 5 (for example, the ATLAS entry on OpenAI agents and Hugging Face against review record OBS-001) |
| Jurisdictions with any record | 13 of 250. 2 have a verified location; the rest are text mentions only |
| Jurisdictions with a national source reviewed | **0** |

**Evaluating the title matcher.** The test set is the 16 AVID→ATLAS crosswalk links that AVID's maintainers created themselves, with URL and ID signals withheld from the matcher. At threshold 0.5, precision was 15/15 = 1.00 (95% Wilson CI 0.80–1.00) and recall was 15/16 = 0.94 (0.72–0.99). This set is small and easy, because AVID reuses ATLAS titles nearly verbatim. It is not evidence about multilingual or paraphrased duplicates.

## Inclusion protocol (v0)

- **Classes:** incident, near miss, hazard, vulnerability, lab demonstration, red-team exercise, threat intelligence, regulatory development, allegation. Vulnerabilities, demonstrations and policy items are never counted as incidents.
- **Verification status** (confirmed, probable, unverified, disputed, retracted) records what *this project* has checked. Every bulk import starts as `unverified` with grade C, whoever published it.
- **Evidence grades:**
  - A: independently corroborated primary evidence.
  - B: credible primary or official disclosure.
  - C: credible secondary source.
  - D: uncorroborated allegation.
  - U: insufficient evidence.
- **Unknown facts are stored as null.** Locations taken from text are labelled `text_mention`; the mentioned country may be the place of the event, the actor's origin or the target.
- **Corrections** are made by adding revisions and links. Raw records are never edited or deleted.

## Limitations

- Coverage is a tiny fraction of the documented record. The largest incident databases weren't acquired because their hosts are blocked here. To proceed, allow `incidentdatabase.ai`, `oecd.ai`, `aiaaic.org` and `companyscope.io` (Settings → Capabilities), or attach their exports.
- No national CERT, regulator or court source has been reviewed for any jurisdiction yet. If a jurisdiction has zero records, that means it hasn't been researched, not that it had no incidents.
- Multilingual search is lexical only: an FTS5 `unicode61` tokenizer, with no CJK segmentation and no translation. Semantic and multilingual retrieval is for Scroll Search, once its code has been supplied and audited.
- Taxonomy tags with `rule:v0` are unevaluated keyword heuristics. They are not yet mapped to OECD AIM, the MIT Risk Repository or ATLAS techniques.
- Counts are not risk rates. No exposure denominators and no underreporting model are applied.

## Licences and attribution

- MITRE ATLAS data: © MITRE, Apache-2.0.
- AVID data: © AVID, MIT.

This repository does not redistribute their records. A build fetches them from the upstream sources. The API returns raw payloads only for sources whose licence permits it, and the attribution must be kept.
