# AgentShield licensing proposal (for owner review — nothing here is in effect)

**Current state:** the repository has no LICENSE file, so all rights are reserved by default. Nothing in this change grants any rights. The files under `licensing/drafts/` are inert until you approve them and they are moved into place. I am not a lawyer; please have counsel review this before you publish.

## Recommendation

| Component | Paths | Proposed licence | Why |
|---|---|---|---|
| Offline verifier | `tools/agentshield_verify.py` | **Apache-2.0** | Auditors, customers and regulators must be able to run it freely, or the evidence is not independently checkable. It depends only on `cryptography` (Apache-2.0 OR BSD-3-Clause). |
| SDK / gateway / CLI / adapters | `agentshield/gateway/`, `agentshield/cli.py`, `examples/` | **Apache-2.0** | Adoption surface. The explicit patent grant matters for security tooling used by companies, and the licence is compatible with the MCP SDK (MIT). |
| Evidence format specifications | `VERIFIABLE_EVIDENCE_V1.md`, `REVIEW_EVIDENCE_V1.md`, receipt schemas | **Apache-2.0** (or CC BY 4.0 for prose) | Third parties need to implement verifiers. |
| Core engine | `agentshield/platform/` | **Decision needed. Three options below.** | This is where the commercial value and the enterprise features sit. |

### Options for the core engine

| Option | What it allows | Pros | Cons |
|---|---|---|---|
| A. Apache-2.0 (fully open) | Anyone may use it, including competitors' hosted products | Most trust and adoption; easiest for EU public-sector buyers and for grant reviewers (EXIST, EIC) | No protection from a cloud provider offering it as a service |
| B. AGPL-3.0 + commercial licence (dual) | Open for self-use; network-service providers must publish their changes or buy a licence | Open source (OSI); a common commercial model | Many enterprises ban AGPL internally; needs a contributor licence agreement (CLA) to dual-license; this can slow adoption of a security product |
| C. Source-available (BSL 1.1 / FSL, converting to Apache-2.0 after 2 years) | Readable and self-hostable; competing hosted offerings are restricted for a period | Protects the commercial position | **Not open source** by OSI definition; some buyers and grant programmes treat it as proprietary; it cannot be called "open source" |

**Suggested path:** use Apache-2.0 for the verifier, SDK, gateway and specs now. Keep the core all-rights-reserved until the go-to-market decision (B or C if a hosted offering is the business, A if services and support are). Do not present the project as "open source" while the core is unlicensed. Describe it as "open SDK and verifier; core licence pending".

## Prerequisites before any licence takes effect
1. **Contributor rights.** Commit history shows two authors: Stanley Osei-Wusu (206) and `Claude <noreply@anthropic.com>` (22). The Claude commits are AI-assisted work done in your sessions at your direction. Confirm with counsel that you hold the rights you intend to license. There are no other human contributors, so no CLA is needed yet. Adopt a DCO or CLA **before** accepting outside contributions if option B is possible.
2. **Per-directory LICENSE files.** If the licence differs by component, add a LICENSE file in each licensed directory, plus SPDX headers (`# SPDX-License-Identifier: Apache-2.0`) on each file. Package the open parts as a separate distribution (for example `agentshield-sdk`) so that wheel metadata states one licence.
3. **Trademark.** The licence does not cover the AgentShield name. Check for conflicts before a public launch; other products use similar names.

## Dependency licence audit (installed tree, 2026-12-10)
- **Runtime core:** no dependencies.
- **`signing` extra:** `cryptography` (Apache-2.0 OR BSD-3-Clause), `cffi` (MIT-0), `pycparser` (BSD-3-Clause).
- **`postgres` extra:** `psycopg` / `psycopg-binary` 3.3.6, **LGPL-3.0-only**.
  - Using it as a separately installed library is compatible with Apache-2.0 distribution of AgentShield.
  - If you ever ship a bundle or container image that includes `psycopg-binary`, comply with LGPL: provide its source or a written offer, and allow relinking. This needs action before any appliance or container release.
- **`mcp` extra:** `mcp` (MIT), `pydantic` (MIT), `starlette` / `uvicorn` / `httpx` / `sse-starlette` (BSD-3-Clause), `anyio` (MIT), `jsonschema` (MIT), `pyjwt` (MIT), `python-multipart` (Apache-2.0), `certifi` (**MPL-2.0**). MPL-2.0 is file-level copyleft and fine to depend on unmodified.
- **Dev / CI only:** `pytest` (MIT), `pip-audit` (Apache-2.0), `cyclonedx-python-lib` (Apache-2.0), `setuptools` / `wheel` (MIT).
- **No GPL or AGPL in any tree.**

## Dataset licences (census, PR #12)
| Source | Licence | Status |
|---|---|---|
| MITRE ATLAS data | Apache-2.0 | Ingested. Attribution in the manifest |
| AVID database | MIT (per repository) | Ingested |
| AIID, OECD AIM, AIAAIC, CompanyScope (CC BY 4.0 feed), METR | Various / unverified | **Not acquired** (network-blocked). The licence must be verified per source before ingestion. The AIAAIC and OECD terms restrict redistribution and must be read before any census data release |

Census data releases must carry per-record source licence and attribution. A census **code** licence (Apache-2.0 suggested) is separate from **data** licences and does not override them.

## What approval looks like
Reply with the option per component. I will then move the draft texts into place, add SPDX headers and the per-directory LICENSE files, and update `pyproject.toml` metadata. All of that will be in a reviewable PR; nothing is published.
