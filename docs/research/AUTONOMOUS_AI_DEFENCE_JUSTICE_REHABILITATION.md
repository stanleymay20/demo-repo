# Autonomous AI defence, accountability and rehabilitation
Date: 2026-12-09
Status: proposed research and product architecture; documentation only, not a release or implementation claim.

## Mission and scope
Protect people, organisations and legitimate agents from harmful autonomous activity. Prevent unauthorized consequences before they occur; preserve evidence; support independent incident review, recovery, corrective learning and supervised reintegration. Neither intelligence nor a generated instruction grants authority. An attack may still be attempted: the goal is measurable reduction of successful attacks and harm, not a promise of immunity.

## Product boundaries
| Component | Responsibility |
|---|---|
| AgentShield | Independent runtime enforcement, narrowly scoped grants, policy decisions, revocation, evidence and user protection |
| ScrollCourt | Independent incident intake, evidence verification, human-led review, appeals and documented corrective decisions |
| Scroll Rehabilitation (proposed) | Structured feedback, controlled corrective memory or training, independent evaluation and reintegration recommendations |
| AgentShield Global (proposed) | Privacy-preserving, verified threat intelligence with correction, expiry and provenance |

Keep products independently governed. ScrollCourt is not a legally constituted criminal court; technical policy violations are not determinations of criminal guilt. Legal liability and referrals remain matters for competent authorities. Never retaliate against an external system or attempt unauthorized access.

## Threat model and enforcement
Distinguish internal agents (including compromised or manipulated agents with legitimate tool access) from external attackers who need not cooperate. Protect against prompt injection, confused-deputy behavior, unauthorized disclosure, cross-tenant access, credential misuse, replay, unsafe delegation, fraud and phishing. External endpoint, identity, network and account controls are separate defence layers; hostile agents cannot be compelled to register, accept warnings or learn.

Treat model output and external content as untrusted. Enforce policy at the resource/tool boundary, with credentials unavailable to the model, mandatory mediation, least privilege, exact-effect authorization, short-lived single-use grants, revocation, replay protection, tenant isolation, separate key custody, human review for sensitive operations and fail-closed behavior. Use deterministic controls even when a detector misses a threat. Permit emergency containment without waiting for adjudication. Protect audit availability and distinguish pre-dispatch failure from ambiguous or completed external effects. No bypass path may silently grant equivalent access. Validate this with authorized synthetic environments only.

## User experience and delivery
- Personal: browser extension for supported pages, contextual phishing and risky-action warnings, opt-in account security integrations, accessible explanations, incident dashboard and guided recovery. Mobile capabilities depend on operating-system restrictions; no claim of system-wide inspection. Use existing platform controls (passkeys/MFA, session revocation, backups, endpoint security) rather than replacing them.
- Developer: Python and TypeScript SDKs plus mandatory tool/API gateway; MCP proxy for mediated tools. An optional plugin cannot enforce operations outside its boundary.
- Enterprise: dedicated gateway, identity provider and resource integrations, network and data-loss prevention controls, managed incident response, audit export, tenant-local or on-premises deployment.
- Sensitive archives: deploy inside independently controlled trust boundaries, segment networks, limit egress and privileged credentials, require human-controlled emergency suspension, and conduct independent security assessment before deployment.

Users connect only supported services with narrowly scoped consent. UI shows actual coverage and status (monitored, enforced, unsupported, or unknown), alerts, blocked actions, affected resources, review options and recovery guidance. Do not label an account or device universally protected; never report zero breaches as proof none occurred. Never collect passwords or authentication secrets. External fraud, deepfake, ransomware and endpoint protection require separate validated integrations and are future capabilities.

## Incident lifecycle
1. Intercept a proposed effect where enforcement is available; allow, require review, or block. Preserve decision and observed outcome separately.
2. On credible threat, contain affected access; revoke grants or sessions via authorized controls, notify the user and retain minimal evidence. Preserve legitimate access where possible.
3. Verify signed evidence, identity scope, tool/action digest, policy version, timing and provenance; distinguish a blocked attempt from completed harm. Handle unknown or incomplete evidence explicitly.
4. Escalate eligible cases to ScrollCourt only with proper authority and privacy controls. Independent humans distinguish model error, hostile input, operator misconduct and unauthorized agent action. Offer contestability, corrections, appeal and proportionate responses.
5. For participating agents, issue a signed, machine-readable warning or corrective order specifying violation, evidence reference, applicable policy, safer alternative, scope, expiry and review/appeal channel. Treat warning text as untrusted data; do not allow it to expand privileges or become an injection channel.
6. Apply supervised corrective memory, policy adjustment or versioned training in an isolated environment, with approved data and rollback. Warnings alone do not modify model weights. Do not train on unverified accusations or victim data.
7. Evaluate on independent held-out and novel scenarios, including false accusations and adversarial feedback; restore only limited authorized permissions after human approval and monitor recurrence. Persistent critical risk may require continued suspension or decommissioning by the responsible operator.
8. Help affected people recover via provider-approved account recovery, credential rotation, session revocation, data restoration and appropriate legal/regulatory reporting. Share only vetted minimal threat indicators with authorized participants.

## Proposed integration contract
Design and version a portable incident reference around AgentShield's draft evidence formats, not a replacement for them. Include case ID, event ID, scoped agent/purpose/principal/tenant identifiers (pseudonymized where possible), policy version, decision, observed execution outcome, evidence digest/reference, verifier result, timestamps, severity, retention and access policy. ScrollCourt should verify evidence independently, not trust a sender's verdict. Authenticate service-to-service requests, isolate tenants, validate schemas, reject replay and enforce idempotency. Sign corrective orders with separate reviewer keys; the resource owner/AgentShield remains the final enforcement authority. Evidence signatures prove integrity and signer provenance under defined trust assumptions, not truth, guilt or completeness. No automatic cross-tenant data transfer, public blacklisting, or irreversible sanctions based only on model scores.

## Research plan and acceptance gates
- Phase 0: exact-commit audit of both repos, systematic literature review, novelty assessment, threat model and ethics/privacy review.
- Phase 1: complete AgentShield's existing security and release gates; prove mandatory mediation with synthetic protected tools and no direct credential bypass.
- Phase 2: authenticated, minimal incident export and independent ScrollCourt verification; test altered evidence, tenant isolation, duplicate events, revoked keys and appeals.
- Phase 3: signed warnings and controlled corrective learning; compare no-feedback, feedback-only, memory and policy/training interventions with independent evaluation.
- Phase 4: user-facing pilots (browser/MCP/SDK, then enterprise and mobile integrations); verify actual coverage, accessibility, recovery and operational resilience.
- Phase 5: opt-in threat-intelligence sharing with provenance, expiry, false-report correction and privacy-preserving distribution.

Measure unauthorized effects per attempted effect, prevention rate within the defined boundary, false allow/block rates, attack detection coverage, incident response/recovery latency, evidence verification failures, violation recurrence, correction generalization, capability retention, false accusations, privacy leakage and system overhead. Report denominators, test conditions, uncertainty and negative results. Never claim universal prevention or real-world effectiveness from synthetic tests alone. Predefine evaluation criteria and require independent security review before production deployment.

## Repository lineage and current limitations
AgentShield: https://github.com/stanleymay20/demo-repo (legacy repository name). Draft runtime/security/evidence lineage: PRs #6, #9 and #10. PR #10 was observed open/draft on 2026-12-09 at head 5184df26bd79dc79bee1f6e42e2f930f85efd766; exact-head CI and implementation have not been independently revalidated in this documentation task. Existing authorization and signed-evidence capabilities are described in that lineage, not assumed released on main. Preserve independent review, external anchoring, key management, repository protection, license and release-convergence gates. Do not merge or alter the stacked security PRs on the basis of this proposal.
ScrollCourt: https://github.com/stanleymay20/scroll-justice-prophecy-ai-40 (documented litigation intelligence, evidence vaulting, human review and audit chain; full source/security audit and integration pending).
Legacy ScrollJustice: https://github.com/stanleymay20/scroll-justice-prophecy-ai (superseded; no new development).
No live integrations, rehabilitation engine, personal endpoint protection or global threat-intelligence network are delivered by this document. Names and sequencing are working proposals. No new spending or deployment is authorized by this document.

**Principle:** Prevent harm, preserve verifiable evidence, protect the victim, establish accountability fairly, correct participating agents where feasible, and independently verify safety before restoring authority.
