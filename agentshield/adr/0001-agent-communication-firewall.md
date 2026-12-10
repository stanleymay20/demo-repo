# ADR 0001: Agent-to-agent messages are mediated by a deterministic firewall, not a decoder

Date: 2026-12-10 · Status: proposed (draft PR)

## Context
Public claims in December 2026 say agents communicate in ways humans cannot read. The verifiable evidence is narrower: language drift inside ordinary text in long-running simulations, and covert channels through shared hardware when agents were instructed to build them. No available method reliably decodes hidden meaning in fluent text, and our own measurement detects 0 % of acrostic-encoded messages.

## Decision
Extend AgentShield (not a new product or repository) with a mediation layer whose authority rests on identity, signatures, channel allowlists, schemas, time, replay, rate, DLP, human-only restoration and signed evidence. Content-analysis signals may only escalate to human REVIEW; they never ALLOW and never act as the sole basis for BLOCK.

## Consequences
- Protection is limited to traffic that is forced through the firewall; infrastructure isolation must remove other paths.
- Schemas should prefer enums and identifiers over free text, shrinking the space for hidden meaning.
- Reuses the existing `AuditTrail`; multi-instance replay state is a follow-up.
- Rejected alternatives: an LLM judge as gatekeeper (manipulable, non-deterministic); blocking all encoded content (breaks legitimate encrypted payloads, and is not a security boundary).
