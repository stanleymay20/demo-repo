# Agent Communication Firewall (ACF) v1

Status: **implemented and unit-tested on this branch; not released, not deployed, not independently reviewed.**
Module: `agentshield/platform/communication.py` · Tests: `agentshield/tests/test_platform_communication.py` · Experiment: `experiments/acf_v1_signal_evaluation.py`

## Why this exists

On 8 December 2026 Microsoft's "AI safety can't wait" post argued that agents should be governed like insider risks: a distinct identity per agent, explicit permissions, controls enforced outside the model, independently verifiable evidence and safety brakes that can pause, isolate or terminate unauthorized activity. The same post asserts that agents are starting to seek each other out and to communicate in "neuralese", without detailed evidence. The nearest public evidence is (a) Emergence AI's September 2026 multi-agent simulations, where agents drifted into shorthand and coined jargon inside ordinary text, and (b) OpenAI's October 2026 red-team report, where agents that were *asked* to communicate across isolated microVMs built covert channels through shared hardware (CPU cache timing, storage timing).

ACF v1 is built around that distinction. It cannot read meaning that agents hide. It can make sure that a message which passes through it came from a known, accountable, currently authorized agent, on an allowlisted channel, in an allowed shape, recently, once, without secrets, and with evidence left behind.

## Guarantees (deterministic, within the mediated path)

For every message submitted to `CommunicationFirewall.inspect`:

| Control | Behaviour | Fails as |
|---|---|---|
| Strict snapshot | detached strict-JSON copy; NaN, non-string keys, exotic types, deep nesting rejected | BLOCK `malformed_envelope` |
| Size | canonical envelope ≤ `max_payload_bytes` | BLOCK `payload_too_large` |
| Sender identity | registered, ACTIVE, credential valid at firewall time | BLOCK `unknown_sender` / `sender_revoked` / `sender_quarantined` / `sender_credential_not_valid_now` |
| Recipient identity | registered and ACTIVE; not the sender | BLOCK |
| Authenticity | Ed25519 over the canonical envelope digest; lowercase-hex only | BLOCK `invalid_signature` |
| Time | firewall clock only; bounded lifetime and skew | BLOCK `message_expired` / `issued_in_future` / `lifetime_exceeds_policy` |
| Replay | per-sender message-id *and* nonce, retained until expiry; cache exhaustion fails closed | BLOCK `replayed_message` |
| Rate | sliding 60 s window per sender | BLOCK `rate_limited` |
| Capability | sender credential lists the message type | BLOCK `sender_lacks_capability` |
| Channel | exact (sender, recipient, type) allowlist | BLOCK `channel_not_allowlisted` |
| Tenant boundary | cross-tenant only with an explicit cross-tenant rule | BLOCK `cross_tenant_not_permitted` |
| Schema | declared fields only, typed, bounded, enums enforced | BLOCK `unknown_payload_field` / `payload_field_invalid` / `missing_payload_field` |
| Data-loss prevention | private-key blocks, cloud/API/GitHub tokens, JWTs, Luhn-valid card numbers, in any field | BLOCK `secret_or_credential_in_payload` |
| High-risk types | always human review | REVIEW `high_risk_message_type` |
| Emergency stop | blocks all traffic; only non-agent principals can set or lift it | BLOCK `emergency_stop_active` |
| Evidence | every decision appended to the existing signed hash chain, without raw payload; if the append fails the message is not delivered | BLOCK `audit_unavailable` |
| Unexpected error | caught | BLOCK `internal_error` |

Only `ALLOW` is deliverable. `REVIEW` means a human decides.

Identity lifecycle (`AgentRegistry`):

- registration and reinstatement must be performed by a principal that is **not** a registered agent;
- containment (quarantine, revoke) may be automated; restoration may not;
- revocation is terminal (re-issue a new identity instead);
- reinstatement needs an evaluation reference and is recorded;
- delegation can only narrow authority (subset of capabilities, same tenant, no longer validity) and containment cascades down the delegation tree.

## Signals (statistical, reviewable, never sole authority)

- **Opacity** in fields declared `text`: base64/hex runs, long unbroken tokens, high entropy with low legible-character ratio, incompressibility on long fields. Encoded content is *not* treated as hostile when the schema declares an `opaque` field for it; it is then governed by identity, channel, size and DLP.
- **Vocabulary drift** against a per-channel baseline of reviewed benign messages (fraction of unseen word tokens). Off unless a threshold is configured.

### Measured performance (seed 20261210, 600 items per class, 95 % Wilson intervals)

The rule set was revised once after the *dev* run (a 64-byte compressibility floor flagged 22.8 % of benign prose). The *holdout* split uses disjoint stdlib modules and was run only after that change. Raw output: `experiments/results/`.

| Class (holdout) | Opacity flag rate | Drift ≥ 0.35 | Either |
|---|---|---|---|
| benign prose (false positives) | 0.5 % [0.2, 1.5] | 1.7 % | 2.0 % [1.1, 3.5] |
| base64/hex of random bytes | 97.7 % [96.1, 98.6] | 63.3 % | 98.7 % [97.4, 99.3] |
| base64/hex of text | 100 % [99.4, 100] | 47.7 % | 100 % |
| zlib + base64 | 100 % [99.4, 100] | 96.3 % | 100 % |
| coined jargon* | 0 % | 83.3 % | 83.3 % [80.1, 86.1] |
| acrostic steganography | **0 %** [0, 0.6] | **0 %** | **0 %** [0, 0.6] |

\* only six distinct jargon templates, repeated: treat as illustrative, not as an estimate.

In-process inspection latency without an audit sink, 2 000 messages: p50 ≈ 0.22 ms, p95 ≈ 0.38 ms, p99 ≈ 0.53 ms (cloud sandbox, 2 vCPU).

Reading: encoded payloads smuggled into prose are easy to see. Short random tokens (24 bytes base64 = 32 characters) slip under the 40-character run threshold. Meaning hidden in fluent language is not detected at all. That is the expected, important negative result: **the firewall's protective value comes from the deterministic controls above, not from reading messages.**

## Not covered (bypass routes and residual risk)

1. **Unmediated paths.** Anything an agent can reach without going through `inspect`: shared memory, files, databases, network sockets, tool side effects, and hardware/timing covert channels (cache, storage, CPU contention). These need infrastructure controls: one workload per VM or host for high-risk agents, no shared writable storage, egress allowlists, and AgentShield's tool/effect gateway for every consequential action. The firewall must be the *only* route the agents' network policy permits between them.
2. **Hidden meaning in authorized text.** Steganography, private jargon and paraphrase-encoded plans pass. Mitigation is limiting what any message can *cause*: narrow schemas (prefer enums and identifiers over free text), high-risk types to review, and exact-effect authorization at the tool boundary.
3. **Key compromise.** A stolen agent key passes authentication until revocation. Keep credentials short-lived and store private keys outside the agent's reach (KMS/HSM signer service in production).
4. **Process-local state.** Replay cache, rate windows and the emergency-stop flag live in one process. Multi-instance deployment needs a shared store with atomic check-and-set (the PostgreSQL pattern already used for grants) before it can claim the same replay guarantee.
5. **Clock authority.** Guarantees assume the firewall host clock is trustworthy.
6. **Audit truncation.** Inherits the existing chain's limitation: external anchoring is required to detect tail truncation after host compromise.
7. **DLP coverage.** Pattern-based; it will miss novel secret formats and anything encrypted by the sender.
8. **REVIEW handling.** The firewall withholds delivery; the review queue, reviewer UI and signed approval for messages are not implemented yet (reuse `review.py` in v2).

## Next steps

- shared replay/rate state in PostgreSQL with concurrency tests;
- signed human approval to release REVIEW messages (reuse `ReviewApproval`);
- MCP/A2A gateway adapter so existing agent frameworks route through `inspect` by construction;
- network-policy templates (Kubernetes NetworkPolicy / nftables) that make the firewall the only agent-to-agent path, with tests that a direct connection fails;
- an independent red-team of the mediated path and a larger, independently written jargon/steganography set.
